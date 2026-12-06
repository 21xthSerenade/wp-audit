"""factory.py -- per-type object factory for the lab (v1.1 Task 3b).

Problem: the lab auto-creates generic fixtures (public/private/draft
posts + a page, lab.ensure_fixtures) and test users per role, but it
cannot create plugin-specific objects: a form with an upload field, a
WooCommerce product, a paid LMS course, a membership level, a gallery,
a redirect rule, and so on. Probes for those flows need the object to
exist first.

This module creates those objects in the lab, trying creation methods
in this order (per object):
  1. WP REST API -- the plugin's own routes (discovered from the static
     analysis entry points) or the generic /wp-json/wp/v2/<post-type>
     endpoint when the object is a custom post type exposed via REST.
  2. Admin AJAX handler -- the plugin's own create/save handler, with a
     harvested admin nonce.
  3. Custom post type creation via REST with meta fields.

Discovery first: custom post type slugs are read from the plugin's own
source (register_post_type calls) and creation actions/routes from the
static entry points, so the factory adapts to each plugin instead of
hard-coding one plugin's slugs. The per-type spec only supplies
fallback candidates, object keywords, and the manual instructions.

Field inference: where the create handler's source is available, the
factory reads which $_POST / JSON keys the handler reads and fills
type-appropriate dummy values (string -> "test", int -> 1, file -> a
small dummy file, email -> dummy@lab.local).

Caching: before creating anything, the factory searches the lab for an
equivalent object by its canary marker (same pattern as
lab.ensure_fixtures) and reuses it. What was created is recorded in
the audit state dict (state["factory"]) so re-audits reuse it instead
of creating duplicates.

When automation cannot create the object: the factory NEVER fails
silently and NEVER crashes the audit. It emits a precise
guided-manual instruction (exact object, admin screen, fields, and the
resume command `wp-audit retest <slug>`) and the audit continues with
the probes that do not need the object. The instruction is printable
in the report and in the verbose log.

Lab-only: every lab call goes through lab.py helpers, which enforce
the localhost safety lock (_require_local). All dummy data uses the
@lab.local domain and WP-AUDIT-FACTORY canary markers.
"""

import base64
import json
import os
import re
import urllib.parse

from .lab import (
    _cookie_jar_path,
    _find_post_by_marker,
    _require_local,
    _rest,
    admin_ajax,
    admin_nonce_from_page,
    rest_upload_media,
)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

CANARY_PREFIX = "WP-AUDIT-FACTORY"
DUMMY_EMAIL = "dummy@lab.local"
DUMMY_URL = "https://lab.local/test"
DUMMY_PASSWORD = "LabDummy123!"

# Keywords that mark a route/action as a "create" handler. Matched as
# whole words against the normalized route/action name.
CREATE_KEYWORDS = (
    "create", "save", "store", "insert", "add", "new", "register",
    "submit", "generate", "import",
)

# 1x1 transparent PNG (base64) -- the dummy file for upload fields and
# for the gallery-media image object.
_DUMMY_PNG_B64 = (
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8"
    "Xw8AAwMCAO+ip1sAAAAASUVORK5CYII="
)
DUMMY_PNG_BYTES = base64.b64decode(_DUMMY_PNG_B64)
DUMMY_PNG_NAME = "wp-audit-factory-test.png"

# How many source lines after a handler definition to scan for fields.
_HANDLER_SCAN_LINES = 120

# ---------------------------------------------------------------------------
# Pure helpers (no lab, no network -- unit-testable)
# ---------------------------------------------------------------------------


def canary_for(object_key):
    """Canary marker for one factory object, e.g. WP-AUDIT-FACTORY-FORM."""
    key = re.sub(r"[^A-Za-z0-9]+", "-", str(object_key or "object"))
    return "%s-%s" % (CANARY_PREFIX, key.strip("-").upper())


def cache_key(slug, plugin_type, object_key):
    """Checkpoint key for one factory object (stable across re-audits)."""
    return "factory:%s:%s:%s" % (slug, plugin_type, object_key)


def _normalize(text):
    """Lowercase + turn separators (-, _, /) into spaces."""
    if not text:
        return ""
    text = str(text).lower()
    text = re.sub(r"[-_/]+", " ", text)
    return re.sub(r"\s+", " ", text).strip()


def _contains_word(text, keyword):
    """Whole-word match of keyword in already-normalized text."""
    if not text or not keyword:
        return False
    pattern = r"\b" + re.escape(_normalize(keyword)) + r"\b"
    return re.search(pattern, text) is not None


def dummy_value(field_name, canary=""):
    """Type-appropriate dummy value for one inferred field name.

    Pure function: email -> dummy@lab.local, price -> "9.99",
    *_id / count / quantity -> 1, url -> https://lab.local/test,
    title/name -> a canary-tagged string, anything else -> "test".
    """
    name = (field_name or "").strip().lower()
    marker = canary or "object"
    if "email" in name or name in ("mail", "e_mail"):
        return DUMMY_EMAIL
    if ("url" in name or "link" in name or "website" in name
            or "href" in name or "redirect" in name):
        return DUMMY_URL
    if ("price" in name or "amount" in name or "total" in name
            or "cost" in name or "fee" in name or "charge" in name):
        return "9.99"
    if "phone" in name or name.startswith("tel"):
        return "+10000000000"
    if "date" in name:
        return "2026-01-01"
    if "time" in name:
        return "12:00"
    if "password" in name or "passwd" in name:
        return DUMMY_PASSWORD
    if "color" in name or "colour" in name:
        return "#336699"
    if (name.endswith("_id") or name == "id" or "count" in name
            or "quantity" in name or name == "qty" or "limit" in name
            or "number" in name or "age" in name or "stock" in name):
        return 1
    if "slug" in name:
        return "wp-audit-test"
    if ("title" in name or "name" in name or "label" in name
            or "subject" in name or "heading" in name):
        return "wp-audit test " + marker
    if ("content" in name or "description" in name or "message" in name
            or "text" in name or "excerpt" in name or "body" in name
            or "comment" in name):
        return "wp-audit test content " + marker
    if "status" in name:
        return "publish"
    if name == "type" or name.endswith("_type"):
        return "simple"
    if "currency" in name:
        return "USD"
    if "country" in name:
        return "US"
    if "username" in name or "user_login" in name:
        return "labdummy"
    if "role" in name:
        return "subscriber"
    if "source" in name:
        return "/wp-audit-redirect-test"
    if "target" in name:
        return "/"
    return "test"


# Regexes for field inference from handler source code.
_POST_RE = re.compile(
    r"\$_(?:POST|GET|REQUEST)\s*\[\s*['\"]([A-Za-z0-9_\-]+)['\"]\s*\]")
_FILES_RE = re.compile(
    r"\$_FILES\s*\[\s*['\"]([A-Za-z0-9_\-]+)['\"]\s*\]")
_PARAM_RE = re.compile(
    r"->get_param\s*\(\s*['\"]([A-Za-z0-9_\-]+)['\"]\s*\)")
_DATA_KEY_RE = re.compile(
    r"\$(?:data|params|body|input|request|payload)\s*\[\s*['\"]"
    r"([A-Za-z0-9_\-]+)['\"]\s*\]")
_INPUT_RE = re.compile(
    r"filter_input\s*\(\s*INPUT_(?:POST|GET)[^,]*,\s*['\"]"
    r"([A-Za-z0-9_\-]+)['\"]")


def infer_fields(code):
    """Infer the fields a create handler reads, from its source code.

    Pure function. Scans for $_POST/$_GET/$_REQUEST keys, $_FILES keys,
    $request->get_param('x') calls, $data['x'] keys after a JSON decode,
    and filter_input() calls. Returns a list of dicts, in first-seen
    order, each {"name": ..., "kind": "string"|"int"|"email"|"file"|"url",
    "source": "post"|"file"|"param"|"data"}.
    """
    if not code:
        return []
    fields = []
    seen = set()

    def _kind(name, source):
        if source == "file":
            return "file"
        lowered = name.lower()
        if "email" in lowered:
            return "email"
        if "url" in lowered or "link" in lowered or "website" in lowered:
            return "url"
        if (lowered.endswith("_id") or lowered == "id"
                or "count" in lowered or "quantity" in lowered
                or "limit" in lowered or "number" in lowered):
            return "int"
        return "string"

    for pattern, source in (
            (_POST_RE, "post"), (_PARAM_RE, "param"),
            (_DATA_KEY_RE, "data"), (_INPUT_RE, "post")):
        for match in pattern.finditer(code):
            name = match.group(1)
            if name in seen:
                continue
            seen.add(name)
            fields.append({"name": name, "kind": _kind(name, source),
                           "source": source})
    for match in _FILES_RE.finditer(code):
        name = match.group(1)
        if name in seen:
            continue
        seen.add(name)
        fields.append({"name": name, "kind": "file", "source": "file"})
    return fields


def fields_payload(fields, canary=""):
    """Build a dummy payload dict from inferred fields.

    File fields cannot travel in a urlencoded/JSON body, so they are
    skipped and returned separately. Returns (payload, skipped_files).
    """
    payload = {}
    skipped = []
    for field in fields or []:
        name = field.get("name")
        if not name:
            continue
        if field.get("kind") == "file":
            skipped.append(name)
            continue
        payload[name] = dummy_value(name, canary)
    return payload, skipped


def discover_post_types(source_root):
    """Find custom post type slugs from register_post_type() calls.

    Reads PHP files under source_root (no network). Returns a sorted
    list of slugs. Used so the factory tries the plugin's own post
    types instead of guessing them.
    """
    pattern = re.compile(
        r"register_post_type\s*\(\s*['\"]([A-Za-z0-9_\-]+)['\"]")
    found = set()
    if not source_root or not os.path.isdir(source_root):
        return []
    for dirpath, dirnames, filenames in os.walk(source_root):
        dirnames[:] = [d for d in dirnames if not d.startswith(".")]
        for name in filenames:
            if not name.lower().endswith(".php"):
                continue
            path = os.path.join(dirpath, name)
            try:
                with open(path, "r", encoding="utf-8",
                          errors="replace") as handle:
                    content = handle.read()
            except OSError:
                continue
            found.update(pattern.findall(content))
    return sorted(found)


def discover_ajax_actions(source_root):
    """Find wp_ajax_* action names + callbacks from add_action() calls.

    Reads PHP files under source_root (no network). Returns a list of
    {"action": ..., "callback": ...} for authenticated AJAX actions
    (wp_ajax_, not wp_ajax_nopriv_). Used when no static entry points
    were passed to the factory.
    """
    pattern = re.compile(
        r"add_action\s*\(\s*['\"]wp_ajax_([A-Za-z0-9_\-]+)['\"]\s*,\s*"
        r"(?:array\s*\(\s*[^,]*,\s*|\[\s*[^,]*,\s*)?['\"]?"
        r"([A-Za-z0-9_\\\\:>\\-]+)?['\"]?")
    found = []
    seen = set()
    if not source_root or not os.path.isdir(source_root):
        return []
    for dirpath, dirnames, filenames in os.walk(source_root):
        dirnames[:] = [d for d in dirnames if not d.startswith(".")]
        for name in filenames:
            if not name.lower().endswith(".php"):
                continue
            path = os.path.join(dirpath, name)
            try:
                with open(path, "r", encoding="utf-8",
                          errors="replace") as handle:
                    content = handle.read()
            except OSError:
                continue
            for match in pattern.finditer(content):
                action = match.group(1)
                if action in seen:
                    continue
                seen.add(action)
                found.append({"action": action,
                              "callback": match.group(2) or "",
                              "file": os.path.relpath(path, source_root)})
    return found


def _handler_body(source_root, entry):
    """Return the source chunk of one handler (entry point dict).

    Uses entry["file"] + entry["line"] when present, else searches for
    the callback function definition. Returns the code text or "".
    """
    if not source_root or not os.path.isdir(source_root):
        return ""
    callback = (entry or {}).get("callback") or ""
    rel_file = (entry or {}).get("file") or ""
    line_no = (entry or {}).get("line") or 0
    if rel_file and line_no:
        path = os.path.join(source_root, rel_file)
        try:
            with open(path, "r", encoding="utf-8",
                      errors="replace") as handle:
                lines = handle.readlines()
            start = max(0, line_no - 1)
            return "".join(lines[start:start + _HANDLER_SCAN_LINES])
        except OSError:
            return ""
    if callback:
        short = re.split(r"[:>]+", callback)[-1].strip()
        if not short:
            return ""
        func_re = re.compile(
            r"function\s+" + re.escape(short) + r"\s*\(")
        for dirpath, dirnames, filenames in os.walk(source_root):
            dirnames[:] = [d for d in dirnames if not d.startswith(".")]
            for name in filenames:
                if not name.lower().endswith(".php"):
                    continue
                path = os.path.join(dirpath, name)
                try:
                    with open(path, "r", encoding="utf-8",
                              errors="replace") as handle:
                        lines = handle.readlines()
                except OSError:
                    continue
                for idx, line in enumerate(lines):
                    if func_re.search(line):
                        return "".join(
                            lines[idx:idx + _HANDLER_SCAN_LINES])
    return ""


def _candidate_score(name, object_keywords, require_create=True):
    """Score how likely a route/action name creates the wanted object.

    0 = not a candidate. +2 for a create keyword, +2 for an object
    keyword. REST/AJAX candidates need a create keyword; CPT slugs
    only need an object keyword.
    """
    text = _normalize(name)
    has_create = any(_contains_word(text, kw) for kw in CREATE_KEYWORDS)
    has_object = any(_contains_word(text, kw) for kw in object_keywords)
    if require_create and not has_create:
        return 0
    if not has_create and not has_object:
        return 0
    return (2 if has_create else 0) + (2 if has_object else 0)


def _ranked_entries(entry_points, obj_spec, wanted_types):
    """Static entry points ranked as create candidates for one object.

    Returns a list of (score, entry) sorted by score, highest first.
    """
    keywords = obj_spec.get("keywords") or ()
    ranked = []
    for entry in entry_points or []:
        if not isinstance(entry, dict):
            continue
        if entry.get("type") not in wanted_types:
            continue
        name = entry.get("name") or ""
        score = _candidate_score(name, keywords, require_create=True)
        if score > 0:
            ranked.append((score, entry))
    ranked.sort(key=lambda item: -item[0])
    return [entry for _score, entry in ranked]


def _cpt_candidates(obj_spec, discovered_cpts):
    """Ordered CPT slugs to try: discovered ones matching the object
    keywords first, then the spec's known candidates."""
    keywords = obj_spec.get("keywords") or ()
    ordered = []
    for slug in discovered_cpts or []:
        if _candidate_score(slug, keywords, require_create=False) > 0:
            ordered.append(slug)
    for slug in obj_spec.get("cpt_candidates") or []:
        if slug not in ordered:
            ordered.append(slug)
    return ordered


# ---------------------------------------------------------------------------
# Guided-manual instructions (pure -- printable in report + verbose log)
# ---------------------------------------------------------------------------


def render_manual_instruction(slug, plugin_type, obj_spec, attempts=None):
    """Build a guided-manual instruction dict for one uncreated object.

    Pure function. ``attempts`` is a list of short "method: outcome"
    strings describing what automation already tried, so the user can
    see nothing was skipped silently.
    """
    key = obj_spec.get("key") or "object"
    canary = canary_for(key)
    steps = [
        "Open the lab admin at the plugin screen: %s."
        % obj_spec.get("admin_screen", "the plugin's admin menu"),
        "Create this object: %s." % obj_spec.get("label", key),
    ]
    for field in obj_spec.get("manual_fields") or []:
        steps.append("  - %s" % field)
    steps.append("Use the canary marker %s in the title/name so the "
                 "factory can find and reuse this object on the next run."
                 % canary)
    steps.append("Then resume the audit with: wp-audit retest %s" % slug)
    return {
        "object_key": key,
        "object_label": obj_spec.get("label", key),
        "plugin_type": plugin_type,
        "slug": slug,
        "canary": canary,
        "admin_screen": obj_spec.get("admin_screen",
                                     "the plugin's admin menu"),
        "fields": list(obj_spec.get("manual_fields") or []),
        "steps": steps,
        "resume_command": "wp-audit retest %s" % slug,
        "attempts": list(attempts or []),
    }


def format_manual_instruction(instruction):
    """Render one guided-manual instruction as printable text."""
    lines = [
        "MANUAL STEP NEEDED -- object not created automatically: %s"
        % instruction.get("object_label", instruction.get("object_key")),
        "  Plugin type: %s | slug: %s | canary: %s"
        % (instruction.get("plugin_type"), instruction.get("slug"),
           instruction.get("canary")),
    ]
    attempts = instruction.get("attempts") or []
    if attempts:
        lines.append("  Automated attempts (all failed):")
        for attempt in attempts:
            lines.append("    - %s" % attempt)
    for step in instruction.get("steps") or []:
        lines.append("  %s" % step)
    return "\n".join(lines)


def format_factory_report(result):
    """Render the whole factory result as printable text for the
    report and the verbose log."""
    lines = ["Factory (per-type lab objects) -- type: %s"
             % result.get("plugin_type")]
    objects = result.get("objects") or {}
    if not objects:
        lines.append("  (no objects for this type)")
    for key, record in objects.items():
        if record.get("id") is not None:
            lines.append("  %s: %s (id %s, via %s%s)"
                         % (key, record.get("label"),
                            record.get("id"), record.get("method"),
                            ", reused" if record.get("reused") else ""))
        else:
            lines.append("  %s: NOT created -- see manual step below"
                         % key)
    for item in result.get("not_applicable") or []:
        lines.append("  Not applicable: %s" % item.get("reason"))
    for instruction in result.get("manual") or []:
        lines.append("")
        lines.append(format_manual_instruction(instruction))
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Per-type specs (the 16 types from data/plugin_profiles.json)
# ---------------------------------------------------------------------------
#
# Each object spec:
#   key            -- stable id, also used for the canary marker.
#   label          -- what the object is, in plain words.
#   keywords       -- words used to match CPT slugs / routes / actions.
#   cpt_candidates -- known post types to try via generic REST create.
#   rest_candidates-- known plugin REST routes to try (route + payload).
#   ajax_candidates-- known admin-ajax actions to try (action + fields).
#   admin_screen   -- where to create the object by hand.
#   manual_fields  -- fields to fill in by hand.
#   title/content  -- dummy CPT title/content (carry the canary).
#   meta           -- post meta sent with a CPT create.
#   media          -- True when the object is a media-library upload.
#   automation     -- "none" skips automation and goes straight to the
#                    guided-manual instruction.
#
# Types with no plugin-specific object (analytics, cache,
# duplicate-clone, security, seo, smtp-mail) are marked
# not_applicable: their probes use the generic fixtures or live site
# state, so there is nothing to build.

TYPE_SPECS = {
    "analytics": {
        "label": "Analytics",
        "not_applicable_reason": (
            "Analytics data is produced by visiting pages; no object "
            "needs to be created. Probes use the generic fixtures and "
            "normal page visits."),
        "objects": [],
    },
    "backup-migration": {
        "label": "Backup / migration",
        "objects": [
            {
                "key": "backup",
                "label": "backup archive created by the plugin",
                "keywords": ("backup",),
                "cpt_candidates": [],
                "admin_screen": "the plugin's Backup screen > Create backup",
                "manual_fields": [
                    "Backup name: wp-audit-test-backup "
                    "(WP-AUDIT-FACTORY-BACKUP)",
                    "Include the database and the uploads folder",
                    "Wait for the backup to finish, then note its file name",
                ],
                "automation": "none",
            },
        ],
    },
    "cache": {
        "label": "Cache",
        "not_applicable_reason": (
            "Cache entries are produced by visiting pages; no object "
            "needs to be created. Probes use the generic fixtures and "
            "normal page visits."),
        "objects": [],
    },
    "duplicate-clone": {
        "label": "Duplicate / clone",
        "not_applicable_reason": (
            "Cloning probes reuse the generic fixtures (public, private "
            "and draft posts from lab.ensure_fixtures); no "
            "plugin-specific object is needed."),
        "objects": [],
    },
    "ecommerce": {
        "label": "E-commerce / product",
        "objects": [
            {
                "key": "product",
                "label": "simple product, price 9.99",
                "keywords": ("product",),
                "cpt_candidates": ["product"],
                "admin_screen": "WooCommerce > Products > Add New",
                "manual_fields": [
                    "Product name: wp-audit test product "
                    "(WP-AUDIT-FACTORY-PRODUCT)",
                    "Product type: Simple product",
                    "Regular price: 9.99",
                    "Status: Publish",
                ],
                "title": "wp-audit test product WP-AUDIT-FACTORY-PRODUCT",
                "content": "wp-audit factory dummy product "
                           "WP-AUDIT-FACTORY-PRODUCT",
                "meta": {"_price": "9.99", "_regular_price": "9.99",
                         "_stock_status": "instock"},
            },
            {
                "key": "order",
                "label": "pending order for the test product",
                "keywords": ("order", "shop_order"),
                "cpt_candidates": ["shop_order"],
                "admin_screen": "WooCommerce > Orders > Add order",
                "manual_fields": [
                    "Create an order for customer labsub "
                    "(dummy@lab.local)",
                    "Add the item: wp-audit test product "
                    "(WP-AUDIT-FACTORY-PRODUCT)",
                    "Order total: 9.99",
                    "Order status: Pending payment",
                ],
                "title": "wp-audit test order WP-AUDIT-FACTORY-ORDER",
                "content": "wp-audit factory dummy order "
                           "WP-AUDIT-FACTORY-ORDER",
                "meta": {"_order_total": "9.99"},
            },
        ],
    },
    "form": {
        "label": "Form",
        "objects": [
            {
                "key": "form",
                "label": "form with a text field and a file upload field",
                "keywords": ("form",),
                "cpt_candidates": ["wpcf7_contact_form", "wpforms",
                                   "forminator_forms", "everest_form"],
                "admin_screen": "the plugin's Forms menu > Add New",
                "manual_fields": [
                    "Form title: wp-audit test form "
                    "(WP-AUDIT-FACTORY-FORM)",
                    "Add a text field named 'message'",
                    "Add a file upload field named 'attachment'",
                    "Save the form and note its ID",
                ],
                "title": "wp-audit test form WP-AUDIT-FACTORY-FORM",
                "content": "wp-audit factory dummy form "
                           "WP-AUDIT-FACTORY-FORM",
                "meta": {},
            },
        ],
    },
    "gallery-media": {
        "label": "Gallery / media",
        "objects": [
            {
                "key": "image",
                "label": "uploaded test image (1x1 PNG)",
                "keywords": ("media", "image"),
                "cpt_candidates": [],
                "admin_screen": "Media > Add New",
                "manual_fields": [
                    "Upload any small PNG image",
                    "Title: wp-audit test image "
                    "(WP-AUDIT-FACTORY-IMAGE)",
                ],
                "media": True,
            },
            {
                "key": "gallery",
                "label": "gallery containing the test image",
                "keywords": ("gallery",),
                "cpt_candidates": ["foogallery", "ngg_gallery", "gallery"],
                "admin_screen": "the plugin's Gallery menu > Add New",
                "manual_fields": [
                    "Gallery title: wp-audit test gallery "
                    "(WP-AUDIT-FACTORY-GALLERY)",
                    "Add the image: wp-audit test image "
                    "(WP-AUDIT-FACTORY-IMAGE)",
                    "Save the gallery and note its ID",
                ],
                "title": "wp-audit test gallery WP-AUDIT-FACTORY-GALLERY",
                "content": "wp-audit factory dummy gallery "
                           "WP-AUDIT-FACTORY-GALLERY",
                "meta": {},
            },
        ],
    },
    "lms": {
        "label": "LMS / course",
        "objects": [
            {
                "key": "course",
                "label": "paid course, price 9.99",
                "keywords": ("course",),
                "cpt_candidates": ["lp_course", "courses", "sfwd-courses",
                                   "course"],
                "admin_screen": "the plugin's Courses menu > Add New",
                "manual_fields": [
                    "Course title: wp-audit test course "
                    "(WP-AUDIT-FACTORY-COURSE)",
                    "Course price: 9.99 (paid course, not free)",
                    "Status: Publish",
                ],
                "title": "wp-audit test course WP-AUDIT-FACTORY-COURSE",
                "content": "wp-audit factory dummy course "
                           "WP-AUDIT-FACTORY-COURSE -- paid content "
                           "WP-AUDIT-FACTORY-COURSE",
                "meta": {"_lp_price": "9.99", "_lp_sale_price": "9.99"},
            },
            {
                "key": "lesson",
                "label": "lesson inside the test course",
                "keywords": ("lesson",),
                "cpt_candidates": ["lp_lesson", "lessons", "sfwd-lessons",
                                   "lesson"],
                "admin_screen": "the plugin's Lessons menu > Add New",
                "manual_fields": [
                    "Lesson title: wp-audit test lesson "
                    "(WP-AUDIT-FACTORY-LESSON)",
                    "Attach it to the course: wp-audit test course "
                    "(WP-AUDIT-FACTORY-COURSE)",
                    "Status: Publish",
                ],
                "title": "wp-audit test lesson WP-AUDIT-FACTORY-LESSON",
                "content": "wp-audit factory dummy lesson "
                           "WP-AUDIT-FACTORY-LESSON",
                "meta": {},
            },
        ],
    },
    "membership": {
        "label": "Membership",
        "objects": [
            {
                "key": "level",
                "label": "membership level / plan, price 9.99",
                "keywords": ("membership", "level", "plan"),
                "cpt_candidates": ["memberpressproduct", "membership_level",
                                   "membership"],
                "admin_screen": "the plugin's Memberships menu > Add New",
                "manual_fields": [
                    "Level name: wp-audit test level "
                    "(WP-AUDIT-FACTORY-LEVEL)",
                    "Price: 9.99",
                    "Status: Publish / Active",
                ],
                "title": "wp-audit test level WP-AUDIT-FACTORY-LEVEL",
                "content": "wp-audit factory dummy membership level "
                           "WP-AUDIT-FACTORY-LEVEL",
                "meta": {"_price": "9.99"},
            },
        ],
    },
    "other": {
        "label": "Other / unknown type",
        "objects": [
            {
                "key": "object",
                "label": "the plugin's main object (whatever it manages)",
                "keywords": (),
                "cpt_candidates": [],
                "admin_screen": "the plugin's admin menu > Add New",
                "manual_fields": [
                    "Title/name: wp-audit test object "
                    "(WP-AUDIT-FACTORY-OBJECT)",
                    "Fill the required fields with dummy values",
                    "Save it and note its ID",
                ],
                "automation": "none",
            },
        ],
    },
    "page-builder": {
        "label": "Page builder",
        "objects": [
            {
                "key": "template",
                "label": "saved template / block",
                "keywords": ("template",),
                "cpt_candidates": ["elementor_library",
                                   "fl-builder-template"],
                "admin_screen": "the plugin's Templates menu > Add New",
                "manual_fields": [
                    "Template title: wp-audit test template "
                    "(WP-AUDIT-FACTORY-TEMPLATE)",
                    "Template type: Page (or Section)",
                    "Add one text block with the text 'wp-audit test'",
                    "Save the template and note its ID",
                ],
                "title": "wp-audit test template "
                         "WP-AUDIT-FACTORY-TEMPLATE",
                "content": "wp-audit factory dummy template "
                           "WP-AUDIT-FACTORY-TEMPLATE",
                "meta": {},
            },
        ],
    },
    "redirect": {
        "label": "Redirect",
        "objects": [
            {
                "key": "rule",
                "label": "redirect rule /wp-audit-redirect-test -> / (301)",
                "keywords": ("redirect", "rule"),
                "cpt_candidates": [],
                "admin_screen": "Tools > Redirection > Add new redirect",
                "manual_fields": [
                    "Source URL: /wp-audit-redirect-test "
                    "(WP-AUDIT-FACTORY-RULE)",
                    "Target URL: /",
                    "HTTP code: 301",
                ],
                "title": "wp-audit test redirect WP-AUDIT-FACTORY-RULE",
                "content": "wp-audit factory dummy redirect "
                           "WP-AUDIT-FACTORY-RULE",
                "meta": {},
            },
        ],
    },
    "security": {
        "label": "Security",
        "not_applicable_reason": (
            "Security probes use login, password-reset and session "
            "flows; no object needs to be created."),
        "objects": [],
    },
    "seo": {
        "label": "SEO",
        "not_applicable_reason": (
            "SEO probes use the generic fixtures (posts/pages) plus "
            "meta writes; no plugin-specific object is needed."),
        "objects": [],
    },
    "smtp-mail": {
        "label": "SMTP / mail",
        "not_applicable_reason": (
            "Mail probes use the plugin's test-email action; no object "
            "needs to be created."),
        "objects": [],
    },
    "social-feed": {
        "label": "Social feed",
        "objects": [
            {
                "key": "feed",
                "label": "social feed object",
                "keywords": ("feed",),
                "cpt_candidates": [],
                "admin_screen": "the plugin's Feeds menu > Add New",
                "manual_fields": [
                    "Feed title: wp-audit test feed "
                    "(WP-AUDIT-FACTORY-FEED)",
                    "Source: any public profile or channel the lab "
                    "may read (dummy data only)",
                    "Save the feed and note its ID",
                ],
                "title": "wp-audit test feed WP-AUDIT-FACTORY-FEED",
                "content": "wp-audit factory dummy feed "
                           "WP-AUDIT-FACTORY-FEED",
                "meta": {},
            },
        ],
    },
}


def type_spec(plugin_type):
    """Return the TYPE_SPECS entry for a type, or the 'other' spec."""
    return TYPE_SPECS.get(plugin_type) or TYPE_SPECS["other"]


# ---------------------------------------------------------------------------
# Lab creation attempts (each returns id/None + a short attempt note)
# ---------------------------------------------------------------------------


def _extract_created_id(item):
    """Pull a created object id out of a REST/AJAX answer, or None."""
    if isinstance(item, dict):
        if isinstance(item.get("id"), int):
            return item["id"]
        data = item.get("data")
        if isinstance(data, dict) and isinstance(data.get("id"), int):
            return data["id"]
        for key in ("form_id", "post_id", "product_id", "course_id",
                    "object_id", "inserted_id"):
            if isinstance(data, dict) and isinstance(data.get(key), int):
                return data[key]
            if isinstance(item.get(key), int):
                return item[key]
    return None


def _try_rest_create(lab_url, jar_path, route, payload):
    """POST a payload to one REST route. Return (id_or_None, note)."""
    if not route.startswith("/"):
        route = "/" + route
    status, item = _rest(lab_url, jar_path, "POST", route, payload)
    created_id = _extract_created_id(item)
    if status in (200, 201) and created_id is not None:
        return created_id, "REST %s -> HTTP %s, id %s" % (
            route, status, created_id)
    detail = ""
    if isinstance(item, dict) and item.get("code"):
        detail = " (%s: %s)" % (item.get("code"), item.get("message", ""))
    return None, "REST %s -> HTTP %s%s" % (route, status, detail)


def _try_cpt_create(lab_url, jar_path, post_type, obj_spec, canary):
    """Create one object as a custom post type via generic REST.

    Sends title/content/status + meta. When the meta block is rejected
    (unregistered meta is a 400 on many post types), retries once
    without meta. Return (id_or_None, route, note).
    """
    route = "/wp-json/wp/v2/%s" % post_type
    payload = {
        "title": obj_spec.get("title") or "wp-audit test %s %s" % (
            obj_spec.get("key", "object"), canary),
        "content": obj_spec.get("content") or canary,
        "status": "publish",
    }
    meta = obj_spec.get("meta") or {}
    if meta:
        payload["meta"] = meta
    created_id, note = _try_rest_create(lab_url, jar_path, route, payload)
    if created_id is not None:
        return created_id, route, note
    if meta:
        del payload["meta"]
        created_id, note2 = _try_rest_create(lab_url, jar_path, route,
                                             payload)
        if created_id is not None:
            return created_id, route, note2 + " (without meta)"
    return None, route, note


def _ajax_success(body):
    """Decide whether an admin-ajax answer means the create worked.

    Returns (ok, created_id_or_None). "0" / "-1" are WordPress for
    "no handler" / "bad nonce" -- always failures. A JSON answer with
    success=true (or an id) is a success; a JSON answer with
    success=false is a failure. Anything else with HTTP 200 is
    treated as inconclusive -> failure here, because the factory must
    not claim an object exists that it cannot point at.
    """
    text = (body or "").strip()
    if not text or text in ("0", "-1"):
        return False, None
    try:
        parsed = json.loads(text)
    except ValueError:
        return False, None
    if isinstance(parsed, dict):
        if parsed.get("success") is False:
            return False, None
        created_id = _extract_created_id(parsed)
        if parsed.get("success") is True or created_id is not None:
            return True, created_id
        return False, None
    if isinstance(parsed, int):
        return True, parsed
    return False, None


def _try_ajax_create(lab_url, jar_path, action, fields, admin_page=None):
    """POST one admin-ajax create action. Return (id_or_None, note).

    Harvests the admin nonce from admin_page when given (the action's
    own nonce via admin_nonce_from_page); without a nonce the call is
    still attempted once, since some handlers do not check one.
    """
    nonce = None
    if admin_page:
        try:
            nonce = admin_nonce_from_page(lab_url, jar_path, admin_page,
                                          action)
        except Exception:
            nonce = None
    status, body = admin_ajax(lab_url, jar_path, action, fields,
                              nonce=nonce)
    ok, created_id = _ajax_success(body)
    if ok and created_id is not None:
        return created_id, "AJAX %s -> HTTP %s, id %s%s" % (
            action, status, created_id,
            " (nonce harvested)" if nonce else " (no nonce)")
    if ok:
        # The handler reported success but returned no id, so the
        # factory cannot point any probe at the object -- count it as
        # a failure, not a silent success.
        return None, ("AJAX %s -> HTTP %s: handler reported success but "
                      "returned no id -- object cannot be referenced"
                      % (action, status))
    return None, "AJAX %s -> HTTP %s, nonce %s, body %.80s" % (
        action, status, "yes" if nonce else "no", (body or "").strip())


def _find_existing(lab_url, jar_path, obj_spec, discovered_cpts, state,
                   slug, plugin_type):
    """Find an already-created equivalent object, or None.

    Order: (1) search by canary marker across candidate CPTs and the
    media library; (2) trust a checkpoint record for objects that live
    in custom tables (redirect rules, membership levels) where no
    marker search is possible, after verifying the recorded id still
    answers on its recorded route when one exists.
    Returns (id, route_or_None).
    """
    canary = canary_for(obj_spec.get("key") or "object")
    cpts = _cpt_candidates(obj_spec, discovered_cpts)
    for post_type in cpts:
        found = _find_post_by_marker(lab_url, jar_path, canary, post_type)
        if found is not None:
            return found, "/wp-json/wp/v2/%s" % post_type
    if obj_spec.get("media"):
        query = urllib.parse.urlencode({"search": canary, "per_page": 10})
        status, items = _rest(lab_url, jar_path, "GET",
                              "/wp-json/wp/v2/media?" + query)
        if status == 200 and isinstance(items, list):
            for item in items:
                title = ""
                if isinstance(item.get("title"), dict):
                    title = item["title"].get("rendered", "")
                if canary in title or canary in str(item.get("slug", "")):
                    return item["id"], "/wp-json/wp/v2/media"
    # Checkpoint record (custom-table objects cannot be searched).
    record = None
    if isinstance(state, dict):
        record = ((state.get("factory") or {}).get("objects") or {}).get(
            obj_spec.get("key"))
    if isinstance(record, dict) and isinstance(record.get("id"), int):
        route = record.get("route")
        if route:
            status, _item = _rest(lab_url, jar_path, "GET",
                                  "%s/%s" % (route, record["id"]))
            if status == 200:
                return record["id"], route
            return None
        return record["id"], None
    return None


def _ensure_one_object(lab_url, jar_path, slug, plugin_type, obj_spec,
                       discovered_cpts, entry_points, static_root, state):
    """Create (or reuse) one object. Return (record, manual_or_None)."""
    key = obj_spec.get("key") or "object"
    canary = canary_for(key)
    record = {"key": key, "label": obj_spec.get("label", key),
              "canary": canary, "created": False, "reused": False,
              "method": None, "id": None, "route": None, "detail": "",
              "attempts": []}
    attempts = []

    def _fail(note):
        attempts.append(note)
        record["attempts"] = attempts

    # --- 0. reuse an equivalent object that already exists -----------
    try:
        existing = _find_existing(lab_url, jar_path, obj_spec,
                                  discovered_cpts, state, slug, plugin_type)
    except Exception as exc:
        existing = None
        _fail("cache search failed: %s" % exc)
    if existing is not None:
        found_id, found_route = existing
        record.update({"id": found_id, "reused": True, "method": "reused",
                       "route": found_route,
                       "detail": "reused existing object with canary %s"
                                 % canary})
        return record, None

    # --- manual-only objects skip automation entirely -----------------
    if obj_spec.get("automation") == "none":
        _fail("no automated creation method for this object type")
        return record, render_manual_instruction(
            slug, plugin_type, obj_spec, attempts)

    # --- media upload (gallery image) ---------------------------------
    if obj_spec.get("media"):
        try:
            status, item = rest_upload_media(
                lab_url, jar_path, DUMMY_PNG_NAME, DUMMY_PNG_BYTES,
                mime="image/png", title=canary)
            created_id = _extract_created_id(item)
            if status in (200, 201) and created_id is not None:
                record.update({"id": created_id, "created": True,
                               "method": "rest-media",
                               "route": "/wp-json/wp/v2/media",
                               "detail": "uploaded %s" % DUMMY_PNG_NAME})
                return record, None
            _fail("REST media upload -> HTTP %s" % status)
        except Exception as exc:
            _fail("REST media upload failed: %s" % exc)

    # --- 1. plugin REST routes discovered from static entry points ----
    for entry in _ranked_entries(entry_points, obj_spec, ("rest",)):
        route = entry.get("name") or ""
        body = _handler_body(static_root, entry)
        fields, skipped = fields_payload(infer_fields(body), canary)
        if not fields:
            fields = {"title": obj_spec.get("title")
                      or "wp-audit test %s %s" % (key, canary),
                      "content": obj_spec.get("content") or canary,
                      "status": "publish"}
        if skipped:
            _fail("REST %s: skipped file fields %s (need multipart)"
                  % (route, ", ".join(skipped)))
        try:
            created_id, note = _try_rest_create(lab_url, jar_path, route,
                                                fields)
        except Exception as exc:
            created_id, note = None, "REST %s failed: %s" % (route, exc)
        _fail(note)
        if created_id is not None:
            record.update({"id": created_id, "created": True,
                           "method": "rest-plugin", "route": route,
                           "detail": note})
            return record, None

    # --- 1b. known plugin REST routes from the type spec --------------
    for candidate in obj_spec.get("rest_candidates") or []:
        route = candidate.get("route") or ""
        payload = dict(candidate.get("payload") or {})
        payload.setdefault("title", obj_spec.get("title")
                           or "wp-audit test %s %s" % (key, canary))
        try:
            created_id, note = _try_rest_create(lab_url, jar_path, route,
                                                payload)
        except Exception as exc:
            created_id, note = None, "REST %s failed: %s" % (route, exc)
        _fail(note)
        if created_id is not None:
            record.update({"id": created_id, "created": True,
                           "method": "rest-plugin", "route": route,
                           "detail": note})
            return record, None

    # --- 3. custom post type creation via REST (with meta) ------------
    for post_type in _cpt_candidates(obj_spec, discovered_cpts):
        try:
            created_id, route, note = _try_cpt_create(
                lab_url, jar_path, post_type, obj_spec, canary)
        except Exception as exc:
            created_id, route, note = (
                None, "/wp-json/wp/v2/%s" % post_type,
                "CPT %s failed: %s" % (post_type, exc))
        _fail(note)
        if created_id is not None:
            record.update({"id": created_id, "created": True,
                           "method": "rest-cpt", "route": route,
                           "detail": note})
            return record, None

    # --- 2. admin AJAX handlers discovered from static entry points ---
    ajax_entries = _ranked_entries(entry_points, obj_spec, ("ajax-auth",))
    if not ajax_entries and static_root:
        # No static entry points were passed: fall back to scanning the
        # source for wp_ajax_ actions directly.
        for found in discover_ajax_actions(static_root):
            score = _candidate_score(found.get("action") or "",
                                     obj_spec.get("keywords") or (),
                                     require_create=True)
            if score > 0:
                ajax_entries.append({"type": "ajax-auth",
                                     "name": found.get("action"),
                                     "callback": found.get("callback"),
                                     "file": found.get("file")})
    for entry in ajax_entries:
        action = entry.get("name") or ""
        body = _handler_body(static_root, entry)
        fields, skipped = fields_payload(infer_fields(body), canary)
        if not fields:
            fields = {"title": obj_spec.get("title")
                      or "wp-audit test %s %s" % (key, canary)}
        if skipped:
            _fail("AJAX %s: skipped file fields %s (need multipart)"
                  % (action, ", ".join(skipped)))
        try:
            created_id, note = _try_ajax_create(
                lab_url, jar_path, action, fields,
                admin_page=obj_spec.get("admin_page"))
        except Exception as exc:
            created_id, note = None, "AJAX %s failed: %s" % (action, exc)
        _fail(note)
        if created_id is not None:
            record.update({"id": created_id, "created": True,
                           "method": "ajax",
                           "detail": note})
            return record, None

    # --- 2b. known admin-ajax actions from the type spec --------------
    for candidate in obj_spec.get("ajax_candidates") or []:
        action = candidate.get("action") or ""
        fields = dict(candidate.get("fields") or {})
        try:
            created_id, note = _try_ajax_create(
                lab_url, jar_path, action, fields,
                admin_page=obj_spec.get("admin_page"))
        except Exception as exc:
            created_id, note = None, "AJAX %s failed: %s" % (action, exc)
        _fail(note)
        if created_id is not None:
            record.update({"id": created_id, "created": True,
                           "method": "ajax", "detail": note})
            return record, None

    # --- nothing worked: guided-manual instruction, audit continues ---
    return record, render_manual_instruction(
        slug, plugin_type, obj_spec, attempts)


# ---------------------------------------------------------------------------
# Public entry point (wired into the audit flow by the coordinator)
# ---------------------------------------------------------------------------


def ensure_type_fixtures(lab_url, admin_cookies, plugin_type, slug,
                         static_data=None, static_root=None, state=None):
    """Create (or reuse) the plugin type's key objects in the lab.

    Args:
        lab_url: lab base URL (localhost only -- the safety lock in
            lab.py rejects anything else).
        admin_cookies: admin cookie jar path, or a {role: path} dict
            (same shapes lab._cookie_jar_path accepts).
        plugin_type: one of the 16 types in data/plugin_profiles.json
            (e.g. "form", "ecommerce", "lms"). Unknown values fall back
            to the "other" spec.
        slug: plugin slug (used in canary markers, cache keys and the
            resume command of manual instructions).
        static_data: dict from static.analyze() -- its "entry_points"
            are used to discover the plugin's own create routes and
            AJAX actions. Optional.
        static_root: extracted plugin source directory -- used to
            discover custom post types (register_post_type), AJAX
            actions, and handler field names. Optional.
        state: audit checkpoint state dict (mutated in place when
            given). The factory records state["factory"] so a re-audit
            reuses what was already created instead of duplicating it.

    Returns a dict:
        {"plugin_type": ..., "slug": ...,
         "objects": {key: {"key","label","canary","created","reused",
                           "method","id","route","detail","attempts"}},
         "manual": [guided-manual instruction dicts],
         "not_applicable": [{"type","reason"}],
         "errors": [strings]}

    NEVER raises for a single object that cannot be created -- that
    object becomes a guided-manual instruction and the audit continues
    with the probes that do not need it. (A non-localhost lab_url
    still raises ValueError: that is the safety lock, not an object
    failure.)
    """
    _require_local(lab_url)
    jar_path = _cookie_jar_path(admin_cookies)
    plugin_type = (plugin_type or "other").strip().lower()
    spec = type_spec(plugin_type)
    result = {"plugin_type": plugin_type, "slug": slug, "objects": {},
              "manual": [], "not_applicable": [], "errors": []}

    if spec.get("not_applicable_reason"):
        result["not_applicable"].append(
            {"type": plugin_type,
             "reason": spec["not_applicable_reason"]})
        if isinstance(state, dict):
            state["factory"] = {
                "plugin_type": plugin_type,
                "objects": {},
                "manual": [],
                "not_applicable": list(result["not_applicable"]),
            }
        return result

    discovered_cpts = []
    if static_root:
        try:
            discovered_cpts = discover_post_types(static_root)
        except Exception as exc:
            result["errors"].append(
                "post-type discovery failed: %s" % exc)
    entry_points = []
    if isinstance(static_data, dict):
        entry_points = static_data.get("entry_points") or []

    for obj_spec in spec.get("objects") or []:
        try:
            record, manual = _ensure_one_object(
                lab_url, jar_path, slug, plugin_type, obj_spec,
                discovered_cpts, entry_points, static_root, state)
        except Exception as exc:
            # One object must never take the audit down.
            record = {"key": obj_spec.get("key") or "object",
                      "label": obj_spec.get("label", "object"),
                      "canary": canary_for(obj_spec.get("key")
                                           or "object"),
                      "created": False, "reused": False, "method": None,
                      "id": None, "route": None,
                      "detail": "factory error: %s" % exc,
                      "attempts": ["factory error: %s" % exc]}
            manual = render_manual_instruction(
                slug, plugin_type, obj_spec, record["attempts"])
        result["objects"][record["key"]] = record
        if manual is not None:
            result["manual"].append(manual)

    if isinstance(state, dict):
        state["factory"] = {
            "plugin_type": plugin_type,
            "objects": {
                key: {"id": rec.get("id"), "method": rec.get("method"),
                      "route": rec.get("route"),
                      "canary": rec.get("canary"),
                      "created": rec.get("created"),
                      "reused": rec.get("reused")}
                for key, rec in result["objects"].items()
            },
            "manual": result["manual"],
            "not_applicable": result["not_applicable"],
        }
    return result
