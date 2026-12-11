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


_CREATE_POSTS_DENIED = re.compile(
    r"['\"]create_posts['\"]\s*=>\s*['\"]do_not_allow['\"]")
_SHOW_UI_FALSE = re.compile(
    r"['\"]show_ui['\"]\s*=>\s*false\b", re.IGNORECASE)


def _non_creatable_reason(args_text):
    """Why a register_post_type args block is not creatable by hand.

    Returns "" when the type looks creatable. A type is NOT
    creatable when its args say 'create_posts' => 'do_not_allow'
    (the type is created programmatically only -- e.g. an internal
    validation-log type with no Add New screen) or an explicit
    'show_ui' => false (no admin UI to create it from). Either
    quote style and either array syntax (array() or []) match.
    """
    text = args_text or ""
    if _CREATE_POSTS_DENIED.search(text):
        return "create_posts do_not_allow"
    if _SHOW_UI_FALSE.search(text):
        return "show_ui false"
    return ""


def discover_post_types(source_root, excluded=None):
    """Find custom post type slugs from register_post_type() calls.

    Reads PHP files under source_root (no network). Returns a sorted
    list of CREATABLE slugs. Types that cannot be created by hand
    are left out: their registration args are read (up to the next
    register_post_type call or 3000 chars, whichever comes first)
    and a type with 'create_posts' => 'do_not_allow' or an explicit
    'show_ui' => false is skipped -- asking the user to create one
    by hand would be a dead end. When `excluded` is a list,
    {"slug": ..., "reason": ...} dicts are appended for the skipped
    types so the caller can say why in the audit log/report.
    Used so the factory tries the plugin's own post types instead
    of guessing them.
    """
    pattern = re.compile(
        r"register_post_type\s*\(\s*['\"]([A-Za-z0-9_\-]+)['\"]")
    found = set()
    skipped = set()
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
                slug = match.group(1)
                if slug in found or slug in skipped:
                    continue
                window = content[match.end():match.end() + 3000]
                cut = window.find("register_post_type")
                if cut >= 0:
                    window = window[:cut]
                # No comma after the slug means no args array at all
                # (register_post_type('slug')) -- nothing to judge.
                args_text = window if window.lstrip().startswith(",") \
                    else ""
                reason = _non_creatable_reason(args_text)
                if reason:
                    skipped.add(slug)
                    if isinstance(excluded, list):
                        excluded.append({"slug": slug,
                                         "reason": reason})
                    continue
                found.add(slug)
    found -= skipped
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


def _candidate_score(name, object_keywords, require_create=True,
                     methods=None):
    """Score how likely a route/action name creates the wanted object.

    0 = not a candidate. +2 for a create keyword, +2 for an object
    keyword. REST/AJAX candidates need a create keyword; CPT slugs
    only need an object keyword. A REST route that accepts POST is
    create-capable by method, not just by name -- otherwise the real
    create endpoint (e.g. POST /redirection/v1/redirect, whose name
    carries no create keyword) scores 0 and is never tried while
    unrelated import routes are.
    """
    text = _normalize(name)
    has_create = any(_contains_word(text, kw) for kw in CREATE_KEYWORDS)
    if "POST" in (methods or []):
        has_create = True
    has_object = any(_contains_word(text, kw) for kw in object_keywords)
    if require_create and not has_create:
        return 0
    if not has_create and not has_object:
        return 0
    return (2 if has_create else 0) + (2 if has_object else 0)


def _looks_like_rest_route(name):
    """True when a static REST route name is a real path, not a PHP
    expression. Static analysis sometimes records the route as the
    raw source fragment (e.g. $this->namespace/' . $this->rest_base
    for a controller that builds its route dynamically) -- that is
    not a route the factory can POST to, and attempting it only
    produces a meaningless failure plus a manual step for an object
    that cannot be created that way. A real route never contains $,
    quotes or whitespace.
    """
    text = (name or "").strip()
    if not text:
        return False
    if any(ch in text for ch in ("$", "'", '"')):
        return False
    if any(ch.isspace() for ch in text):
        return False
    return True


# Handler names that guard or update existing data instead of creating
# a new lab object. VaultPress registers wp_ajax_aioseop_ajax_save_meta
# with callback protect_aioseo_ajax purely to protect All in One SEO;
# the word "save" alone must not invent a VaultPress object.
_GUARD_CALLBACK_PREFIXES = (
    "protect_", "guard_", "verify_", "check_", "validate_",
    "sanitize_", "hotfix_", "block_",
)
_UPDATE_ONLY_WORDS = (
    "save_meta", "save_settings", "update_settings", "save_options",
    "update_options", "dismiss_notice", "save_post_meta",
    # Settings popups (Forminator save_*_popup) update existing
    # settings; they never create the lab object, and trying every
    # one only floods the log with "not allowed" answers.
    "_popup", "save_permissions", "save_template",
    "save_appearance", "create_appearance_preset",
)
_CREATE_EVIDENCE = (
    "wp_insert_post", "wp_insert_user", "wp_insert_term",
    "wp_insert_attachment", "media_handle_upload",
    "media_handle_sideload", "->insert(", "::create(", "->create(",
    "insert_post", "create_post", "create_item", "insert_item",
)


def _is_guard_or_update_entry(entry):
    """True for guard/hotfix hooks and update-only handlers."""
    callback = str((entry or {}).get("callback") or "").lower()
    short = re.split(r"[:>]+", callback)[-1].strip()
    if short.startswith(_GUARD_CALLBACK_PREFIXES):
        return True
    name = str((entry or {}).get("name") or "").lower()
    name = re.sub(r"[-/]+", "_", name)
    return any(word in name for word in _UPDATE_ONLY_WORDS)


def _handler_creates_object(body):
    """True when handler source contains a real creation operation."""
    text = body or ""
    return any(marker in text for marker in _CREATE_EVIDENCE)


def _ranked_entries(entry_points, obj_spec, wanted_types,
                    static_root=None):
    """Static entry points ranked as create candidates for one object.

    Returns entries sorted by score, highest first. REST entries whose
    name is a PHP expression rather than a route path are skipped.
    Guard/hotfix hooks and update-only handlers are never candidates.
    For automation="none" specs (no known object, e.g. type "other")
    a name alone is not evidence an object exists: the handler body
    must contain a real creation operation, otherwise the plugin has
    no lab object and the caller records not_applicable instead of
    inventing one and falling back to manual steps.
    """
    keywords = obj_spec.get("keywords") or ()
    discovery_only = obj_spec.get("automation") == "none"
    ranked = []
    for entry in entry_points or []:
        if not isinstance(entry, dict):
            continue
        if entry.get("type") not in wanted_types:
            continue
        name = entry.get("name") or ""
        if entry.get("type") == "rest" and \
                not _looks_like_rest_route(name):
            continue
        if _is_guard_or_update_entry(entry):
            continue
        score = _candidate_score(name, keywords, require_create=True,
                                 methods=entry.get("methods"))
        if score <= 0:
            continue
        # AJAX names are weak evidence (any save_* hook qualifies);
        # a namespaced REST route accepting POST is a real endpoint
        # the plugin itself registered for creation.
        if discovery_only and entry.get("type") == "ajax-auth" \
                and not _handler_creates_object(
                    _handler_body(static_root, entry)):
            continue
        ranked.append((score, entry))
    ranked.sort(key=lambda item: -item[0])
    return [entry for _score, entry in ranked]


def _cpt_candidates(obj_spec, discovered_cpts):
    """Ordered CPT slugs to try: discovered ones matching the object
    keywords first, then the spec's known candidates."""
    keywords = obj_spec.get("keywords") or ()
    ordered = []
    for slug in discovered_cpts or []:
        # No keywords (the "other" spec): every CPT the plugin itself
        # registers IS its object -- match all of them, not none.
        # Without this, a mistyped plugin's CPT scores 0 and the
        # discovery fallback in _ensure_one_object never gets to try it.
        if not keywords or _candidate_score(
                slug, keywords, require_create=False) > 0:
            ordered.append(slug)
    for slug in obj_spec.get("cpt_candidates") or []:
        if slug not in ordered:
            ordered.append(slug)
    return ordered


# ---------------------------------------------------------------------------
# Guided-manual instructions (pure -- printable in report + verbose log)
# ---------------------------------------------------------------------------


def render_manual_instruction(slug, plugin_type, obj_spec, attempts=None,
                              lab_url=None):
    """Build a guided-manual instruction dict for one uncreated object.

    Pure function. ``attempts`` is a list of short "method: outcome"
    strings describing what automation already tried, so the user can
    see nothing was skipped silently.

    The steps are a COMPLETE tutorial, not shorthand: each step says
    exactly where to click and what to type, including where the new
    object's ID shows up afterwards -- the part a short "note its ID"
    leaves the reader guessing. ``lab_url`` (when given) turns the
    first step into a clickable address instead of "the lab admin".
    """
    key = obj_spec.get("key") or "object"
    canary = canary_for(key)
    label = obj_spec.get("label", key)
    admin_url = ((lab_url or "").rstrip("/") + "/wp-admin/"
                 if lab_url else "the lab admin (wp-admin)")
    steps = [
        "Why this is needed: the audit needs one %s in the lab, so the "
        "dynamic probes have a real object to test against. Without "
        "it, the probes that need this object are skipped -- the audit "
        "still runs." % label,
        "1. Open the lab admin: %s -- log in as the lab admin if it "
        "asks." % admin_url,
        "2. Go to: %s." % obj_spec.get("admin_screen",
                                       "the plugin's admin menu"),
        "3. Click Add New.",
        "4. Fill in these fields (dummy values are fine -- this is "
        "lab-only test data):",
    ]
    for field in obj_spec.get("manual_fields") or []:
        steps.append("  - %s" % field)
    steps.append("  The title/name MUST carry the canary marker %s "
                 "exactly as written above -- that marker is how the "
                 "factory finds this object again on the next run. Do "
                 "not change it." % canary)
    steps.append("5. Click Publish (or Save / Update) -- the object is "
                 "created.")
    steps.append("6. Find its ID: after saving, look at the browser "
                 "address bar -- it shows something like "
                 "post.php?post=123 -- the number after post= is the "
                 "ID. (If the edit screen shows no number, open the "
                 "object's list page and hover its title: the link "
                 "preview ends in post=123.)")
    steps.append("7. Resume the audit with: wp-audit retest %s" % slug)
    steps.append("If you skip this step: nothing breaks -- the audit "
                 "continues without the object, and the probes that "
                 "need it are skipped instead of run.")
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
             % (result.get("plugin_type") or result.get("theme_type"))]
    objects = result.get("objects") or {}
    if not objects:
        lines.append("  (no objects for this type)")
    for key, record in objects.items():
        if record.get("id") is not None:
            lines.append("  %s: %s (id %s, via %s%s)"
                         % (key, record.get("label"),
                            record.get("id"), record.get("method"),
                            ", reused" if record.get("reused") else ""))
        elif record.get("not_applicable"):
            # No object exists for this type (e.g. AMP) -- not a
            # failure, and not a manual step. The reason is printed
            # once more in the "Not applicable" section below.
            lines.append("  %s: no lab object needed for this type" % key)
        else:
            first_error = ""
            for instruction in result.get("manual") or []:
                if instruction.get("object_key") == key:
                    attempts = instruction.get("attempts") or []
                    if attempts:
                        first_error = " -- first error: %s" % attempts[0]
                    break
            lines.append("  %s: NOT created%s -- autonomous creation "
                         "exhausted; probes needing it are skipped "
                         "(coverage gap, no manual step)"
                         % (key, first_error))
        for note in record.get("setup") or []:
            lines.append("    setup: %s" % note)
        if not record.get("not_applicable"):
            # The exclusion is already in the "Not applicable"
            # reason above when the record is not_applicable, so
            # only print it here for objects that still got a
            # manual step from another path.
            for skipped in record.get("skipped_cpts") or []:
                lines.append("    skipped non-creatable CPT '%s' (%s)"
                             % (skipped.get("slug"),
                                skipped.get("reason")))
    for name, record in (result.get("shortcodes") or {}).items():
        if record.get("id") is not None:
            lines.append("  shortcode [%s]: seeded post id %s (%s)"
                         % (name, record.get("id"),
                            "reused" if record.get("reused")
                            else "created"))
        else:
            lines.append("  shortcode [%s]: NOT seeded -- %s"
                         % (name, record.get("detail", "")))
    for item in result.get("not_applicable") or []:
        lines.append("  Not applicable: %s" % item.get("reason"))
    # Autonomous spec: never print a manual tutorial into the log.
    # Uncreated objects are a coverage gap with their attempts listed,
    # so the failure is visible without asking the user to build
    # fixtures by hand.
    for instruction in result.get("manual") or []:
        lines.append("")
        lines.append("  Unresolved fixture: %s"
                     % (instruction.get("object_label")
                        or instruction.get("object_key") or "object"))
        for attempt in instruction.get("attempts") or []:
            lines.append("    - %s" % attempt)
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Shortcode seeded fixtures (pure helpers + lab creation)
# ---------------------------------------------------------------------------
#
# Shortcode entry points are not HTTP endpoints, so the binder cannot
# probe them directly -- unless the lab holds a seeded post whose
# content renders the shortcode. These helpers build that post:
# "[name title="<canary>"]" (plus caller-supplied attributes), so a
# rendered page that echoes the canary proves the shortcode ran.
# The binder maps a shortcode entry to a GET of the seeded post when
# a fixture exists (binder.build_target_map, shortcode_fixtures).


def shortcode_canary(shortcode_name):
    """Canary marker for one shortcode fixture post."""
    return canary_for("shortcode-%s" % (shortcode_name or "shortcode"))


def shortcode_fixture_attrs(shortcode_name, canary=""):
    """Default attributes for a seeded shortcode fixture.

    Pure function. One canary-bearing attribute ("title") so the
    rendered output can be attributed back to the fixture; unknown
    attributes are ignored by most shortcodes, so this stays safe
    for shortcodes that take no attributes at all. Pass explicit
    attrs to shortcode_fixture_content when the shortcode needs
    specific ones (e.g. ids="1,2" for a gallery).
    """
    marker = canary or shortcode_canary(shortcode_name)
    return {"title": marker}


def shortcode_fixture_content(shortcode_name, attrs=None, canary=""):
    """Content of the seeded post: "[name attr=\"...\" ...]". Pure.

    ``attrs`` is a {name: value} dict (None = the default
    canary-bearing attributes). Attribute values have their double
    quotes stripped so the shortcode tag stays well-formed.
    """
    name = str(shortcode_name or "").strip().strip("[]")
    if attrs is None:
        attrs = shortcode_fixture_attrs(name, canary)
    bits = []
    for key, value in (attrs or {}).items():
        bits.append('%s="%s"' % (key, str(value).replace('"', "")))
    suffix = (" " + " ".join(bits)) if bits else ""
    return "[%s%s]" % (name, suffix)


# ---------------------------------------------------------------------------
# Per-type specs (the 70 types from data/plugin_profiles.json)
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
                # Exact create call for Redirection (the redirect-type
                # plugin): POST /redirection/v1/redirect. Payload fields
                # verified against Red_Item::create / Red_Item_Sanitize
                # in redirection 5.10.1 -- url + action_data.url +
                # action_code 301 (+ action_type/match_type 'url') and
                # group_id of an EXISTING group. The handler returns
                # the whole redirect list, so the created id comes
                # from the list item matching the payload url (see
                # _extract_created_id).
                # A redirect needs an EXISTING group: the lab's
                # Redirection setup wizard may never have run, so the
                # default group 1 may not exist (route_create then
                # answers "Invalid group when creating redirect").
                # Create (or reuse) a canary group first and thread
                # its id into the redirect payload as {setup.group_id}.
                "setup_candidates": [
                    {
                        "route": "/wp-json/redirection/v1/group",
                        "payload": {
                            "name": "wp-audit test group "
                                    "WP-AUDIT-FACTORY-RULE",
                            "moduleId": 1,
                        },
                        "lookup": True,
                        "expect": {
                            "name": "wp-audit test group "
                                    "WP-AUDIT-FACTORY-RULE",
                        },
                        "capture": "group_id",
                    },
                ],
                "rest_candidates": [
                    {
                        "route": "/wp-json/redirection/v1/redirect",
                        "payload": {
                            "url": "/wp-audit-redirect-test",
                            "title": "wp-audit test redirect "
                                     "WP-AUDIT-FACTORY-RULE",
                            "action_data": {"url": "/"},
                            "action_code": 301,
                            "action_type": "url",
                            "match_type": "url",
                            "group_id": "{setup.group_id}",
                        },
                    },
                ],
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
    "accessibility": {
        "label": "Accessibility",
        "not_applicable_reason": (
            "Accessibility probes use page output and settings; no object needs",
            "to be created."
        ),
        "objects": [],
    },
    "advertising": {
        "label": "Advertising",
        "objects": [
            {
                "key": 'ad',
                "label": 'advertisement (banner ad)',
                "keywords": ('ad', 'advert'),
                "cpt_candidates": ['ad', 'advert', 'ads'],
                "admin_screen": "the plugin's Ads menu > Add New",
                "manual_fields": ['Ad title: wp-audit test ad (WP-AUDIT-FACTORY-AD)', 'Ad type: Banner / HTML', 'Ad code: <p>wp-audit test ad</p>', 'Status: Publish'],
                "title": 'wp-audit test ad WP-AUDIT-FACTORY-AD',
                "content": 'wp-audit factory dummy ad WP-AUDIT-FACTORY-AD',
                "meta": {},
            },
        ],
    },
    "affiliate": {
        "label": "Affiliate",
        "objects": [
            {
                "key": 'link',
                "label": 'affiliate link / creative',
                "keywords": ('affiliate', 'link'),
                "cpt_candidates": [],
                "admin_screen": "the plugin's Affiliates menu > Add New",
                "manual_fields": ['Link name: wp-audit test link (WP-AUDIT-FACTORY-LINK)', 'Target URL: https://lab.local/test', 'Save the link and note its ID'],
                "automation": 'none',
            },
        ],
    },
    "ai": {
        "label": "AI",
        "not_applicable_reason": (
            "AI probes use chat/completion endpoints; no object needs to be",
            "created."
        ),
        "objects": [],
    },
    "antispam": {
        "label": "Antispam",
        "not_applicable_reason": (
            "Antispam probes use comment/login flows; no object needs to be",
            "created."
        ),
        "objects": [],
    },
    "api": {
        "label": "API",
        "not_applicable_reason": (
            "API probes use the plugin's own endpoints; no object needs to be",
            "created."
        ),
        "objects": [],
    },
    "auctions": {
        "label": "Auctions",
        "objects": [
            {
                "key": 'auction',
                "label": 'auction product, starting bid 9.99',
                "keywords": ('auction', 'bid'),
                "cpt_candidates": ['product', 'auction'],
                "admin_screen": 'WooCommerce > Products > Add New (Auction type)',
                "manual_fields": ['Product name: wp-audit test auction (WP-AUDIT-FACTORY-AUCTION)', 'Product type: Auction', 'Starting bid: 9.99', 'Status: Publish'],
                "title": 'wp-audit test auction WP-AUDIT-FACTORY-AUCTION',
                "content": 'wp-audit factory dummy auction WP-AUDIT-FACTORY-AUCTION',
                "meta": {'_price': '9.99', '_regular_price': '9.99'},
            },
        ],
    },
    "auth": {
        "label": "Auth",
        "not_applicable_reason": (
            "Auth probes use login, registration and reset flows; no object needs",
            "to be created."
        ),
        "objects": [],
    },
    "automation": {
        "label": "Automation",
        "objects": [
            {
                "key": 'recipe',
                "label": 'automation recipe (trigger + action)',
                "keywords": ('recipe', 'automation'),
                "cpt_candidates": ['uo-recipe', 'recipe', 'automation'],
                "admin_screen": "the plugin's Automations menu > Add New",
                "manual_fields": ['Recipe title: wp-audit test recipe (WP-AUDIT-FACTORY-RECIPE)', 'Trigger: user logs in', 'Action: send an email to dummy@lab.local', 'Status: Publish / Active'],
                "title": 'wp-audit test recipe WP-AUDIT-FACTORY-RECIPE',
                "content": 'wp-audit factory dummy recipe WP-AUDIT-FACTORY-RECIPE',
                "meta": {},
            },
        ],
    },
    "booking": {
        "label": "Booking",
        "objects": [
            {
                "key": 'appointment',
                "label": 'appointment / booking slot',
                "keywords": ('booking', 'appointment'),
                "cpt_candidates": ['appointment', 'booking', 'bookings', 'mphb_booking'],
                "admin_screen": "the plugin's Bookings menu > Add New",
                "manual_fields": ['Booking title: wp-audit test booking (WP-AUDIT-FACTORY-APPOINTMENT)', 'Date: 2026-01-01, time 12:00', 'Customer: labsub (dummy@lab.local)', 'Status: Confirmed / Publish'],
                "title": 'wp-audit test booking WP-AUDIT-FACTORY-APPOINTMENT',
                "content": 'wp-audit factory dummy booking WP-AUDIT-FACTORY-APPOINTMENT',
                "meta": {},
            },
        ],
    },
    "comments": {
        "label": "Comments",
        "not_applicable_reason": (
            "Comment probes use the generic fixtures (posts) plus comment",
            "submission; no object needs to be created."
        ),
        "objects": [],
    },
    "community": {
        "label": "Community",
        "objects": [
            {
                "key": 'group',
                "label": 'community group (private)',
                "keywords": ('group',),
                "cpt_candidates": ['bp_group', 'group'],
                "admin_screen": "the plugin's Groups menu > Add New",
                "manual_fields": ['Group name: wp-audit test group (WP-AUDIT-FACTORY-GROUP)', 'Group type: Private', 'Description: wp-audit test group', 'Save the group and note its ID'],
                "title": 'wp-audit test group WP-AUDIT-FACTORY-GROUP',
                "content": 'wp-audit factory dummy group WP-AUDIT-FACTORY-GROUP',
                "meta": {},
            },
        ],
    },
    "content-types": {
        "label": "Content Types",
        "objects": [
            {
                "key": 'posttype',
                "label": 'custom post type definition',
                "keywords": ('posttype', 'post type'),
                "cpt_candidates": [],
                "admin_screen": "the plugin's Post Types menu > Add New",
                "manual_fields": ['Post type name: wp_audit_test (WP-AUDIT-FACTORY-POSTTYPE)', 'Label: wp-audit test type', 'Show in REST API: Yes', 'Save the post type and note its slug'],
                "automation": 'none',
            },
        ],
    },
    "crm": {
        "label": "CRM",
        "objects": [
            {
                "key": 'contact',
                "label": 'CRM contact / lead',
                "keywords": ('contact', 'lead'),
                "cpt_candidates": ['contact', 'lead', 'crm_contact'],
                "admin_screen": "the plugin's Contacts menu > Add New",
                "manual_fields": ['Contact name: wp-audit test contact (WP-AUDIT-FACTORY-CONTACT)', 'Email: dummy@lab.local', 'Status: Lead', 'Save the contact and note its ID'],
                "title": 'wp-audit test contact WP-AUDIT-FACTORY-CONTACT',
                "content": 'wp-audit factory dummy contact WP-AUDIT-FACTORY-CONTACT',
                "meta": {'_email': 'dummy@lab.local'},
            },
        ],
    },
    "custom-fields": {
        "label": "Custom Fields",
        "objects": [
            {
                "key": 'fieldgroup',
                "label": 'custom field group with a text field',
                "keywords": ('field', 'fieldgroup'),
                "cpt_candidates": ['acf-field-group', 'field-group'],
                "admin_screen": "the plugin's Field Groups menu > Add New",
                "manual_fields": ['Field group title: wp-audit test fields (WP-AUDIT-FACTORY-FIELDGROUP)', "Add a text field named 'wp_audit_test'", 'Show the group on posts', 'Save the group and note its ID'],
                "title": 'wp-audit test fields WP-AUDIT-FACTORY-FIELDGROUP',
                "content": 'wp-audit factory dummy field group WP-AUDIT-FACTORY-FIELDGROUP',
                "meta": {},
            },
        ],
    },
    "dev-tools": {
        "label": "Dev Tools",
        "not_applicable_reason": (
            "Developer-tool probes use logs, debug output and snippet screens; no",
            "object needs to be created."
        ),
        "objects": [],
    },
    "directory-listings": {
        "label": "Directory Listings",
        "objects": [
            {
                "key": 'listing',
                "label": 'directory listing (business)',
                "keywords": ('listing', 'directory'),
                "cpt_candidates": ['listing', 'listings', 'business', 'directory_listing'],
                "admin_screen": "the plugin's Listings menu > Add New",
                "manual_fields": ['Listing title: wp-audit test listing (WP-AUDIT-FACTORY-LISTING)', 'Category: wp-audit test', 'Status: Publish', 'Save the listing and note its ID'],
                "title": 'wp-audit test listing WP-AUDIT-FACTORY-LISTING',
                "content": 'wp-audit factory dummy listing WP-AUDIT-FACTORY-LISTING',
                "meta": {},
            },
        ],
    },
    "donations": {
        "label": "Donations",
        "objects": [
            {
                "key": 'campaign',
                "label": 'donation campaign / form',
                "keywords": ('donation', 'campaign'),
                "cpt_candidates": ['give_forms', 'donation', 'campaign'],
                "admin_screen": "the plugin's Donations menu > Add New",
                "manual_fields": ['Campaign title: wp-audit test campaign (WP-AUDIT-FACTORY-CAMPAIGN)', 'Goal amount: 9.99', 'Status: Publish', 'Save the campaign and note its ID'],
                "title": 'wp-audit test campaign WP-AUDIT-FACTORY-CAMPAIGN',
                "content": 'wp-audit factory dummy campaign WP-AUDIT-FACTORY-CAMPAIGN',
                "meta": {'_goal': '9.99'},
            },
        ],
    },
    "downloads": {
        "label": "Downloads",
        "objects": [
            {
                "key": 'download',
                "label": 'downloadable file (dummy PDF text)',
                "keywords": ('download',),
                "cpt_candidates": ['dlm_download', 'download'],
                "admin_screen": "the plugin's Downloads menu > Add New",
                "manual_fields": ['Download title: wp-audit test download (WP-AUDIT-FACTORY-DOWNLOAD)', 'File: upload any small file', 'Access: public (for the lab test)', 'Save the download and note its ID'],
                "title": 'wp-audit test download WP-AUDIT-FACTORY-DOWNLOAD',
                "content": 'wp-audit factory dummy download WP-AUDIT-FACTORY-DOWNLOAD',
                "meta": {},
            },
        ],
    },
    "events": {
        "label": "Events",
        "objects": [
            {
                "key": 'event',
                "label": 'event (public, with tickets)',
                "keywords": ('event',),
                "cpt_candidates": ['event', 'events', 'tribe_events', 'ai1ec_event'],
                "admin_screen": "the plugin's Events menu > Add New",
                "manual_fields": ['Event title: wp-audit test event (WP-AUDIT-FACTORY-EVENT)', 'Date: 2026-01-01, time 12:00', 'Ticket price: 9.99', 'Status: Publish'],
                "title": 'wp-audit test event WP-AUDIT-FACTORY-EVENT',
                "content": 'wp-audit factory dummy event WP-AUDIT-FACTORY-EVENT',
                "meta": {},
            },
        ],
    },
    "file-manager": {
        "label": "File Manager",
        "objects": [
            {
                "key": 'file',
                "label": 'managed file (uploaded test image)',
                "keywords": ('file', 'media'),
                "cpt_candidates": [],
                "admin_screen": 'Media > Add New',
                "manual_fields": ['Upload any small PNG image', 'Title: wp-audit test file (WP-AUDIT-FACTORY-FILE)'],
                "media": True,
            },
        ],
    },
    "forum": {
        "label": "Forum",
        "objects": [
            {
                "key": 'topic',
                "label": 'forum topic with one reply',
                "keywords": ('topic', 'forum'),
                "cpt_candidates": ['topic', 'forum'],
                "admin_screen": "the plugin's Forums menu > Add New Topic",
                "manual_fields": ['Topic title: wp-audit test topic (WP-AUDIT-FACTORY-TOPIC)', 'Forum: wp-audit test forum', 'Reply: wp-audit test content WP-AUDIT-FACTORY-TOPIC', 'Status: Publish'],
                "title": 'wp-audit test topic WP-AUDIT-FACTORY-TOPIC',
                "content": 'wp-audit factory dummy topic WP-AUDIT-FACTORY-TOPIC',
                "meta": {},
            },
        ],
    },
    "image-optimization": {
        "label": "Image Optimization",
        "not_applicable_reason": (
            "Image-optimization probes use the media library and optimize",
            "endpoints; no object needs to be created."
        ),
        "objects": [],
    },
    "import-export": {
        "label": "Import Export",
        "objects": [
            {
                "key": 'importfile',
                "label": 'import file (CSV with one row)',
                "keywords": ('import',),
                "cpt_candidates": [],
                "admin_screen": "the plugin's Import menu",
                "manual_fields": ['Prepare a CSV file with one row: title wp-audit test import (WP-AUDIT-FACTORY-IMPORTFILE)', "Upload it through the plugin's import screen", 'Run the import and note the result'],
                "automation": 'none',
            },
        ],
    },
    "invoicing": {
        "label": "Invoicing",
        "objects": [
            {
                "key": 'invoice',
                "label": 'invoice for the test order (9.99)',
                "keywords": ('invoice',),
                "cpt_candidates": ['invoice', 'invoices'],
                "admin_screen": "the plugin's Invoices menu > Add New",
                "manual_fields": ['Invoice title: wp-audit test invoice (WP-AUDIT-FACTORY-INVOICE)', 'Customer: labsub (dummy@lab.local)', 'Total: 9.99', 'Status: Publish / Paid'],
                "title": 'wp-audit test invoice WP-AUDIT-FACTORY-INVOICE',
                "content": 'wp-audit factory dummy invoice WP-AUDIT-FACTORY-INVOICE',
                "meta": {'_total': '9.99'},
            },
        ],
    },
    "jobs": {
        "label": "Jobs",
        "objects": [
            {
                "key": 'job',
                "label": 'job listing (published)',
                "keywords": ('job',),
                "cpt_candidates": ['job_listing', 'job', 'jobs'],
                "admin_screen": "the plugin's Jobs menu > Add New",
                "manual_fields": ['Job title: wp-audit test job (WP-AUDIT-FACTORY-JOB)', 'Company: wp-audit test company', 'Status: Publish', 'Save the job and note its ID'],
                "title": 'wp-audit test job WP-AUDIT-FACTORY-JOB',
                "content": 'wp-audit factory dummy job WP-AUDIT-FACTORY-JOB',
                "meta": {},
            },
        ],
    },
    "knowledge-base": {
        "label": "Knowledge Base",
        "objects": [
            {
                "key": 'article',
                "label": 'knowledge-base article',
                "keywords": ('article', 'doc'),
                "cpt_candidates": ['docs', 'knowledgebase', 'kb', 'ht_kb'],
                "admin_screen": "the plugin's Docs menu > Add New",
                "manual_fields": ['Article title: wp-audit test article (WP-AUDIT-FACTORY-ARTICLE)', 'Body: wp-audit test content WP-AUDIT-FACTORY-ARTICLE', 'Status: Publish'],
                "title": 'wp-audit test article WP-AUDIT-FACTORY-ARTICLE',
                "content": 'wp-audit factory dummy article WP-AUDIT-FACTORY-ARTICLE',
                "meta": {},
            },
        ],
    },
    "live-chat": {
        "label": "Live Chat",
        "not_applicable_reason": (
            "Live-chat probes use the chat widget and transcript endpoints; no",
            "object needs to be created."
        ),
        "objects": [],
    },
    "maintenance": {
        "label": "Maintenance",
        "not_applicable_reason": (
            "Maintenance probes use page visits and bypass paths; no object needs",
            "to be created."
        ),
        "objects": [],
    },
    "maps": {
        "label": "Maps",
        "objects": [
            {
                "key": 'location',
                "label": 'map location / marker',
                "keywords": ('location', 'place', 'marker'),
                "cpt_candidates": ['location', 'place', 'map_location'],
                "admin_screen": "the plugin's Maps menu > Add New Location",
                "manual_fields": ['Location title: wp-audit test location (WP-AUDIT-FACTORY-LOCATION)', 'Address: 1 Test Street, Lab City', 'Latitude: 0, Longitude: 0', 'Save the location and note its ID'],
                "title": 'wp-audit test location WP-AUDIT-FACTORY-LOCATION',
                "content": 'wp-audit factory dummy location WP-AUDIT-FACTORY-LOCATION',
                "meta": {'_lat': '0', '_lng': '0'},
            },
        ],
    },
    "marketplace": {
        "label": "Marketplace",
        "objects": [
            {
                "key": 'store',
                "label": 'vendor store',
                "keywords": ('store', 'vendor'),
                "cpt_candidates": ['store', 'vendor', 'dokan_store'],
                "admin_screen": "the plugin's Vendors menu > Add New",
                "manual_fields": ['Store name: wp-audit test store (WP-AUDIT-FACTORY-STORE)', 'Vendor: labsub (dummy@lab.local)', 'Status: Publish / Active', 'Save the store and note its ID'],
                "title": 'wp-audit test store WP-AUDIT-FACTORY-STORE',
                "content": 'wp-audit factory dummy store WP-AUDIT-FACTORY-STORE',
                "meta": {},
            },
        ],
    },
    "multisite": {
        "label": "Multisite",
        "not_applicable_reason": (
            "Multisite probes use network/subsite flows; no object needs to be",
            "created."
        ),
        "objects": [],
    },
    "newsletter": {
        "label": "Newsletter",
        "objects": [
            {
                "key": 'campaign',
                "label": 'newsletter campaign / list',
                "keywords": ('campaign', 'newsletter'),
                "cpt_candidates": ['newsletter', 'campaign', 'mc4wp_form'],
                "admin_screen": "the plugin's Newsletters menu > Add New",
                "manual_fields": ['Campaign title: wp-audit test campaign (WP-AUDIT-FACTORY-CAMPAIGN)', 'List: wp-audit test list', 'Status: Publish / Draft', 'Save the campaign and note its ID'],
                "title": 'wp-audit test campaign WP-AUDIT-FACTORY-CAMPAIGN',
                "content": 'wp-audit factory dummy campaign WP-AUDIT-FACTORY-CAMPAIGN',
                "meta": {},
            },
        ],
    },
    "payment-gateway": {
        "label": "Payment Gateway",
        "not_applicable_reason": (
            "Payment-gateway probes use checkout and webhook flows with the",
            "generic ecommerce fixtures; no object needs to be created."
        ),
        "objects": [],
    },
    "performance": {
        "label": "Performance",
        "not_applicable_reason": (
            "Performance probes use page visits and settings endpoints; no object",
            "needs to be created."
        ),
        "objects": [],
    },
    "podcast": {
        "label": "Podcast",
        "objects": [
            {
                "key": 'episode',
                "label": 'podcast episode (audio)',
                "keywords": ('episode', 'podcast'),
                "cpt_candidates": ['podcast', 'episode'],
                "admin_screen": "the plugin's Podcasts menu > Add New Episode",
                "manual_fields": ['Episode title: wp-audit test episode (WP-AUDIT-FACTORY-EPISODE)', 'Audio: upload any small MP3 file', 'Status: Publish', 'Save the episode and note its ID'],
                "title": 'wp-audit test episode WP-AUDIT-FACTORY-EPISODE',
                "content": 'wp-audit factory dummy episode WP-AUDIT-FACTORY-EPISODE',
                "meta": {},
            },
        ],
    },
    "polls-surveys": {
        "label": "Polls Surveys",
        "objects": [
            {
                "key": 'poll',
                "label": 'poll with two options',
                "keywords": ('poll', 'survey', 'quiz'),
                "cpt_candidates": ['poll', 'survey', 'quiz', 'yop_poll'],
                "admin_screen": "the plugin's Polls menu > Add New",
                "manual_fields": ['Poll title: wp-audit test poll (WP-AUDIT-FACTORY-POLL)', 'Option 1: wp-audit option one', 'Option 2: wp-audit option two', 'Status: Publish'],
                "title": 'wp-audit test poll WP-AUDIT-FACTORY-POLL',
                "content": 'wp-audit factory dummy poll WP-AUDIT-FACTORY-POLL',
                "meta": {},
            },
        ],
    },
    "popup": {
        "label": "Popup",
        "objects": [
            {
                "key": 'popup',
                "label": 'popup (shown on all pages)',
                "keywords": ('popup',),
                "cpt_candidates": ['popup', 'popups', 'pum_popup'],
                "admin_screen": "the plugin's Popups menu > Add New",
                "manual_fields": ['Popup title: wp-audit test popup (WP-AUDIT-FACTORY-POPUP)', 'Content: wp-audit test content WP-AUDIT-FACTORY-POPUP', 'Display rule: show on all pages', 'Status: Publish'],
                "title": 'wp-audit test popup WP-AUDIT-FACTORY-POPUP',
                "content": 'wp-audit factory dummy popup WP-AUDIT-FACTORY-POPUP',
                "meta": {},
            },
        ],
    },
    "privacy": {
        "label": "Privacy",
        "not_applicable_reason": (
            "Privacy probes use consent banners and data-request flows; no object",
            "needs to be created."
        ),
        "objects": [],
    },
    "project-management": {
        "label": "Project Management",
        "objects": [
            {
                "key": 'project',
                "label": 'project with one task',
                "keywords": ('project', 'task'),
                "cpt_candidates": ['project', 'task', 'cpm_project'],
                "admin_screen": "the plugin's Projects menu > Add New",
                "manual_fields": ['Project title: wp-audit test project (WP-AUDIT-FACTORY-PROJECT)', 'Task: wp-audit test task (WP-AUDIT-FACTORY-PROJECT)', 'Status: Publish', 'Save the project and note its ID'],
                "title": 'wp-audit test project WP-AUDIT-FACTORY-PROJECT',
                "content": 'wp-audit factory dummy project WP-AUDIT-FACTORY-PROJECT',
                "meta": {},
            },
        ],
    },
    "push": {
        "label": "Push",
        "not_applicable_reason": (
            "Push probes use subscription and send endpoints; no object needs to",
            "be created."
        ),
        "objects": [],
    },
    "reviews": {
        "label": "Reviews",
        "objects": [
            {
                "key": 'review',
                "label": 'customer review (5 stars)',
                "keywords": ('review',),
                "cpt_candidates": ['review', 'reviews'],
                "admin_screen": "the plugin's Reviews menu > Add New",
                "manual_fields": ['Review title: wp-audit test review (WP-AUDIT-FACTORY-REVIEW)', 'Rating: 5 stars', 'Reviewer: labsub (dummy@lab.local)', 'Status: Publish'],
                "title": 'wp-audit test review WP-AUDIT-FACTORY-REVIEW',
                "content": 'wp-audit factory dummy review WP-AUDIT-FACTORY-REVIEW',
                "meta": {'_rating': '5'},
            },
        ],
    },
    "search": {
        "label": "Search",
        "not_applicable_reason": (
            "Search probes use search endpoints and the index; no object needs to",
            "be created."
        ),
        "objects": [],
    },
    "shipping": {
        "label": "Shipping",
        "not_applicable_reason": (
            "Shipping probes use checkout flows with the generic ecommerce",
            "fixtures; no object needs to be created."
        ),
        "objects": [],
    },
    "slider": {
        "label": "Slider",
        "objects": [
            {
                "key": 'slider',
                "label": 'slider with one slide',
                "keywords": ('slider', 'slide'),
                "cpt_candidates": ['slider', 'slideshow', 'ml-slider'],
                "admin_screen": "the plugin's Sliders menu > Add New",
                "manual_fields": ['Slider title: wp-audit test slider (WP-AUDIT-FACTORY-SLIDER)', 'Slide 1: wp-audit test image (WP-AUDIT-FACTORY-IMAGE)', 'Status: Publish', 'Save the slider and note its ID'],
                "title": 'wp-audit test slider WP-AUDIT-FACTORY-SLIDER',
                "content": 'wp-audit factory dummy slider WP-AUDIT-FACTORY-SLIDER',
                "meta": {},
            },
        ],
    },
    "sms": {
        "label": "SMS",
        "not_applicable_reason": (
            "SMS probes use send/verify endpoints; no object needs to be created."
        ),
        "objects": [],
    },
    "subscriptions": {
        "label": "Subscriptions",
        "objects": [
            {
                "key": 'plan',
                "label": 'subscription plan, price 9.99/month',
                "keywords": ('subscription', 'plan'),
                "cpt_candidates": ['subscription', 'plan', 'product'],
                "admin_screen": "the plugin's Subscriptions menu > Add New",
                "manual_fields": ['Plan name: wp-audit test plan (WP-AUDIT-FACTORY-PLAN)', 'Price: 9.99 per month', 'Status: Publish / Active', 'Save the plan and note its ID'],
                "title": 'wp-audit test plan WP-AUDIT-FACTORY-PLAN',
                "content": 'wp-audit factory dummy plan WP-AUDIT-FACTORY-PLAN',
                "meta": {'_price': '9.99'},
            },
        ],
    },
    "support": {
        "label": "Support",
        "objects": [
            {
                "key": 'ticket',
                "label": 'support ticket (open)',
                "keywords": ('ticket',),
                "cpt_candidates": ['ticket', 'support_ticket'],
                "admin_screen": "the plugin's Tickets menu > Add New",
                "manual_fields": ['Ticket title: wp-audit test ticket (WP-AUDIT-FACTORY-TICKET)', 'Customer: labsub (dummy@lab.local)', 'Message: wp-audit test content WP-AUDIT-FACTORY-TICKET', 'Status: Open'],
                "title": 'wp-audit test ticket WP-AUDIT-FACTORY-TICKET',
                "content": 'wp-audit factory dummy ticket WP-AUDIT-FACTORY-TICKET',
                "meta": {},
            },
        ],
    },
    "tables": {
        "label": "Tables",
        "objects": [
            {
                "key": 'table',
                "label": 'data table (2 rows)',
                "keywords": ('table',),
                "cpt_candidates": ['table', 'tablepress_table'],
                "admin_screen": "the plugin's Tables menu > Add New",
                "manual_fields": ['Table name: wp-audit test table (WP-AUDIT-FACTORY-TABLE)', 'Row 1: wp-audit test | WP-AUDIT-FACTORY-TABLE', 'Row 2: dummy | dummy@lab.local', 'Save the table and note its ID'],
                "title": 'wp-audit test table WP-AUDIT-FACTORY-TABLE',
                "content": 'wp-audit factory dummy table WP-AUDIT-FACTORY-TABLE',
                "meta": {},
            },
        ],
    },
    "testimonials": {
        "label": "Testimonials",
        "objects": [
            {
                "key": 'testimonial',
                "label": 'testimonial (published)',
                "keywords": ('testimonial',),
                "cpt_candidates": ['testimonial', 'testimonials'],
                "admin_screen": "the plugin's Testimonials menu > Add New",
                "manual_fields": ['Testimonial title: wp-audit test testimonial (WP-AUDIT-FACTORY-TESTIMONIAL)', 'Author: labsub', 'Content: wp-audit test content WP-AUDIT-FACTORY-TESTIMONIAL', 'Status: Publish'],
                "title": 'wp-audit test testimonial WP-AUDIT-FACTORY-TESTIMONIAL',
                "content": 'wp-audit factory dummy testimonial WP-AUDIT-FACTORY-TESTIMONIAL',
                "meta": {},
            },
        ],
    },
    "translation": {
        "label": "Translation",
        "not_applicable_reason": (
            "Translation probes use language switching and translation endpoints;",
            "no object needs to be created."
        ),
        "objects": [],
    },
    "user-profiles": {
        "label": "User Profiles",
        "not_applicable_reason": (
            "User-profile probes use the lab users and profile screens; no object",
            "needs to be created."
        ),
        "objects": [],
    },
    "utilities": {
        "label": "Utilities",
        "not_applicable_reason": (
            "Utility probes use widget/shortcode output and generation endpoints;",
            "no object needs to be created."
        ),
        "objects": [],
    },
    "video": {
        "label": "Video",
        "not_applicable_reason": (
            "Video probes use embeds and the media library; no object needs to be",
            "created."
        ),
        "objects": [],
    },
}


def type_spec(plugin_type):
    """Return the TYPE_SPECS entry for a type, or the 'other' spec."""
    return TYPE_SPECS.get(plugin_type) or TYPE_SPECS["other"]


# ---------------------------------------------------------------------------
# Theme specs (the 19 theme types from data/theme_profiles.json)
# ---------------------------------------------------------------------------
# A theme is activated, not installed as an object: the factory seeds
# the content the theme renders (posts, pages, products, portfolio
# items) so theme probes have something to read. Activation itself is
# a guided-manual step -- WordPress core exposes no REST endpoint to
# switch the active theme, so the auditor activates the theme under
# Appearance > Themes > Activate and the factory then seeds content.


THEME_SPECS = {
    "theme-blog": {
        "label": "Blog",
        "objects": [
            {
                "key": 'post',
                "label": 'blog post with featured image',
                "keywords": ('post',),
                "cpt_candidates": ['post'],
                "admin_screen": 'Posts > Add New',
                "manual_fields": ['Post title: wp-audit test post (WP-AUDIT-FACTORY-POST)', 'Body: wp-audit test content WP-AUDIT-FACTORY-POST', 'Set a featured image (any small PNG)', 'Status: Publish'],
                "title": 'wp-audit test post WP-AUDIT-FACTORY-POST',
                "content": 'wp-audit factory dummy post WP-AUDIT-FACTORY-POST',
                "meta": {},
            },
        ],
    },
    "theme-builder-base": {
        "label": "Builder Base",
        "objects": [
            {
                "key": 'page',
                "label": 'blank canvas page',
                "keywords": ('page',),
                "cpt_candidates": ['page'],
                "admin_screen": 'Pages > Add New',
                "manual_fields": ['Page title: wp-audit test page (WP-AUDIT-FACTORY-PAGE)', 'Body: wp-audit test content WP-AUDIT-FACTORY-PAGE', 'Status: Publish'],
                "title": 'wp-audit test page WP-AUDIT-FACTORY-PAGE',
                "content": 'wp-audit factory dummy page WP-AUDIT-FACTORY-PAGE',
                "meta": {},
            },
        ],
    },
    "theme-business": {
        "label": "Business",
        "objects": [
            {
                "key": 'page',
                "label": 'services page',
                "keywords": ('page',),
                "cpt_candidates": ['page'],
                "admin_screen": 'Pages > Add New',
                "manual_fields": ['Page title: wp-audit test page (WP-AUDIT-FACTORY-PAGE)', 'Body: wp-audit test content WP-AUDIT-FACTORY-PAGE', 'Status: Publish'],
                "title": 'wp-audit test page WP-AUDIT-FACTORY-PAGE',
                "content": 'wp-audit factory dummy page WP-AUDIT-FACTORY-PAGE',
                "meta": {},
            },
        ],
    },
    "theme-community": {
        "label": "Community",
        "objects": [
            {
                "key": 'page',
                "label": 'community page',
                "keywords": ('page',),
                "cpt_candidates": ['page'],
                "admin_screen": 'Pages > Add New',
                "manual_fields": ['Page title: wp-audit test page (WP-AUDIT-FACTORY-PAGE)', 'Body: wp-audit test content WP-AUDIT-FACTORY-PAGE', 'Status: Publish'],
                "title": 'wp-audit test page WP-AUDIT-FACTORY-PAGE',
                "content": 'wp-audit factory dummy page WP-AUDIT-FACTORY-PAGE',
                "meta": {},
            },
        ],
    },
    "theme-directory": {
        "label": "Directory",
        "objects": [
            {
                "key": 'listing',
                "label": 'directory listing',
                "keywords": ('listing', 'directory'),
                "cpt_candidates": ['listing', 'listings', 'property'],
                "admin_screen": "the theme's Listings menu > Add New",
                "manual_fields": ['Listing title: wp-audit test listing (WP-AUDIT-FACTORY-LISTING)', 'Category: wp-audit test', 'Status: Publish'],
                "title": 'wp-audit test listing WP-AUDIT-FACTORY-LISTING',
                "content": 'wp-audit factory dummy listing WP-AUDIT-FACTORY-LISTING',
                "meta": {},
            },
        ],
    },
    "theme-ecommerce": {
        "label": "Ecommerce",
        "objects": [
            {
                "key": 'product',
                "label": 'simple product, price 9.99',
                "keywords": ('product',),
                "cpt_candidates": ['product'],
                "admin_screen": 'WooCommerce > Products > Add New',
                "manual_fields": ['Product name: wp-audit test product (WP-AUDIT-FACTORY-PRODUCT)', 'Product type: Simple product', 'Regular price: 9.99', 'Status: Publish'],
                "title": 'wp-audit test product WP-AUDIT-FACTORY-PRODUCT',
                "content": 'wp-audit factory dummy product WP-AUDIT-FACTORY-PRODUCT',
                "meta": {},
            },
        ],
    },
    "theme-education": {
        "label": "Education",
        "objects": [
            {
                "key": 'page',
                "label": 'course landing page',
                "keywords": ('page',),
                "cpt_candidates": ['page'],
                "admin_screen": 'Pages > Add New',
                "manual_fields": ['Page title: wp-audit test page (WP-AUDIT-FACTORY-PAGE)', 'Body: wp-audit test content WP-AUDIT-FACTORY-PAGE', 'Status: Publish'],
                "title": 'wp-audit test page WP-AUDIT-FACTORY-PAGE',
                "content": 'wp-audit factory dummy page WP-AUDIT-FACTORY-PAGE',
                "meta": {},
            },
        ],
    },
    "theme-entertainment": {
        "label": "Entertainment",
        "objects": [
            {
                "key": 'post',
                "label": 'video/music post',
                "keywords": ('post',),
                "cpt_candidates": ['post'],
                "admin_screen": 'Posts > Add New',
                "manual_fields": ['Post title: wp-audit test post (WP-AUDIT-FACTORY-POST)', 'Body: wp-audit test content WP-AUDIT-FACTORY-POST', 'Set a featured image (any small PNG)', 'Status: Publish'],
                "title": 'wp-audit test post WP-AUDIT-FACTORY-POST',
                "content": 'wp-audit factory dummy post WP-AUDIT-FACTORY-POST',
                "meta": {},
            },
        ],
    },
    "theme-events": {
        "label": "Events",
        "objects": [
            {
                "key": 'event',
                "label": 'event (public)',
                "keywords": ('event',),
                "cpt_candidates": ['event', 'events', 'tribe_events'],
                "admin_screen": "the theme's Events menu > Add New",
                "manual_fields": ['Event title: wp-audit test event (WP-AUDIT-FACTORY-EVENT)', 'Date: 2026-01-01, time 12:00', 'Status: Publish'],
                "title": 'wp-audit test event WP-AUDIT-FACTORY-EVENT',
                "content": 'wp-audit factory dummy event WP-AUDIT-FACTORY-EVENT',
                "meta": {},
            },
        ],
    },
    "theme-food": {
        "label": "Food",
        "objects": [
            {
                "key": 'page',
                "label": 'menu page',
                "keywords": ('page',),
                "cpt_candidates": ['page'],
                "admin_screen": 'Pages > Add New',
                "manual_fields": ['Page title: wp-audit test page (WP-AUDIT-FACTORY-PAGE)', 'Body: wp-audit test content WP-AUDIT-FACTORY-PAGE', 'Status: Publish'],
                "title": 'wp-audit test page WP-AUDIT-FACTORY-PAGE',
                "content": 'wp-audit factory dummy page WP-AUDIT-FACTORY-PAGE',
                "meta": {},
            },
        ],
    },
    "theme-landing": {
        "label": "Landing",
        "objects": [
            {
                "key": 'page',
                "label": 'landing page',
                "keywords": ('page',),
                "cpt_candidates": ['page'],
                "admin_screen": 'Pages > Add New',
                "manual_fields": ['Page title: wp-audit test page (WP-AUDIT-FACTORY-PAGE)', 'Body: wp-audit test content WP-AUDIT-FACTORY-PAGE', 'Status: Publish'],
                "title": 'wp-audit test page WP-AUDIT-FACTORY-PAGE',
                "content": 'wp-audit factory dummy page WP-AUDIT-FACTORY-PAGE',
                "meta": {},
            },
        ],
    },
    "theme-minimal": {
        "label": "Minimal",
        "objects": [
            {
                "key": 'post',
                "label": 'blog post with featured image',
                "keywords": ('post',),
                "cpt_candidates": ['post'],
                "admin_screen": 'Posts > Add New',
                "manual_fields": ['Post title: wp-audit test post (WP-AUDIT-FACTORY-POST)', 'Body: wp-audit test content WP-AUDIT-FACTORY-POST', 'Set a featured image (any small PNG)', 'Status: Publish'],
                "title": 'wp-audit test post WP-AUDIT-FACTORY-POST',
                "content": 'wp-audit factory dummy post WP-AUDIT-FACTORY-POST',
                "meta": {},
            },
        ],
    },
    "theme-multipurpose": {
        "label": "Multipurpose",
        "objects": [
            {
                "key": 'page',
                "label": 'homepage',
                "keywords": ('page',),
                "cpt_candidates": ['page'],
                "admin_screen": 'Pages > Add New',
                "manual_fields": ['Page title: wp-audit test page (WP-AUDIT-FACTORY-PAGE)', 'Body: wp-audit test content WP-AUDIT-FACTORY-PAGE', 'Status: Publish'],
                "title": 'wp-audit test page WP-AUDIT-FACTORY-PAGE',
                "content": 'wp-audit factory dummy page WP-AUDIT-FACTORY-PAGE',
                "meta": {},
            },
        ],
    },
    "theme-news": {
        "label": "News",
        "objects": [
            {
                "key": 'post',
                "label": 'news article',
                "keywords": ('post',),
                "cpt_candidates": ['post'],
                "admin_screen": 'Posts > Add New',
                "manual_fields": ['Post title: wp-audit test post (WP-AUDIT-FACTORY-POST)', 'Body: wp-audit test content WP-AUDIT-FACTORY-POST', 'Set a featured image (any small PNG)', 'Status: Publish'],
                "title": 'wp-audit test post WP-AUDIT-FACTORY-POST',
                "content": 'wp-audit factory dummy post WP-AUDIT-FACTORY-POST',
                "meta": {},
            },
        ],
    },
    "theme-nonprofit": {
        "label": "Nonprofit",
        "objects": [
            {
                "key": 'page',
                "label": 'donate page',
                "keywords": ('page',),
                "cpt_candidates": ['page'],
                "admin_screen": 'Pages > Add New',
                "manual_fields": ['Page title: wp-audit test page (WP-AUDIT-FACTORY-PAGE)', 'Body: wp-audit test content WP-AUDIT-FACTORY-PAGE', 'Status: Publish'],
                "title": 'wp-audit test page WP-AUDIT-FACTORY-PAGE',
                "content": 'wp-audit factory dummy page WP-AUDIT-FACTORY-PAGE',
                "meta": {},
            },
        ],
    },
    "theme-other": {
        "label": "Other",
        "objects": [
            {
                "key": 'post',
                "label": 'blog post',
                "keywords": ('post',),
                "cpt_candidates": ['post'],
                "admin_screen": 'Posts > Add New',
                "manual_fields": ['Post title: wp-audit test post (WP-AUDIT-FACTORY-POST)', 'Body: wp-audit test content WP-AUDIT-FACTORY-POST', 'Set a featured image (any small PNG)', 'Status: Publish'],
                "title": 'wp-audit test post WP-AUDIT-FACTORY-POST',
                "content": 'wp-audit factory dummy post WP-AUDIT-FACTORY-POST',
                "meta": {},
            },
        ],
    },
    "theme-personal": {
        "label": "Personal",
        "objects": [
            {
                "key": 'page',
                "label": 'about page',
                "keywords": ('page',),
                "cpt_candidates": ['page'],
                "admin_screen": 'Pages > Add New',
                "manual_fields": ['Page title: wp-audit test page (WP-AUDIT-FACTORY-PAGE)', 'Body: wp-audit test content WP-AUDIT-FACTORY-PAGE', 'Status: Publish'],
                "title": 'wp-audit test page WP-AUDIT-FACTORY-PAGE',
                "content": 'wp-audit factory dummy page WP-AUDIT-FACTORY-PAGE',
                "meta": {},
            },
        ],
    },
    "theme-photography": {
        "label": "Photography",
        "objects": [
            {
                "key": 'image',
                "label": 'uploaded test image (1x1 PNG)',
                "keywords": ('media', 'image'),
                "cpt_candidates": [],
                "admin_screen": 'Media > Add New',
                "manual_fields": ['Upload any small PNG image', 'Title: wp-audit test image (WP-AUDIT-FACTORY-IMAGE)'],
                "title": 'wp-audit test image WP-AUDIT-FACTORY-IMAGE',
                "content": 'wp-audit factory dummy image WP-AUDIT-FACTORY-IMAGE',
                "meta": {},
                "media": True,
            },
        ],
    },
    "theme-portfolio": {
        "label": "Portfolio",
        "objects": [
            {
                "key": 'portfolio',
                "label": 'portfolio item',
                "keywords": ('portfolio',),
                "cpt_candidates": ['portfolio', 'jetpack-portfolio'],
                "admin_screen": "the theme's Portfolio menu > Add New",
                "manual_fields": ['Item title: wp-audit test portfolio (WP-AUDIT-FACTORY-PORTFOLIO)', 'Set a featured image (any small PNG)', 'Status: Publish'],
                "title": 'wp-audit test portfolio WP-AUDIT-FACTORY-PORTFOLIO',
                "content": 'wp-audit factory dummy portfolio WP-AUDIT-FACTORY-PORTFOLIO',
                "meta": {},
            },
        ],
    },
}


def theme_spec(theme_type):
    """Return the THEME_SPECS entry for a theme type, or the 'theme-other' spec."""
    return THEME_SPECS.get(theme_type) or THEME_SPECS["theme-other"]


def ensure_theme_fixtures(lab_url, admin_cookies, theme_type, slug,
                          static_data=None, static_root=None, state=None):
    """Seed the content a theme renders, in the lab.

    Args:
        lab_url: lab base URL (localhost only -- the safety lock in
            lab.py rejects anything else).
        admin_cookies: admin cookie jar path, or a {role: path} dict
            (same shapes lab._cookie_jar_path accepts).
        theme_type: one of the 19 theme types in
            data/theme_profiles.json (e.g. "theme-blog",
            "theme-ecommerce"). Unknown values fall back to the
            "theme-other" spec.
        slug: theme slug (used in canary markers and the resume
            command of manual instructions).
        static_data: dict from static.analyze() -- its "entry_points"
            are used to discover the theme's own create routes and
            AJAX actions. Optional.
        static_root: extracted theme source directory -- used to
            discover custom post types (register_post_type). Optional.
        state: audit checkpoint state dict (mutated in place when
            given). The factory records state["theme_factory"] so a
            re-audit reuses what was already created instead of
            duplicating it.

    Returns a dict:
        {"theme_type": ..., "slug": ...,
         "objects": {key: {"key", "label", "canary", "created", "reused",
                           "method", "id", "route", "detail", "attempts"}},
         "manual": [guided-manual instruction dicts, the first one
                    always being the theme-activation step],
         "not_applicable": [{"type", "reason"}],
         "errors": [strings]}

    NEVER raises for a single object that cannot be created -- that
    object becomes a guided-manual instruction and the audit continues
    with the probes that do not need it. (A non-localhost lab_url
    still raises ValueError: that is the safety lock, not an object
    failure.)
    """
    _require_local(lab_url)
    jar_path = _cookie_jar_path(admin_cookies)
    theme_type = (theme_type or "theme-other").strip().lower()
    spec = theme_spec(theme_type)
    result = {"theme_type": theme_type, "slug": slug, "objects": {},
              "manual": [], "not_applicable": [], "errors": []}

    # Activation is manual: core has no REST theme switch. This is
    # always the first manual instruction, even when the theme has
    # no seed objects at all.
    result["manual"].append({
        "object_key": "theme-activation",
        "object_label": "activate the theme",
        "theme_type": theme_type,
        "slug": slug,
        "canary": "",
        "admin_screen": "Appearance > Themes",
        "fields": ["Theme: %s" % slug],
        "steps": [
            "Open the lab admin at Appearance > Themes.",
            "Activate the theme: %s." % slug,
            "Then resume the audit with: wp-audit retest %s" % slug,
        ],
        "resume_command": "wp-audit retest %s" % slug,
        "attempts": ["no REST endpoint switches the active theme"],
    })

    if spec.get("not_applicable_reason"):
        result["not_applicable"].append(
            {"type": theme_type,
             "reason": spec["not_applicable_reason"]})
        if isinstance(state, dict):
            state["theme_factory"] = {
                "theme_type": theme_type,
                "objects": {},
                "manual": result["manual"],
                "not_applicable": list(result["not_applicable"]),
            }
        return result

    discovered_cpts = []
    excluded_cpts = []
    if static_root:
        try:
            discovered_cpts = discover_post_types(static_root,
                                                  excluded_cpts)
        except Exception as exc:
            result["errors"].append(
                "post-type discovery failed: %s" % exc)
    entry_points = []
    if isinstance(static_data, dict):
        entry_points = static_data.get("entry_points") or []

    for obj_spec in spec.get("objects") or []:
        try:
            record, manual = _ensure_one_object(
                lab_url, jar_path, slug, theme_type, obj_spec,
                discovered_cpts, entry_points, static_root, state,
                excluded_cpts=excluded_cpts)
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
                slug, theme_type, obj_spec, record["attempts"],
                lab_url=lab_url)
        result["objects"][record["key"]] = record
        if record.get("not_applicable"):
            result["not_applicable"].append(
                {"type": theme_type,
                 "reason": record.get("detail") or
                 "no lab object for this type"})
        if manual is not None:
            result["manual"].append(manual)

    if isinstance(state, dict):
        state["theme_factory"] = {
            "theme_type": theme_type,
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




# ---------------------------------------------------------------------------
# Lab creation attempts (each returns id/None + a short attempt note)
# ---------------------------------------------------------------------------


def _extract_created_id(item, expect=None):
    """Pull a created object id out of a REST/AJAX answer, or None.

    ``expect`` is {field: value} identifying the object that was just
    created (usually derived from the payload: url, title, name or
    slug). Some create handlers return the whole collection instead of
    the new object (e.g. Redirection's route_create returns the
    redirect list) -- then only an item MATCHING the expectation
    counts. Without an expectation a list proves nothing (taking the
    highest id would attribute somebody else's object to this run:
    a POST that only returns the current list, e.g. Redirection's
    route_create called without a ``url``, must not count as created).
    """
    if isinstance(item, list):
        if not expect:
            return None
        for entry in item:
            if not isinstance(entry, dict):
                continue
            if all(str(entry.get(key)) == str(value)
                   for key, value in expect.items()):
                if isinstance(entry.get("id"), int):
                    return entry["id"]
        return None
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


def _resolve_setup_placeholders(value, setup_values):
    """Fill ``{setup.<key>}`` placeholders from captured setup values.

    Recurses into dicts/lists; leaves unknown placeholders untouched
    so the caller can detect them and skip the candidate.
    """
    if isinstance(value, str):
        # A whole-string placeholder keeps its type (group_id stays an
        # int in the payload); a placeholder inside a longer string is
        # substituted textually.
        whole = re.fullmatch(r"\{setup\.([A-Za-z0-9_]+)\}", value)
        if whole and whole.group(1) in (setup_values or {}):
            return setup_values[whole.group(1)]
        for key, val in (setup_values or {}).items():
            value = value.replace("{setup.%s}" % key, str(val))
        return value
    if isinstance(value, dict):
        return {k: _resolve_setup_placeholders(v, setup_values)
                for k, v in value.items()}
    if isinstance(value, list):
        return [_resolve_setup_placeholders(v, setup_values)
                for v in value]
    return value


def _has_unresolved_setup_placeholder(value):
    """True when any ``{setup.<key>}`` placeholder is still present."""
    if isinstance(value, str):
        return "{setup." in value
    if isinstance(value, dict):
        return any(_has_unresolved_setup_placeholder(v)
                   for v in value.values())
    if isinstance(value, list):
        return any(_has_unresolved_setup_placeholder(v) for v in value)
    return False


def _normalize_rest_route(route):
    """Make a REST route callable: clean regex groups, add /wp-json/.

    Delegates to :func:`wpaudit.restns.clean_rest_route` (shared with
    the binder, so probes and factory attempts hit the same URLs).
    Discovered entry names arrive bare (``redirection/v1/redirect``)
    and may still carry WP regex groups (``(?P<id>[\\d]+)``) -- both
    used to go into the URL verbatim, so every factory REST attempt
    404d even with a correct namespace. Full ``/wp-json/...`` paths
    pass through unchanged.
    """
    from .restns import clean_rest_route as _shared_clean
    return _shared_clean(route)


def _expect_from_payload(payload):
    """Derive the {field: value} identifying a just-created object.

    First identifying string field of the payload, in priority order:
    url, title, name, slug. Used to match the created item inside a
    list response (see :func:`_extract_created_id`).
    """
    for key in ("url", "title", "name", "slug"):
        value = (payload or {}).get(key)
        if isinstance(value, str) and value:
            return {key: value}
    return None


def _try_rest_create(lab_url, jar_path, route, payload, expect=None):
    """POST a payload to one REST route. Return (id_or_None, note).

    ``expect`` overrides the payload-derived identity used to match
    the created item inside a list response. A 200 that only returns
    the current collection (no matching item) is a failure, not a
    silent success.
    """
    route = _normalize_rest_route(route)
    status, item = _rest(lab_url, jar_path, "POST", route, payload)
    created_id = _extract_created_id(
        item, expect if expect is not None
        else _expect_from_payload(payload))
    if status in (200, 201) and created_id is not None:
        return created_id, "REST %s -> HTTP %s, id %s" % (
            route, status, created_id)
    detail = ""
    if isinstance(item, dict) and item.get("code"):
        detail = " (%s: %s)" % (item.get("code"), item.get("message", ""))
    elif isinstance(item, list):
        detail = (" (list of %d, no item matched the created object)"
                  % len(item))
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


def _admin_page_candidates(obj_spec, slug):
    """Admin pages that may carry the plugin's localized nonce.

    Type specs rarely name an admin_page, which left every AJAX
    create attempt nonce-less ("nonce no", "not allowed") even for
    a logged-in admin. The plugin's own menu page is the usual
    carrier, so try it before the dashboard.
    """
    pages = []
    if obj_spec.get("admin_page"):
        pages.append(obj_spec["admin_page"])
    if slug:
        pages.append("/wp-admin/admin.php?page=%s" % slug)
    pages.append("/wp-admin/index.php")
    return pages

def _try_ajax_create(lab_url, jar_path, action, fields, admin_page=None):
    """POST one admin-ajax create action. Return (id_or_None, note).

    Harvests the admin nonce from admin_page when given (the action's
    own nonce via admin_nonce_from_page); without a nonce the call is
    still attempted once, since some handlers do not check one.
    """
    nonce = None
    pages = admin_page if isinstance(admin_page, (list, tuple)) \
        else [admin_page] if admin_page else []
    for page in pages:
        if not page:
            continue
        try:
            nonce = admin_nonce_from_page(lab_url, jar_path, page,
                                          action)
        except Exception:
            nonce = None
        if nonce:
            break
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
    # Plugin runs record state["factory"], theme runs record
    # state["theme_factory"] -- check both.
    record = None
    if isinstance(state, dict):
        for _state_key in ("factory", "theme_factory"):
            _objects = (state.get(_state_key) or {}).get("objects") or {}
            record = _objects.get(obj_spec.get("key"))
            if isinstance(record, dict):
                break
        else:
            record = None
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
                       discovered_cpts, entry_points, static_root, state,
                       excluded_cpts=None):
    """Create (or reuse) one object. Return (record, manual_or_None).

    ``excluded_cpts`` is the list of {"slug": ..., "reason": ...}
    dicts discover_post_types skipped as non-creatable; it is kept
    on the record (and in the not_applicable detail) so the decision
    is visible instead of silent. It is deliberately NOT added to
    ``attempts`` -- attempts must stay empty for the not_applicable
    path below to trigger when nothing was tried.
    """
    key = obj_spec.get("key") or "object"
    canary = canary_for(key)
    record = {"key": key, "label": obj_spec.get("label", key),
              "canary": canary, "created": False, "reused": False,
              "method": None, "id": None, "route": None, "detail": "",
              "attempts": []}
    if excluded_cpts:
        record["skipped_cpts"] = [dict(item)
                                  for item in excluded_cpts]
    attempts = []

    def _fail(step, note):
        # Attempts are shown grouped by step in the manual block, so a
        # long log reads as a story (setup -> known REST -> discovered
        # REST -> CPT -> AJAX) instead of an undifferentiated dump.
        attempts.append("[%s] %s" % (step, note))
        record["attempts"] = attempts

    # --- 0. reuse an equivalent object that already exists -----------
    try:
        existing = _find_existing(lab_url, jar_path, obj_spec,
                                  discovered_cpts, state, slug, plugin_type)
    except Exception as exc:
        existing = None
        _fail("reuse", "cache search failed: %s" % exc)
    if existing is not None:
        found_id, found_route = existing
        record.update({"id": found_id, "reused": True, "method": "reused",
                       "route": found_route,
                       "detail": "reused existing object with canary %s"
                                 % canary})
        return record, None

    # --- manual-only objects: try static discovery first -----------
    # The type label may be wrong -- a plugin can manage objects while
    # typed "other" (or another manual-only type). Before asking the
    # user, the generic chain below runs on what static analysis
    # found: the CPTs the plugin registers, its POST REST routes, its
    # AJAX create actions. _cpt_candidates matches ALL discovered CPTs
    # for a keyword-less spec, and a POST route scores as
    # create-capable by method. If the chain attempts nothing at all,
    # the plugin genuinely has no lab object (e.g. AMP, which
    # transforms pages instead of managing objects) -- see the end of
    # this function: that becomes not_applicable, not a manual step.
    # When discovery does find something, the manual step (if it comes
    # to that) names the discovered object instead of the generic
    # "whatever it manages".
    if obj_spec.get("automation") == "none":
        cpts = _cpt_candidates(obj_spec, discovered_cpts)
        if cpts:
            obj_spec = dict(
                obj_spec,
                label="object of custom post type '%s'" % cpts[0],
                admin_screen="the %s menu in the lab admin > Add New"
                             % cpts[0])
            record["label"] = obj_spec["label"]
        else:
            rest = _ranked_entries(entry_points, obj_spec, ("rest",), static_root=static_root)
            if rest:
                obj_spec = dict(
                    obj_spec,
                    label="object via POST %s"
                          % (rest[0].get("name") or "REST route"))
                record["label"] = obj_spec["label"]
            else:
                ajax = _ranked_entries(entry_points, obj_spec,
                                       ("ajax-auth",),
                                       static_root=static_root)
                if ajax:
                    obj_spec = dict(
                        obj_spec,
                        label="object via AJAX action '%s'"
                              % (ajax[0].get("name") or "?"))
                    record["label"] = obj_spec["label"]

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
            _fail("media", "REST media upload -> HTTP %s" % status)
        except Exception as exc:
            _fail("media", "REST media upload failed: %s" % exc)

    # --- 0b. setup steps: prerequisites the object needs ---------------
    # Some objects cannot be created until a prerequisite exists (a
    # Redirection redirect needs a group; a group is created through
    # its own REST route). Each setup step may look up an existing item
    # first (``lookup``), so re-runs stay idempotent -- Redirection's
    # Red_Group::create has no duplicate-name check. The captured id
    # is threaded into later payloads as {setup.<key>}.
    setup_values = {}
    setup_notes = []
    record["setup"] = setup_notes
    for step in obj_spec.get("setup_candidates") or []:
        route = step.get("route") or ""
        payload = dict(step.get("payload") or {})
        expect = step.get("expect") or _expect_from_payload(payload)
        capture = step.get("capture") or ""
        found_id = None
        if step.get("lookup"):
            try:
                _status, _items = _rest(lab_url, jar_path, "GET",
                                        _normalize_rest_route(route))
                found_id = _extract_created_id(_items, expect)
            except Exception:
                found_id = None
            if found_id is not None:
                setup_notes.append("%s already exists (id %s) -- reused"
                                   % (route, found_id))
        if found_id is None:
            try:
                created_id, note = _try_rest_create(lab_url, jar_path,
                                                    route, payload,
                                                    expect=expect)
            except Exception as exc:
                created_id, note = None, "REST %s failed: %s" % (route, exc)
            if created_id is not None:
                found_id = created_id
                setup_notes.append(note)
            else:
                _fail("setup", note)
        if found_id is not None and capture:
            setup_values[capture] = found_id

    # --- 1. known plugin REST routes from the type spec --------------
    # Curated routes with exact payloads -- tried FIRST, so a
    # discovered-route attempt with a generic payload cannot
    # "succeed" with a wrong object and hide the exact candidate.
    for candidate in obj_spec.get("rest_candidates") or []:
        route = candidate.get("route") or ""
        payload = dict(candidate.get("payload") or {})
        payload = _resolve_setup_placeholders(payload, setup_values)
        if _has_unresolved_setup_placeholder(payload):
            _fail("known REST", "REST %s skipped: missing setup value "
                  "(prerequisite step failed)" % route)
            continue
        payload.setdefault("title", obj_spec.get("title")
                           or "wp-audit test %s %s" % (key, canary))
        try:
            created_id, note = _try_rest_create(lab_url, jar_path, route,
                                                payload)
        except Exception as exc:
            created_id, note = None, "REST %s failed: %s" % (route, exc)
        _fail("known REST", note)
        if created_id is not None:
            record.update({"id": created_id, "created": True,
                           "method": "rest-plugin", "route": route,
                           "detail": note})
            return record, None

    # --- 2. plugin REST routes discovered from static entry points ----
    for entry in _ranked_entries(entry_points, obj_spec, ("rest",), static_root=static_root):
        route = entry.get("name") or ""
        body = _handler_body(static_root, entry)
        fields, skipped = fields_payload(infer_fields(body), canary)
        if not fields:
            fields = {"title": obj_spec.get("title")
                      or "wp-audit test %s %s" % (key, canary),
                      "content": obj_spec.get("content") or canary,
                      "status": "publish"}
        if skipped:
            _fail("discovered REST", "REST %s: skipped file fields %s (need multipart)"
                  % (route, ", ".join(skipped)))
        try:
            created_id, note = _try_rest_create(lab_url, jar_path, route,
                                                fields)
        except Exception as exc:
            created_id, note = None, "REST %s failed: %s" % (route, exc)
        _fail("discovered REST", note)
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
        _fail("CPT", note)
        if created_id is not None:
            record.update({"id": created_id, "created": True,
                           "method": "rest-cpt", "route": route,
                           "detail": note})
            return record, None

    # --- 2. admin AJAX handlers discovered from static entry points ---
    ajax_entries = _ranked_entries(entry_points, obj_spec, ("ajax-auth",),
                                   static_root=static_root)
    if not ajax_entries and static_root:
        # No static entry points were passed: fall back to scanning the
        # source for wp_ajax_ actions directly.
        for found in discover_ajax_actions(static_root):
            entry = {"type": "ajax-auth",
                     "name": found.get("action"),
                     "callback": found.get("callback"),
                     "file": found.get("file")}
            if _is_guard_or_update_entry(entry):
                continue
            score = _candidate_score(found.get("action") or "",
                                     obj_spec.get("keywords") or (),
                                     require_create=True)
            if score <= 0:
                continue
            if obj_spec.get("automation") == "none" and \
                    not _handler_creates_object(
                        _handler_body(static_root, entry)):
                continue
            ajax_entries.append(entry)
    for entry in ajax_entries:
        action = entry.get("name") or ""
        body = _handler_body(static_root, entry)
        fields, skipped = fields_payload(infer_fields(body), canary)
        if not fields:
            fields = {"title": obj_spec.get("title")
                      or "wp-audit test %s %s" % (key, canary)}
        if skipped:
            _fail("AJAX", "AJAX %s: skipped file fields %s (need multipart)"
                  % (action, ", ".join(skipped)))
        try:
            created_id, note = _try_ajax_create(
                lab_url, jar_path, action, fields,
                admin_page=_admin_page_candidates(obj_spec, slug))
        except Exception as exc:
            created_id, note = None, "AJAX %s failed: %s" % (action, exc)
        _fail("AJAX", note)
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
                admin_page=_admin_page_candidates(obj_spec, slug))
        except Exception as exc:
            created_id, note = None, "AJAX %s failed: %s" % (action, exc)
        _fail("known AJAX", note)
        if created_id is not None:
            record.update({"id": created_id, "created": True,
                           "method": "ajax", "detail": note})
            return record, None

    # --- nothing worked -------------------------------------------------
    # If the chain attempted NOTHING (no CPT, no POST REST route, no
    # AJAX create action was even found in the plugin source), the
    # plugin genuinely has no lab object -- e.g. AMP, which transforms
    # pages instead of managing objects. That is not_applicable, not a
    # manual step: there is nothing for the user to create, and the
    # audit continues with the probes that do not need an object.
    if not attempts:
        record["not_applicable"] = True
        detail = (
            "no lab object for this type: no custom post type, POST "
            "REST route or AJAX create action found in the plugin "
            "source")
        skipped = ["'%s' (%s)" % (item.get("slug"), item.get("reason"))
                   for item in (excluded_cpts or [])]
        if skipped:
            detail += ("; skipped non-creatable CPT %s"
                       % ", ".join(skipped))
        record["detail"] = detail
        return record, None
    # Something was found but could not be created automatically: the
    # manual step names the discovered object (see the discovery block
    # above), and its tutorial spells out every step.
    return record, render_manual_instruction(
        slug, plugin_type, obj_spec, attempts, lab_url=lab_url)


def ensure_shortcode_fixture(lab_url, jar_path, shortcode_name,
                             attrs=None, slug="", state=None):
    """Create (or reuse) one seeded post rendering [shortcode ...].

    Reuses a post that already carries the shortcode canary, else
    creates a published post via generic REST with the shortcode
    tag as its content. Returns a record dict {key, label,
    shortcode, canary, created, reused, method, id, route, content,
    detail, attempts}. NEVER raises for a failed create -- the
    record carries id None + the detail, and the binder simply
    keeps skipping that shortcode. (A non-localhost lab_url still
    raises ValueError: that is the safety lock, not a fixture
    failure.)
    """
    _require_local(lab_url)
    name = str(shortcode_name or "").strip().strip("[]")
    canary = shortcode_canary(name)
    content = shortcode_fixture_content(name, attrs, canary)
    record = {"key": "shortcode-%s" % name,
              "label": "seeded post for shortcode [%s]" % name,
              "shortcode": name, "canary": canary,
              "created": False, "reused": False, "method": None,
              "id": None, "route": "/wp-json/wp/v2/posts",
              "content": content, "detail": "", "attempts": []}
    try:
        existing = _find_post_by_marker(lab_url, jar_path, canary,
                                        "posts")
    except Exception as exc:
        existing = None
        record["attempts"].append("cache search failed: %s" % exc)
    if existing is not None:
        record.update({"id": existing, "reused": True,
                       "method": "reused",
                       "detail": "reused seeded post with canary %s"
                                 % canary})
        return record
    payload = {"title": "wp-audit shortcode fixture %s %s" % (name,
                                                              canary),
               "content": content, "status": "publish"}
    try:
        created_id, note = _try_rest_create(
            lab_url, jar_path, "/wp-json/wp/v2/posts", payload)
    except Exception as exc:
        created_id, note = (
            None, "REST /wp-json/wp/v2/posts failed: %s" % exc)
    record["attempts"].append(note)
    if created_id is not None:
        record.update({"id": created_id, "created": True,
                       "method": "rest-cpt", "detail": note})
    else:
        record["detail"] = "not created: %s" % note
    return record


def ensure_shortcode_fixtures(lab_url, admin_cookies, shortcode_names,
                              slug="", state=None):
    """Create (or reuse) seeded posts for several shortcodes.

    Returns {shortcode_name: record} -- one record per name, in the
    order given. One failed fixture never stops the others.
    """
    _require_local(lab_url)
    jar_path = _cookie_jar_path(admin_cookies)
    fixtures = {}
    for name in shortcode_names or []:
        name = str(name or "").strip().strip("[]")
        if not name:
            continue
        try:
            record = ensure_shortcode_fixture(
                lab_url, jar_path, name, slug=slug, state=state)
        except Exception as exc:
            record = {"key": "shortcode-%s" % name,
                      "label": "seeded post for shortcode [%s]" % name,
                      "shortcode": name,
                      "canary": shortcode_canary(name),
                      "created": False, "reused": False, "method": None,
                      "id": None, "route": "/wp-json/wp/v2/posts",
                      "content": shortcode_fixture_content(name),
                      "detail": "factory error: %s" % exc,
                      "attempts": ["factory error: %s" % exc]}
        fixtures[name] = record
    return fixtures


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
        plugin_type: one of the 70 types in data/plugin_profiles.json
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
         "shortcodes": {name: seeded-post record (same shape, plus
                        "shortcode" and "content")},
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
              "manual": [], "not_applicable": [], "errors": [],
              "shortcodes": {}}

    # Shortcode entries (from static_data) get a seeded fixture post
    # each, so the binder can probe them via the seeded post instead
    # of skipping them. This runs for every plugin type -- even
    # not-applicable ones (a cache plugin can still ship a
    # shortcode). A fixture that cannot be created stays in
    # result["shortcodes"] with id None -- the binder then keeps
    # skipping that shortcode, same as before.
    shortcode_names = []
    if isinstance(static_data, dict):
        for entry in static_data.get("entry_points") or []:
            if isinstance(entry, dict) and entry.get("type") == "shortcode":
                name = str(entry.get("name") or "").strip().strip("[]")
                if name and name not in shortcode_names:
                    shortcode_names.append(name)
    if shortcode_names:
        try:
            result["shortcodes"] = ensure_shortcode_fixtures(
                lab_url, jar_path, shortcode_names, slug=slug,
                state=state)
        except Exception as exc:
            result["errors"].append(
                "shortcode fixtures failed: %s" % exc)

    if spec.get("not_applicable_reason"):
        result["not_applicable"].append(
            {"type": plugin_type,
             "reason": spec["not_applicable_reason"]})
        if isinstance(state, dict):
            state["factory"] = {
                "plugin_type": plugin_type,
                "objects": {},
                "shortcodes": {
                    name: {"id": rec.get("id"),
                           "route": rec.get("route"),
                           "canary": rec.get("canary"),
                           "created": rec.get("created"),
                           "reused": rec.get("reused")}
                    for name, rec in result["shortcodes"].items()
                },
                "manual": [],
                "not_applicable": list(result["not_applicable"]),
            }
        return result

    discovered_cpts = []
    excluded_cpts = []
    if static_root:
        try:
            discovered_cpts = discover_post_types(static_root,
                                                  excluded_cpts)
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
                discovered_cpts, entry_points, static_root, state,
                excluded_cpts=excluded_cpts)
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
                slug, plugin_type, obj_spec, record["attempts"],
                lab_url=lab_url)
        result["objects"][record["key"]] = record
        if record.get("not_applicable"):
            result["not_applicable"].append(
                {"type": plugin_type,
                 "reason": record.get("detail") or
                 "no lab object for this type"})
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
            "shortcodes": {
                name: {"id": rec.get("id"),
                       "route": rec.get("route"),
                       "canary": rec.get("canary"),
                       "created": rec.get("created"),
                       "reused": rec.get("reused")}
                for name, rec in result["shortcodes"].items()
            },
            "manual": result["manual"],
            "not_applicable": result["not_applicable"],
        }
    return result
