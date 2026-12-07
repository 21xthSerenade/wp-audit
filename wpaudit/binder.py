"""binder.py — mass-tactic binder (v1.1 Task 3a).

The problem this closes (BUILD-REPORT §8): the mutation engine
(mutations.py, 181,731 tactics) produces tactic dicts that carry
only a payload value — no endpoint, no parameter, no role — while
the probe library (probes.py, 4,393 probes) runs against real
endpoints but never uses the mass tactics. This module binds the
two together:

    map    -> build a (endpoint, param, sink-type) map from the
              static audit's entry-point map + sink sweep
    match  -> match tactic classes to sink types with an explicit,
              data-driven table (SINK_TO_CLASSES)
    generate -> build task-format probes (per-role cookie jars,
              control pairs) and run them through the existing
              massprobe / probes.py machinery — nothing here sends
              a request itself
    sample -> per-endpoint sampling: top-scored tactics per binding
              first; on a hit, expand sibling tactics of the same
              family (same bug class + same base template)

Two-phase execution (so a screening hit is never presented as a
finding):
  1. screen  — top-scored tactics per binding, no control pairs;
               massprobe.triage collapses the results into a short
               interesting list. Screen results that look CONFIRMED
               are downgraded to inconclusive here: a screening hit
               is evidence to confirm, not a finding.
  2. confirm — each interesting hit (one per target+param+class
               group) is re-run WITH the control pair (positive
               admin control + negative benign-baseline control, or
               unauthenticated-403 for guarded targets). Only a hit
               that survives the controls AND reproduces its triage
               signal counts as confirmed.
  3. expand  — on a confirmed hit, stream sibling tactics of the
               same family (same base template), up to
               EXPAND_PER_HIT, within the remaining budget; new
               interesting hits go through the confirm step once
               more (one expansion round).

Budgets: the binder never exceeds the tactics budget it is given
(the CLI passes the remainder after the library probes). The
tactics budget itself (DEFAULT_TACTICS_BUDGET / TACTICS_BUDGET_MAX
= 181731) is owned by mutations.py / settings.py and is NOT changed
here. --max-time is honoured between phases and inside the screen
run (via run_mass_probes' max_time).

Checkpoint/resume: the screen run checkpoints every N probes into
binder-checkpoint.json (a dedicated file — the CLI's
checkpoint.json keeps owning the stage checkpoint). On re-entry,
probe ids already in binder-checkpoint.json are skipped.

SAFETY: lab_url must be localhost (massprobe.require_localhost).
Nothing here touches a live site. All comments in simple English.
Python 3.8+ stdlib only.
"""

import json
import os
import re
import time
import urllib.parse

from .canaries import suffix_canaries_in_text, with_audit_suffix
from .massprobe import require_localhost, run_mass_probes, triage
from .mutations import (
    DEFAULT_TACTICS_BUDGET,
    DEFAULT_PARAM,
    CLASS_BASE_SCORE,
    PLUGIN_TYPE_BOOSTS,
    generate_stream,
    generate_tactics,
    param_name_variants,
)

try:
    from .oob import OOBListener
except Exception:  # pragma: no cover - oob.py not importable
    OOBListener = None

BINDER_CHECKPOINT_FILE = "binder-checkpoint.json"
BINDER_JSON_FILE = "binder.json"

# How many top-scored tactics to screen per binding before moving
# on to the next binding.
SAMPLE_PER_BINDING = 20
# How many sibling tactics to stream per confirmed hit.
EXPAND_PER_HIT = 50
# How many interesting groups get a control-pair confirmation run.
MAX_CONFIRM_GROUPS = 25
# Expansion rounds after the screen phase (1 = expand once per
# confirmed hit, then stop).
MAX_EXPAND_ROUNDS = 1

# ---------------------------------------------------------------------------
# Matching tables — explicit and data-driven.
# Sink kind (static.py / data/patterns.json) -> tactic bug classes
# (mutations.py BASE_TACTICS). A sink kind with no entry here has no
# tactic class in the library yet: it is reported as uncovered, not
# silently probed with the wrong class.
# ---------------------------------------------------------------------------

SINK_TO_CLASSES = {
    # Echo of user input into HTML -> cross-site scripting.
    "sink-echo": ["xss"],
    # $wpdb query with interpolation -> SQL injection.
    "sink-sql": ["sqli"],
    # include/require from a variable -> path traversal / LFI.
    "sink-include": ["lfi"],
    # wp_remote_* to a variable URL -> SSRF.
    "sink-ssrf": ["ssrf"],
    # file_get_contents from a variable -> LFI or SSRF.
    "sink-file-get": ["lfi", "ssrf"],
    # move_uploaded_file / wp_handle_upload -> file upload.
    # Executable: build_probe attaches a multipart body (fields +
    # file part) and massprobe/probes.py send it with --data-binary.
    "sink-upload": ["file-upload"],
    # wp_redirect / Location header from user input -> open redirect.
    "sink-redirect": ["open-redirect"],
    # XML parser on imported/uploaded files -> XXE.
    "sink-xxe": ["xxe"],
    # eval / create_function / assert with a variable -> command exec.
    "sink-eval": ["rce"],
    "sink-create-function": ["rce"],
    "sink-assert": ["rce"],
    # phar:// scheme / file ops on a variable path -> LFI via Phar.
    "sink-phar": ["lfi"],
    # ZipArchive->extractTo without validation -> path traversal.
    "sink-zip-slip": ["lfi"],
    # file_put_contents with a variable path -> arbitrary file write.
    "sink-file-put": ["lfi"],
    # Image metadata read (pair with an echo on the same path) -> XSS.
    "sink-exif": ["xss"],
    # unserialize() / maybe_unserialize() on user input -> object
    # injection. Template-only class (see TEMPLATE_ONLY_CLASSES):
    # the mutation engine has no unserialize class, so these probes
    # come from a small static template list instead.
    "sink-unserialize": ["unserialize"],
    # fputcsv() writing user-sourced fields raw -> CSV formula
    # injection. Template-only class (see TEMPLATE_ONLY_CLASSES).
    "sink-csv": ["csv-injection"],
    # update_option / update_user_meta reachable by a low role ->
    # object-id tampering / privilege escalation.
    "sink-update-option": ["idor", "auth-bypass"],
    "sink-update-user-meta": ["idor", "auth-bypass"],
    # Forward-compatible kinds (not in data/patterns.json yet):
    # cache poisoning, race conditions, export, AI endpoints.
    "sink-cache": ["cache-poisoning"],
    "sink-race": ["business-logic"],
    "sink-export": ["business-logic"],
    "sink-ai": ["ssrf"],
}

# Sink kinds the tactic library has NO class for (yet). Listed in
# binder.json as uncovered — never probed with a wrong class.
# Currently empty: sink-unserialize and sink-csv are covered by the
# template-only classes in TEMPLATE_ONLY_CLASSES below, and every
# other known sink kind maps in SINK_TO_CLASSES. Keep the table: a
# future sink kind with no class belongs here, not in a silent skip.
UNCOVERED_SINK_KINDS = {}

# Static finding kind (gate findings, not sinks) -> tactic classes.
# These bind to the finding's entry point.
FINDING_KIND_TO_CLASSES = {
    "missing-cap-check": ["idor"],
    "missing-nonce": ["csrf"],
    "rest-no-perm": ["idor", "info-disclosure"],
}

# Tactic classes whose probes cannot be executed by the current
# probe runner (single curl, urlencoded only) and why. Currently
# empty: file upload gained multipart support (build_probe attaches
# a multipart body, massprobe/probes.py send it with --data-binary),
# so no class is deferred for transport reasons any more. Keep the
# table — a future class the runner cannot execute belongs here.
NON_EXECUTABLE_CLASSES = {}

# ---------------------------------------------------------------------------
# Template-only classes (gap 2): bug classes with NO mutation-engine
# class in mutations.py BASE_TACTICS. Their probes come from a small
# static template list here instead of generate_stream — deliberately
# kept out of the mutation engine so the tactic counts (181,731
# total, asserted by tests/test_spec10.py) do not change. Each
# template carries a {value} slot filled with the class base value.
# ---------------------------------------------------------------------------

TEMPLATE_ONLY_CLASSES = {
    # CWE-502: PHP object injection via unserialize() on user input.
    # Proof shape: a serialized object whose string property carries
    # the canary — if the property is ever echoed (error message,
    # debug output, second-order display), the marker fires.
    "unserialize": [
        'O:8:"stdClass":1:{s:4:"test";s:19:"{value}";}',
        'O:7:"WP_AUDIT":1:{s:1:"x";s:19:"{value}";}',
        'a:1:{s:4:"test";s:19:"{value}";}',
        'O:8:"stdClass":0:{}',
        'C:11:"ArrayObject":19:{x:i:0;a:1:{s:4:"test";s:19:"{value}";}}',
    ],
    # CWE-1236 / CSV formula injection: a field value starting with
    # =, +, - or @ that an export writes raw into a CSV row. Proof
    # shape: a formula whose string part carries the canary — if the
    # exported CSV contains it verbatim, the export is injectable.
    "csv-injection": [
        '={value}',
        '+{value}',
        '-{value}',
        '@{value}',
        '=2+5+{value}',
        '={value}|calc',
    ],
}

# Default injected value per template-only class (same role as
# mutations.DEFAULT_BASE_VALUE; canary-bearing so marker_for_tactic
# finds the verbatim marker in the payload).
TEMPLATE_ONLY_BASE_VALUE = {
    "unserialize": "WP-AUDIT-CANARY-UNS",
    "csv-injection": "WP-AUDIT-CANARY-CSV",
}

# Canary carried inside uploaded dummy file content (not the file
# name): if a handler echoes the uploaded file back (inline SVG,
# preview, error message), the marker fires. For script uploads
# (.php) the proof needs a second request to the stored file URL,
# which the single-probe binder screen does not do — those probes
# rely on status/ triage signals instead.
UPLOAD_CANARY = "WP-AUDIT-CANARY-UPLOAD"


def template_only_tactics(bug_class, limit=None, canary_suffix=None):
    """Yield tactic dicts for a template-only class, in list order.

    Pure generator (no lab, no network). Tactic shape matches the
    mutation engine's: {id, bug_class, base_template, payload,
    mutations, score}. ``canary_suffix`` (e.g. AMP-A1B2C3D4) is
    appended to the class canary in the base value, so template-only
    tactics carry the same per-audit marker as engine tactics —
    except unserialize, whose templates embed a serialized length
    prefix (s:19) for the value: suffixing it would break the length
    and make unserialize() fail, so its marker stays fixed.
    Raises ValueError for an unknown class.
    """
    templates = TEMPLATE_ONLY_CLASSES.get(bug_class)
    if templates is None:
        raise ValueError("unknown template-only class %r (known: %s)"
                         % (bug_class,
                            ", ".join(sorted(TEMPLATE_ONLY_CLASSES))))
    value = TEMPLATE_ONLY_BASE_VALUE.get(bug_class, "test")
    if bug_class != "unserialize":
        value = suffix_canaries_in_text(value, canary_suffix)
    yielded = 0
    for index, template in enumerate(templates):
        yield {
            "id": "%s-tpl-%02d" % (bug_class, index),
            "bug_class": bug_class,
            "base_template": template,
            "payload": template.replace("{value}", value),
            "mutations": [],
            "score": 0.50,
        }
        yielded += 1
        if limit is not None and yielded >= limit:
            return


def upload_mime_for(filename):
    """MIME type for an upload filename, by extension. Pure."""
    name = str(filename or "").lower()
    if name.endswith(".svg"):
        return "image/svg+xml"
    if name.endswith((".php", ".phtml", ".php5")):
        return "application/x-php"
    if name.endswith((".jpg", ".jpeg")):
        return "image/jpeg"
    if name.endswith(".png"):
        return "image/png"
    if name.endswith(".gif"):
        return "image/gif"
    if name.endswith(".txt"):
        return "text/plain"
    if name.endswith(".html"):
        return "text/html"
    return "application/octet-stream"


def upload_file_content(filename, tactic=None, canary_suffix=None):
    """Dummy file content for an upload probe. Pure function.

    SVG payloads travel verbatim (the tactic payload IS svg markup,
    or an svg wrapper is built around the canary). Script payloads
    get a harmless echo of the canary — no real code runs in the lab
    from this content; the file only proves the upload path accepts
    the extension. Anything else gets plain canary text.
    ``canary_suffix`` suffixes the canary in the content, matching
    the suffixed vulnerable_marker build_probe sets for the probe.
    """
    name = str(filename or "").lower()
    payload = str((tactic or {}).get("payload", "") or "")
    marker = with_audit_suffix(UPLOAD_CANARY, canary_suffix)
    if name.endswith(".svg"):
        if "<svg" in payload.lower():
            return payload
        return ('<svg xmlns="http://www.w3.org/2000/svg" '
                'onload="alert(\'%s\')"></svg>' % marker)
    if name.endswith((".php", ".phtml", ".php5")):
        return "<?php echo '%s'; ?>" % marker
    return "%s\n" % marker


def build_upload_multipart(binding, tactic, canary_suffix=None):
    """Multipart spec for a file-upload binding + tactic. Pure.

    Returns {"fields": {...}, "files": {param: (filename, content,
    mime)}}. Text fields are the target's fixed params (e.g. the
    AJAX action); the file part is the binding param, named with the
    tactic payload as filename. No boundary here — the transport
    generates one (reproducible runs can pass one through).
    ``canary_suffix`` suffixes the canary in the file content.
    """
    binding = binding or {}
    tactic = tactic or {}
    filename = str(tactic.get("payload", "") or "upload-test.txt")
    param = binding.get("param") or "file"
    return {
        "fields": dict(binding.get("fixed_params") or {}),
        "files": {param: (filename,
                          upload_file_content(filename, tactic,
                                              canary_suffix),
                          upload_mime_for(filename))},
    }


def rewrite_ssrf_payload_for_oob(payload, callback_url):
    """Rewrite an SSRF tactic payload to point at the OOB listener.

    Pure function. A bare URL payload ("http://127.0.0.1/...") is
    replaced whole by the callback URL. A param-fragment payload
    ("q=http://127.0.0.1/x") has each URL-looking value replaced.
    A payload with no URL in it is returned unchanged (nothing to
    point at the listener — the probe still runs, just without an
    OOB callback).
    """
    payload = str(payload or "")
    callback_url = str(callback_url or "")
    if not callback_url:
        return payload
    if re.match(r"^https?://\S+$", payload):
        return callback_url
    try:
        pairs = urllib.parse.parse_qsl(payload, keep_blank_values=True)
    except Exception:
        pairs = []
    if not pairs:
        return payload
    rewritten = []
    changed = False
    for key, value in pairs:
        if re.match(r"^https?://\S+$", value):
            rewritten.append((key, callback_url))
            changed = True
        else:
            rewritten.append((key, value))
    if not changed:
        return payload
    return urllib.parse.urlencode(rewritten)


def register_oob_canary(listener, slug, binding_id):
    """Register one OOB canary for one SSRF binding. Pure-ish helper.

    Returns (canary, callback_url): the canary is unique per binding
    so a listener hit can be attributed back to it; the callback URL
    is what the probe payload is rewritten to. The listener object
    only needs a callback_url(path) method (OOBListener, or a stub
    in tests).
    """
    import secrets
    token = secrets.token_hex(4).upper()
    canary = "CANARY-OOB-%s" % token
    callback_url = listener.callback_url(canary)
    return canary, callback_url

# Benign value used by the negative (baseline) control and by
# bindings whose sink carries no parameter name.
BENIGN_VALUE = "1"

# Role privilege ranks (same ordering as probes.py).
_ROLE_RANK = {
    "unauthenticated": 0,
    "subscriber": 1,
    "customer": 1,
    "contributor": 2,
    "author": 3,
    "editor": 4,
    "admin": 5,
    "administrator": 5,
}

# WordPress capability -> lowest role that holds it. Used only to
# decide the expected status of a guarded target; an unknown
# capability means "cannot evaluate — no status expectation".
_CAP_MIN_ROLE = {
    "read": "subscriber",
    "edit_posts": "contributor",
    "publish_posts": "author",
    "upload_files": "author",
    "edit_others_posts": "editor",
    "publish_pages": "editor",
    "manage_options": "administrator",
    "edit_users": "administrator",
    "install_plugins": "administrator",
    "activate_plugins": "administrator",
    "delete_users": "administrator",
    "promote_users": "administrator",
}

# Canary markers look like CANARY-<slug>-<8 hex> or WP-AUDIT-CANARY-*.
_CANARY_RE = re.compile(r"(?:CANARY|WP-AUDIT-CANARY)-[A-Z0-9][A-Z0-9\-]*")

# $_GET['name'] / $_POST["name"] / $_REQUEST / $_COOKIE / $_FILES.
_PARAM_RE = re.compile(
    r"\$_(?:GET|POST|REQUEST|COOKIE|FILES)\s*\[\s*['\"]"
    r"([A-Za-z0-9_\-\.]+)['\"]\s*\]")


# ---------------------------------------------------------------------------
# Map: static entry points -> callable targets
# ---------------------------------------------------------------------------

def _clean_rest_route(name):
    """Turn a register_rest_route name into a callable path.

    Delegates to :func:`wpaudit.restns.clean_rest_route`: regex groups
    become a concrete sample value (first enum branch, else ``1``) and
    the ``/wp-json/`` prefix is added when missing. Anything that is
    not a plain path segment after that is left as-is so the failure
    is visible in the probe log instead of silently probing a wrong
    URL.
    """
    from .restns import clean_rest_route as _shared_clean
    return _shared_clean(name)


def target_for_entry(entry, shortcode_fixtures=None):
    """Map ONE static entry point to a callable target, or None.

    Returns (target_dict, None) when the entry point is callable
    over HTTP, or (None, reason) when it is not (shortcode, menu,
    cron, activation, init hook — recorded, not probed).
    ``shortcode_fixtures`` maps a shortcode name to its seeded
    fixture record (factory.ensure_shortcode_fixtures); a shortcode
    WITH a fixture maps to a GET of the seeded post instead of
    being skipped.
    """
    kind = (entry or {}).get("type", "")
    name = (entry or {}).get("name", "")
    role = str((entry or {}).get("role") or "unauthenticated").lower()
    gates = (entry or {}).get("gates") or {}
    if kind in ("ajax-auth", "ajax-nopriv"):
        method, path = "POST", "/wp-admin/admin-ajax.php"
        fixed = {"action": name}
    elif kind in ("admin-post", "admin-post-nopriv"):
        method, path = "POST", "/wp-admin/admin-post.php"
        fixed = {"action": name}
    elif kind == "admin-action":
        method, path = "POST", "/wp-admin/admin.php"
        fixed = {"action": name}
    elif kind == "rest":
        method, path = "GET", _clean_rest_route(name)
        fixed = {}
    elif kind == "shortcode":
        # With a seeded fixture (factory.ensure_shortcode_fixtures),
        # the shortcode IS callable: GET the seeded post and the
        # shortcode renders. Without one it stays uncallable.
        fixture = (shortcode_fixtures or {}).get(name)
        if isinstance(fixture, dict) and fixture.get("id") is not None:
            return {
                "id": "%s:%s" % (kind, name),
                "kind": kind,
                "name": name,
                "role": role,
                "method": "GET",
                "path": "/?p=%s" % fixture["id"],
                "fixed_params": {},
                "file": (entry or {}).get("file", ""),
                "line": (entry or {}).get("line"),
                "callback": (entry or {}).get("callback"),
                "gates": gates,
                "guarded": False,
                "capability": (entry or {}).get("capability"),
                "shortcode_fixture": fixture["id"],
            }, None
        return None, ("shortcode %r needs a seeded post containing "
                      "[%s ...] — not directly callable over HTTP"
                      % (name, name))
    elif kind in ("menu",):
        return None, ("menu page %r is an admin screen, not a probe "
                      "endpoint" % name)
    elif kind == "cron":
        return None, ("cron hook %r is not directly callable over HTTP"
                      % name)
    elif kind == "activation":
        return None, ("activation hook %r runs once at activation, "
                      "not a probe endpoint" % name)
    elif kind == "init":
        return None, ("init hook %r fires on every request — no "
                      "dedicated endpoint to probe" % name)
    else:
        return None, ("entry kind %r has no HTTP mapping yet" % kind)
    guarded = bool(gates.get("has_cap_check")) or (
        kind == "rest" and bool(gates.get("has_permission_callback"))
        and not bool(gates.get("permission_callback_true")))
    return {
        "id": "%s:%s" % (kind, name),
        "kind": kind,
        "name": name,
        "role": role,
        "method": method,
        "path": path,
        "fixed_params": fixed,
        "file": (entry or {}).get("file", ""),
        "line": (entry or {}).get("line"),
        "callback": (entry or {}).get("callback"),
        "gates": gates,
        "guarded": guarded,
        "capability": (entry or {}).get("capability"),
    }, None


def extract_params_from_snippet(snippet):
    """Parameter names read from $_GET/$_POST/... in a code snippet.

    Pure function: returns the names in first-seen order, deduped.
    """
    seen = []
    for match in _PARAM_RE.finditer(str(snippet or "")):
        name = match.group(1)
        if name not in seen:
            seen.append(name)
    return seen


def _callback_short_name(callback):
    """Short function name of a callback ("Cls::method" -> "method",
    "ns\\func" -> "func", "obj->method" -> "method")."""
    short = re.split(r"[:>\\\\]+", str(callback or ""))[-1].strip()
    return short


def _heuristic_match(sink, target):
    """Why a sink in another file may still belong to this target.

    Returns a reason string, or None when there is no evidence.
    The checks are deliberately narrow — a shared word is not
    enough; the sink must name the target's own callback or its
    route/action name:
    (a) the sink's recorded function/callback equals the target's
        callback (short name);
    (b) the sink snippet mentions the target's callback short name;
    (c) the sink snippet mentions the target's route/action name
        (e.g. the AJAX action the handler reads).
    A match only ever ADDS a sink to a target's list; it never
    removes the same-file binding, and a sink with no match at all
    stays unbound for manual review.
    """
    sink = sink or {}
    target = target or {}
    callback = _callback_short_name(target.get("callback"))
    sink_func = _callback_short_name(
        sink.get("function") or sink.get("callback") or "")
    if callback and sink_func and sink_func == callback:
        return "sink function matches target callback %r" % callback
    snippet = str(sink.get("snippet", "") or "")
    if callback and len(callback) >= 4 and callback in snippet:
        return "sink snippet mentions target callback %r" % callback
    name = str(target.get("name") or "")
    if name and len(name) >= 4 and name in snippet:
        return "sink snippet mentions target action/route %r" % name
    return None


def build_target_map(static_data, shortcode_fixtures=None):
    """Build the target map from static analysis data.

    static_data is the dict static.py analyze() returns
    (entry_points + sinks + findings). Returns {"targets": [...],
    "skipped_entries": [...], "unbound_sinks": [...],
    "heuristic_sinks": [...]}. A sink is unbound when no entry
    point lives in the same file AND no heuristic match names its
    target (the sink may still be reachable, but the binder cannot
    prove which endpoint reaches it — it is listed for manual
    review, not silently attached to a random endpoint).
    ``shortcode_fixtures`` maps shortcode names to seeded fixture
    records; shortcode entries with a fixture become GET targets
    on the seeded post (see target_for_entry).
    """
    static_data = static_data or {}
    targets = []
    skipped_entries = []
    for entry in static_data.get("entry_points") or []:
        target, reason = target_for_entry(entry, shortcode_fixtures)
        if target is None:
            skipped_entries.append({
                "type": (entry or {}).get("type"),
                "name": (entry or {}).get("name"),
                "file": (entry or {}).get("file", ""),
                "line": (entry or {}).get("line"),
                "reason": reason,
            })
        else:
            targets.append(target)
    # Sinks grouped by file, so each target only binds sinks from
    # its own file (same-file heuristic — see module docstring).
    sinks_by_file = {}
    for sink in static_data.get("sinks") or []:
        sinks_by_file.setdefault(sink.get("file", ""), []).append(sink)
    for target in targets:
        target["sinks"] = sinks_by_file.get(target["file"], [])
    target_files = {t["file"] for t in targets}
    # Second pass: sinks in files with no entry point get a
    # heuristic match (callback / action name) before they are
    # declared unbound. A sink matched here is attached to the
    # target with a match_reason, so the report shows WHY it was
    # bound instead of silently inheriting the same-file rule.
    heuristic_sinks = []
    unbound_sinks = []
    for sink in static_data.get("sinks") or []:
        if sink.get("file", "") in target_files:
            continue
        matched = []
        for target in targets:
            reason = _heuristic_match(sink, target)
            if reason:
                matched.append((target, reason))
        if not matched:
            unbound_sinks.append({
                "kind": sink.get("kind"),
                "pattern": sink.get("pattern"),
                "file": sink.get("file", ""),
                "line": sink.get("line"),
                "reason": ("no entry point in the same file and no "
                           "callback/action-name match"),
            })
            continue
        for target, reason in matched:
            attached = dict(sink)
            attached["match_reason"] = reason
            target.setdefault("sinks", []).append(attached)
            heuristic_sinks.append({
                "kind": sink.get("kind"),
                "pattern": sink.get("pattern"),
                "file": sink.get("file", ""),
                "line": sink.get("line"),
                "target_id": target["id"],
                "reason": reason,
            })
    return {"targets": targets, "skipped_entries": skipped_entries,
            "unbound_sinks": unbound_sinks,
            "heuristic_sinks": heuristic_sinks}


# ---------------------------------------------------------------------------
# Match: sinks + gate findings -> bindings
# ---------------------------------------------------------------------------

def _expected_status(target):
    """Expected HTTP status for a probe against this target.

    Guarded target + a role that cannot pass the guard -> 403
    (a 200 there is the guard-bypass signal triage looks for).
    Anything else -> None (no status expectation; only markers /
    body anomalies count). The guard can only be evaluated when
    the capability is known; an unknown capability means no
    expectation for low roles either.
    """
    if not target.get("guarded"):
        return None
    role = target.get("role", "unauthenticated")
    if role == "unauthenticated":
        return 403
    cap = target.get("capability")
    min_role = _CAP_MIN_ROLE.get(str(cap or ""))
    if min_role is None:
        return None
    if _ROLE_RANK.get(role, 99) < _ROLE_RANK.get(min_role, 99):
        return 403
    return None


def _binding_score(bug_class, sink_severity, plugin_type, history,
                   guarded, direct_input):
    """Score for ordering bindings (float 0.05..1.0).

    Class base + plugin-type boost + sink severity + a bonus when
    the endpoint has no guard at all; a penalty when the sink
    pattern itself shows no direct user input (the flow is then
    unproven, not impossible).
    """
    score = CLASS_BASE_SCORE.get(bug_class, 0.50)
    boosts = PLUGIN_TYPE_BOOSTS.get(str(plugin_type or "general"), {})
    score += boosts.get(bug_class, 0.0)
    if isinstance(history, dict):
        score += min(0.15 * int(history.get(bug_class, 0) or 0), 0.45)
    score += {"critical": 0.15, "high": 0.10, "medium": 0.05,
              "low": 0.0}.get(str(sink_severity or "").lower(), 0.0)
    if not guarded:
        score += 0.10
    if not direct_input:
        score -= 0.10
    return round(max(0.05, min(1.0, score)), 3)


def build_bindings(static_data, plugin_type="general", history=None,
                   shortcode_fixtures=None):
    """Build (target, param, bug_class) bindings from static data.

    Returns {"bindings": [...], "targets": [...],
    "skipped_entries": [...], "unbound_sinks": [...],
    "heuristic_sinks": [...],
    "deferred": [...], "uncovered": [...]}. Bindings are deduped
    by (target_id, param, bug_class) and sorted by score desc.
    A binding is executable unless its class is in
    NON_EXECUTABLE_CLASSES (currently empty — file upload gained
    multipart support) — those are reported as deferred, not probed.
    ``shortcode_fixtures`` maps shortcode names to seeded fixture
    records; shortcode entries with a fixture become GET targets
    on the seeded post instead of being skipped.
    """
    mapped = build_target_map(static_data, shortcode_fixtures)
    targets = mapped["targets"]
    targets_by_file_line = {}
    for target in targets:
        targets_by_file_line[(target["file"], target["line"])] = target
    bindings = {}
    uncovered = []

    def _add(target, param, param_source, bug_class, sink_kinds,
             sink_severity, direct_input, finding_ids):
        key = (target["id"], param, bug_class)
        score = _binding_score(bug_class, sink_severity, plugin_type,
                               history, target["guarded"], direct_input)
        if key in bindings:
            existing = bindings[key]
            existing["score"] = max(existing["score"], score)
            for kind in sink_kinds:
                if kind not in existing["sink_kinds"]:
                    existing["sink_kinds"].append(kind)
            for fid in finding_ids:
                if fid not in existing["finding_ids"]:
                    existing["finding_ids"].append(fid)
            return
        executable = bug_class not in NON_EXECUTABLE_CLASSES
        bindings[key] = {
            "id": "b%d" % len(bindings),
            "target_id": target["id"],
            "target_kind": target["kind"],
            "method": target["method"],
            "path": target["path"],
            "fixed_params": dict(target["fixed_params"]),
            "role": target["role"],
            "param": param,
            "param_source": param_source,
            "bug_class": bug_class,
            "sink_kinds": list(sink_kinds),
            "finding_ids": list(finding_ids),
            "score": score,
            "guarded": target["guarded"],
            "expected": _expected_status(target),
            "executable": executable,
            "reason": "" if executable else NON_EXECUTABLE_CLASSES[
                bug_class],
        }

    # 1. Sinks in the same file as a callable target.
    for target in targets:
        for sink in target.get("sinks") or []:
            kind = sink.get("kind", "")
            classes = SINK_TO_CLASSES.get(kind)
            if classes is None:
                uncovered.append({
                    "kind": kind,
                    "pattern": sink.get("pattern"),
                    "file": sink.get("file", ""),
                    "line": sink.get("line"),
                    "reason": UNCOVERED_SINK_KINDS.get(
                        kind, "no tactic class mapped for sink kind %r"
                        % kind),
                })
                continue
            params = extract_params_from_snippet(sink.get("snippet", ""))
            if not params:
                params = [DEFAULT_PARAM]
                param_source = "fallback"
            else:
                param_source = "sink"
            # The sink pattern's user_input flag (data/patterns.json)
            # says whether the pattern itself shows direct user input.
            direct_input = _sink_user_input(sink.get("pattern", ""))
            for param in params:
                for bug_class in classes:
                    _add(target, param, param_source, bug_class, [kind],
                         sink.get("severity_hint"), direct_input, [])
    # 2. Gate findings (missing cap check / nonce / REST permission)
    #    bound to their entry point.
    for finding in (static_data or {}).get("findings") or []:
        if not isinstance(finding, dict):
            continue
        classes = FINDING_KIND_TO_CLASSES.get(finding.get("kind", ""))
        if not classes:
            continue
        target = targets_by_file_line.get(
            (finding.get("file", ""), finding.get("line")))
        if target is None:
            continue
        sink_params = []
        for sink in target.get("sinks") or []:
            sink_params.extend(
                extract_params_from_snippet(sink.get("snippet", "")))
        for bug_class in classes:
            if bug_class == "idor":
                param = sink_params[0] if sink_params else "id"
                param_source = ("sink" if sink_params else "finding")
            else:
                param = sink_params[0] if sink_params else DEFAULT_PARAM
                param_source = ("sink" if sink_params else "finding")
            _add(target, param, param_source, bug_class, [],
                 "medium", True, [finding.get("id", "")])
    ordered = sorted(bindings.values(),
                     key=lambda b: (-b["score"], b["target_id"],
                                    b["param"], b["bug_class"]))
    # Stable binding ids after sorting (b0 = highest score).
    for index, binding in enumerate(ordered):
        binding["id"] = "b%d" % index
    deferred = [b for b in ordered if not b["executable"]]
    return {"bindings": ordered, "targets": targets,
            "skipped_entries": mapped["skipped_entries"],
            "unbound_sinks": mapped["unbound_sinks"],
            "heuristic_sinks": mapped.get("heuristic_sinks") or [],
            "deferred": deferred, "uncovered": uncovered}


def _sink_user_input(pattern_name):
    """True when the sink pattern is flagged user_input in
    data/patterns.json. Pure lookup; unknown patterns count as
    not-direct (unproven flow, not impossible)."""
    try:
        from .static import load_patterns
        for sink in load_patterns()["sinks"]:
            if sink.get("name") == pattern_name:
                return bool(sink.get("user_input"))
    except Exception:
        pass
    return False


# ---------------------------------------------------------------------------
# Generate: tactics -> task-format probes (massprobe._adapt_probe shape)
# ---------------------------------------------------------------------------

def canary_in_payload(payload):
    """The canary marker inside a payload, verbatim, or None.

    Only a verbatim canary is trusted as a vulnerable_marker: a
    mutated canary (case flip, encoding) would not match the
    response either, so it cannot confirm anything.
    """
    match = _CANARY_RE.search(str(payload or ""))
    return match.group(0) if match else None


def marker_for_tactic(tactic):
    """vulnerable_marker for a tactic, or None.

    Canary-bearing classes (xss, ssrf, xxe, rce) use the verbatim
    canary when the payload carries one. LFI uses the classic
    /etc/passwd marker "root:". Every other class has no reliable
    response marker — triage (error markers, status/length
    anomalies) is the signal there, not run_probe's marker check.
    """
    tactic = tactic or {}
    marker = canary_in_payload(tactic.get("payload", ""))
    if marker:
        return marker
    if tactic.get("bug_class") == "lfi" and \
            "etc/passwd" in str(tactic.get("payload", "")):
        return "root:"
    return None


def _tactic_param_names(tactic):
    """Parameter-name variants the tactic's payload may assign to.

    Templates with a {param} slot render with DEFAULT_PARAM ("q")
    and mutate that name (case, plural, prefix, array suffix).
    Any of those names in a parsed payload means "the binding
    param's value" — the binder renames it to the real param.
    """
    names = {DEFAULT_PARAM.lower()}
    try:
        for variant in param_name_variants(DEFAULT_PARAM):
            names.add(str(variant).lower())
    except Exception:
        pass
    return names


def build_probe(binding, tactic, canary_suffix=None):
    """Build ONE task-format probe from a binding + tactic.

    Task format is what massprobe._adapt_probe accepts: {id, title,
    role, method, path, params, expected, cvss_vector, control}.
    When the tactic's base template carries a {param} slot, the
    payload is a param-assignment fragment ("q=2",
    "action=delete&q=1"): it is parsed and the injected value is
    routed into the binding's param (the param the sink actually
    reads); other assignments (e.g. action=delete) are kept as
    extra params. Templates without {param} go whole into the
    binding param's value. ``canary_suffix`` suffixes the
    file-upload marker (and the dummy file content) so the probe's
    marker check keys on the same per-audit marker as every other
    class; other classes already carry the suffix in the tactic
    payload via generate_tactics.
    """
    binding = binding or {}
    tactic = tactic or {}
    payload = str(tactic.get("payload", ""))
    params = dict(binding.get("fixed_params") or {})
    param = binding.get("param") or DEFAULT_PARAM
    tactic_param_names = _tactic_param_names(tactic)
    if "{param}" in str(tactic.get("base_template", "")):
        try:
            pairs = urllib.parse.parse_qsl(
                payload, keep_blank_values=True)
        except Exception:
            pairs = []
        if pairs:
            for key, value in pairs:
                if str(key).lower() in tactic_param_names:
                    params[param] = value
                else:
                    params[key] = value
            if param not in params:
                # The fragment assigned to no known param name —
                # fall back to the whole payload as the value.
                params[param] = payload
        else:
            params[param] = payload
    else:
        params[param] = payload
    bug_class = tactic.get("bug_class") or binding.get("bug_class", "")
    # Open redirect: the vulnerable response IS a redirect, so the
    # "not redirecting" baseline is 200 — a 302 there is the
    # anomaly triage flags. Every other class uses the target's
    # expected status (403 for guarded, else none).
    expected = binding.get("expected")
    if bug_class == "open-redirect":
        expected = 200
    # File upload: the payload is a FILENAME, so it cannot travel
    # urlencoded — it rides as a multipart file part (fields = the
    # target's fixed params, file = the binding param). The marker
    # is the canary inside the dummy file content: it fires only
    # when the handler echoes the uploaded file back.
    marker = marker_for_tactic(tactic)
    multipart = None
    if bug_class == "file-upload":
        multipart = build_upload_multipart(binding, tactic,
                                           canary_suffix)
        marker = with_audit_suffix(UPLOAD_CANARY, canary_suffix)
    probe = {
        "id": "binder-%s-%s" % (binding.get("id", "?"),
                                tactic.get("id", "?")),
        "title": "Binder %s %s=%s [%s]" % (
            binding.get("target_id", "?"), param,
            payload[:40], bug_class),
        "role": binding.get("role", "unauthenticated"),
        "method": binding.get("method", "GET"),
        "path": binding.get("path", "/"),
        "params": params,
        "expected": expected,
        "cvss_vector": None,
        "vulnerable_marker": marker,
        "control": ("binder screen probe — screening hit only, "
                    "control-pair confirmation required before any "
                    "finding"),
        "binder_binding": binding.get("id"),
        "binder_phase": "screen",
    }
    if multipart is not None:
        probe["multipart"] = multipart
    return probe


def build_control_pair(binding, tactic, canary_suffix=None):
    """Control pair for a binder probe (probes.py run_probe shape).

    Positive control: the same request as the admin role — the
    endpoint must answer 200 (alive + reachable by a privileged
    role). Negative control depends on the target:
    - guarded target: the same request as unauthenticated must be
      refused (403) — the guard must work for a role that should
      not reach it;
    - unguarded target: the same request with a BENIGN value as the
      probe role must answer 200 WITHOUT the marker — the marker
      must only appear with the payload, never on a normal
      response (rules out a marker that is ambient in the page).
    The pair is attached to the probe as positive_control /
    negative_control; run_probe keeps a CONFIRMED verdict only
    when BOTH pass. ``canary_suffix`` suffixes the file-upload
    marker in the negative control, matching build_probe.
    """
    positive = {"role": "admin", "expected_status": 200}
    if binding.get("guarded"):
        negative = {"role": "unauthenticated", "expected_status": 403}
    else:
        params = dict(binding.get("fixed_params") or {})
        param = binding.get("param") or DEFAULT_PARAM
        # File upload: the "benign value" is a harmless filename —
        # _run_control rebuilds the multipart body with a benign
        # text file under this name (see probes._run_control).
        if binding.get("bug_class") == "file-upload":
            params[param] = "benign.txt"
        else:
            params[param] = BENIGN_VALUE
        negative = {
            "role": binding.get("role", "unauthenticated"),
            "expected_status": 200,
            "params": params,
        }
        marker = marker_for_tactic(tactic)
        if binding.get("bug_class") == "file-upload":
            marker = with_audit_suffix(UPLOAD_CANARY, canary_suffix)
        if marker:
            negative["expected_marker_absent"] = marker
    return positive, negative


def family_key(tactic):
    """Family of a tactic: (bug_class, base_template). Siblings
    share the family — same sink, same payload shape, different
    mutation chain."""
    tactic = tactic or {}
    return (tactic.get("bug_class", ""),
            tactic.get("base_template", ""))


def family_stream(bug_class, base_template, plugin_type="general",
                  history=None, limit=None, canary_suffix=None):
    """Yield sibling tactics of ONE family, lazily.

    Filters the class generator without materialising it; stops
    after ``limit`` siblings. Generation order inside a family is
    base first, then single-operator variants, then pairs, then
    triples — the same priority the screen phase uses.
    Template-only classes (no mutation-engine class) yield their
    static templates instead — a family there is just its template
    list, so expansion re-screens nothing new (the screen run
    already covered them; the done-ids check skips the repeats).
    ``canary_suffix`` is passed through so siblings carry the same
    per-audit marker as the screen tactics.
    """
    if bug_class in TEMPLATE_ONLY_CLASSES:
        for tactic in template_only_tactics(
                bug_class, limit=limit, canary_suffix=canary_suffix):
            if tactic.get("base_template") != base_template:
                continue
            yield tactic
        return
    yielded = 0
    for tactic in generate_tactics(bug_class, plugin_type=plugin_type,
                                   history=history,
                                   canary_suffix=canary_suffix):
        if tactic.get("base_template") != base_template:
            continue
        yield tactic
        yielded += 1
        if limit is not None and yielded >= limit:
            return


# ---------------------------------------------------------------------------
# Dry-run counts (execution-free, pure)
# ---------------------------------------------------------------------------

def estimate_binder_counts(static_data, plugin_type="general",
                           budget=None, sample_per_binding=None,
                           shortcode_fixtures=None):
    """Dry-run binder counts, computed PURELY from static data —
    no execution, no network.

    screen_probes is an upper bound: executable bindings x
    sample_per_binding, capped by the budget. (A class may hold
    fewer tactics than the sample — the real run then simply
    streams fewer.)
    """
    if budget is None:
        budget = DEFAULT_TACTICS_BUDGET
    if sample_per_binding is None:
        sample_per_binding = SAMPLE_PER_BINDING
    built = build_bindings(static_data, plugin_type,
                           shortcode_fixtures=shortcode_fixtures)
    executable = [b for b in built["bindings"] if b["executable"]]
    screen_probes = min(len(executable) * sample_per_binding, budget)
    return {
        "targets": len(built["targets"]),
        "bindings": len(built["bindings"]),
        "executable_bindings": len(executable),
        "deferred_bindings": len(built["deferred"]),
        "screen_probes": screen_probes,
        "unbound_sinks": len(built["unbound_sinks"]),
        "heuristic_sinks": len(built.get("heuristic_sinks") or []),
        # Counts-only dict for the dry-run plan printout (cli.py
        # formats these with %d): skipped_entries stays a COUNT
        # here.  The run summary below keeps the entry list.
        "skipped_entries": len(built["skipped_entries"]),
        "uncovered_sinks": len(built["uncovered"]),
    }


# ---------------------------------------------------------------------------
# Runner: screen -> confirm -> expand
# ---------------------------------------------------------------------------

def _load_done_ids(audit_dir):
    """Probe ids already run, from binder-checkpoint.json (resume)."""
    if not audit_dir:
        return set()
    path = os.path.join(audit_dir, BINDER_CHECKPOINT_FILE)
    try:
        with open(path, "r", encoding="utf-8") as handle:
            state = json.load(handle)
        if isinstance(state, dict):
            return set(state.get("done_ids") or [])
    except (OSError, ValueError):
        pass
    return set()


def _write_binder_checkpoint(audit_dir, state):
    """Write binder-checkpoint.json (atomic tmp + replace). Never
    raises: a failed checkpoint must not kill the run."""
    if not audit_dir:
        return None
    try:
        os.makedirs(audit_dir, exist_ok=True)
        path = os.path.join(audit_dir, BINDER_CHECKPOINT_FILE)
        tmp = path + ".tmp"
        payload = dict(state)
        payload["checkpoint_version"] = 1
        with open(tmp, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2, ensure_ascii=False)
        os.replace(tmp, path)
        return path
    except OSError:
        return None


def _remaining_seconds(started, max_time):
    """Seconds left of the time-box, or None when unbounded."""
    if max_time is None:
        return None
    return max_time - (time.monotonic() - started)


def _confirm_hit(lab_url, binding, tactic, cookies, context, output_dir,
                 timeout, canary_suffix=None):
    """Re-run ONE interesting hit WITH its control pair.

    Returns (result, confirmed, basis). Confirmed only when BOTH
    controls pass AND the evidence reproduces: either run_probe
    keeps CONFIRMED (marker + 200, controls passed) or the triage
    signal (canary / error marker / status anomaly) fires again
    on the re-run. A control failure, or a signal that does not
    reproduce, means not confirmed (flaky or ambient evidence).
    ``canary_suffix`` is passed to build_probe / build_control_pair
    so the re-run uses the same per-audit marker as the screen hit.
    """
    from .massprobe import _execute_one
    probe = build_probe(binding, tactic, canary_suffix)
    positive, negative = build_control_pair(binding, tactic,
                                            canary_suffix)
    probe["positive_control"] = positive
    probe["negative_control"] = negative
    probe["binder_phase"] = "confirm"
    probe["control"] = ("binder confirm — control pair attached, "
                        "CONFIRMED only kept when both controls pass")
    result = _execute_one(lab_url, probe, cookies, context, output_dir,
                          timeout)
    result["binder_binding"] = binding.get("id")
    result["binder_phase"] = "confirm"
    controls = result.get("controls") or {}
    pos_ok = bool((controls.get("positive") or {}).get("passed"))
    neg_ok = bool((controls.get("negative") or {}).get("passed"))
    if not (pos_ok and neg_ok):
        result["confirm_basis"] = ("not confirmed — control pair "
                                   "failed (positive %s, negative %s)"
                                   % ("passed" if pos_ok else "FAILED",
                                      "passed" if neg_ok else "FAILED"))
        return result, False, result["confirm_basis"]
    if result.get("verdict") == "CONFIRMED":
        result["confirm_basis"] = "control pair passed + marker CONFIRMED"
        return result, True, result["confirm_basis"]
    # Marker-less hit (SQL error, length/status anomaly): the
    # signal must reproduce on the re-run.
    reproduced = triage([result])
    if reproduced:
        result["confirm_basis"] = (
            "control pair passed + triage signal reproduced: %s"
            % reproduced[0]["reason"])
        result["triage_reason"] = reproduced[0]["reason"]
        return result, True, result["confirm_basis"]
    result["confirm_basis"] = ("not confirmed — control pair passed "
                               "but the triage signal did not reproduce")
    return result, False, result["confirm_basis"]


def run_binder(static_data, lab_url, cookies=None, context=None,
               audit_dir=None, plugin_type="general", slug="",
               history=None, budget=None, max_time=None,
               sample_per_binding=SAMPLE_PER_BINDING,
               expand_per_hit=EXPAND_PER_HIT,
               progress=None, session_store=None, credentials=None,
               checkpoint_every=100, timeout=10, workers=10,
               shortcode_fixtures=None, oob=None, enable_oob=True,
               canary_suffix=None):
    """Run the binder: screen -> confirm -> expand.

    ``budget`` is the tactics budget remaining after the library
    probes (None = DEFAULT_TACTICS_BUDGET). ``max_time`` is seconds
    (or a "30m" string) left for the whole binder run.
    ``shortcode_fixtures`` maps shortcode names to seeded fixture
    records (factory.ensure_shortcode_fixtures); shortcode entries
    with a fixture become GET targets on the seeded post.
    ``oob`` is an optional OOBListener-like object (callback_url +
    check_hits) to use for blind-SSRF probes; when None and
    ``enable_oob`` is True, a lab-local OOBListener is started
    only when at least one SSRF binding exists, and stopped before
    this function returns. Pass enable_oob=False to skip the
    listener entirely. ``canary_suffix`` (e.g. AMP-A1B2C3D4, one
    per audit run) is appended to every WP-AUDIT-CANARY-* marker
    in the screen/confirm/expand tactics, and recorded in the
    returned summary (also written to binder.json) so the audit
    record shows the exact marker used. None keeps the fixed class
    markers (backward compatible). Returns a summary dict (also written to
    binder.json in audit_dir):
    {status, bindings, targets, screen, confirmed, expanded,
    budget_used, budget, oob, results}. ``results`` holds the FULL probe
    results only for interesting + confirmed probes (the short
    list) — the full screen dump is deliberately not stored, to
    bound disk; per-binding counts are in the summary.
    """
    require_localhost(lab_url)
    started = time.monotonic()
    if budget is None:
        budget = DEFAULT_TACTICS_BUDGET
    if isinstance(max_time, str):
        from .timebox import parse_max_time
        max_time = parse_max_time(max_time)
    cookies = dict(cookies or {})
    context = context or {}
    built = build_bindings(static_data, plugin_type, history,
                           shortcode_fixtures=shortcode_fixtures)
    bindings = [b for b in built["bindings"] if b["executable"]]
    bindings_by_id = {b["id"]: b for b in built["bindings"]}
    summary = {
        "status": "done",
        "slug": slug,
        "plugin_type": plugin_type,
        "canary_suffix": canary_suffix,
        "budget": budget,
        "budget_used": 0,
        "targets": len(built["targets"]),
        "bindings": len(built["bindings"]),
        "executable_bindings": len(bindings),
        "deferred_bindings": len(built["deferred"]),
        "unbound_sinks": len(built["unbound_sinks"]),
        "heuristic_sinks": len(built.get("heuristic_sinks") or []),
        # The skipped entry POINTS stay a list (the report renders
        # each one with its reason); the count lives under its own
        # key.  Storing only the count here crashed render_report
        # (it iterated the count as a list).
        "skipped_entries": built["skipped_entries"],
        "skipped_entries_count": len(built["skipped_entries"]),
        "uncovered_sinks": len(built["uncovered"]),
        "screen": {"total": 0, "completed": 0, "interesting": 0},
        "confirmed": [],
        "expanded": {"total": 0, "completed": 0, "interesting": 0},
        "oob": {"enabled": False, "listener_url": None,
                "canaries": {}},
        "results": [],
        "reason": "",
    }

    def _finish(status, reason=""):
        summary["status"] = status
        summary["reason"] = reason
        if audit_dir:
            try:
                os.makedirs(audit_dir, exist_ok=True)
                path = os.path.join(audit_dir, BINDER_JSON_FILE)
                with open(path, "w", encoding="utf-8") as handle:
                    json.dump(summary, handle, indent=2,
                              ensure_ascii=False)
                summary["binder_json"] = path
            except OSError:
                pass
        return summary

    if not bindings:
        return _finish("no-bindings",
                       "no executable (target, param, bug-class) "
                       "bindings from static analysis")
    if budget <= 0:
        return _finish("skipped",
                       "no tactics budget left after the library probes")
    remaining = _remaining_seconds(started, max_time)
    if remaining is not None and remaining <= 0:
        return _finish("skipped", "time-box already exceeded")

    # ---- OOB listener (blind SSRF) ---------------------------------
    # Started ONLY when at least one SSRF binding exists. One canary
    # per SSRF binding: the screen stream rewrites that binding's
    # SSRF payloads to the listener callback URL, and after the run
    # the listener is checked for hits (see the end of this
    # function). A listener that fails to start never kills the run
    # — SSRF probes then run with their plain localhost payloads.
    listener = oob
    listener_started_here = False
    oob_canaries = {}  # binding id -> (canary, callback_url)
    ssrf_bindings = [b for b in bindings if b["bug_class"] == "ssrf"]
    if ssrf_bindings and enable_oob:
        try:
            if listener is None and OOBListener is not None:
                listener = OOBListener()
                listener.start()
                listener_started_here = True
            if listener is not None:
                summary["oob"]["enabled"] = True
                summary["oob"]["listener_url"] = getattr(
                    listener, "url", None)
                for binding in ssrf_bindings:
                    canary, callback_url = register_oob_canary(
                        listener, slug, binding["id"])
                    oob_canaries[binding["id"]] = (canary, callback_url)
                    summary["oob"]["canaries"][canary] = {
                        "binding": binding["id"],
                        "target": binding["target_id"],
                        "fired": False,
                        "hit_count": 0,
                    }
        except Exception as exc:  # listener unavailable — run on
            listener = None
            oob_canaries = {}
            summary["oob"] = {"enabled": False, "listener_url": None,
                              "canaries": {},
                              "error": "OOB listener failed to start: "
                                       "%s" % exc}

    # ---- Phase 1: screen -------------------------------------------
    # Registry probe_id -> (binding, tactic), filled as the lazy
    # stream yields probes; used to resolve triage hits back to
    # their binding + family.
    registry = {}
    done_ids = _load_done_ids(audit_dir)
    screen_cap = min(budget, len(bindings) * sample_per_binding)

    def _screen_stream():
        for binding in bindings:
            bug_class = binding["bug_class"]
            if bug_class in TEMPLATE_ONLY_CLASSES:
                # Static templates, not the mutation engine (the
                # engine has no class for these sinks).
                stream = template_only_tactics(
                    bug_class, limit=sample_per_binding,
                    canary_suffix=canary_suffix)
            else:
                try:
                    stream = generate_stream(
                        [bug_class], budget=sample_per_binding,
                        plugin_type=plugin_type, history=history,
                        canary_suffix=canary_suffix)
                except ValueError:
                    continue
            for tactic in stream:
                # Blind SSRF: point this binding's payloads at the
                # OOB listener callback carrying the binding's
                # canary, so a hit on the listener proves the lab
                # server made the outbound request.
                if bug_class == "ssrf" and \
                        binding["id"] in oob_canaries:
                    _canary, callback_url = oob_canaries[binding["id"]]
                    tactic = dict(tactic)
                    tactic["payload"] = rewrite_ssrf_payload_for_oob(
                        tactic.get("payload", ""), callback_url)
                probe = build_probe(binding, tactic,
                                    canary_suffix=canary_suffix)
                if probe["id"] in done_ids:
                    continue
                registry[probe["id"]] = (binding, tactic)
                yield probe

    screen = run_mass_probes(
        _screen_stream(), lab_url, cookies=cookies, context=context,
        audit_dir=audit_dir, checkpoint_every=checkpoint_every,
        timeout=timeout, workers=workers, progress=progress,
        session_store=session_store, credentials=credentials,
        max_probes=screen_cap, max_time=remaining,
        checkpoint_name=BINDER_CHECKPOINT_FILE, stage="binder-screen")
    spent = screen.get("completed", 0)
    summary["budget_used"] = spent
    summary["screen"] = {
        "total": screen.get("total", 0),
        "completed": screen.get("completed", 0),
        "timed_out": screen.get("timed_out", 0),
        "timebox_exceeded": screen.get("timebox_exceeded", False),
        "interesting": len(screen.get("interesting") or []),
        "summary": screen.get("summary") or {},
    }
    done_ids.update(r.get("id") for r in screen.get("results") or []
                    if r.get("id"))
    _write_binder_checkpoint(audit_dir, {
        "stage": "binder-screen", "slug": slug,
        "completed": len(done_ids), "done_ids": sorted(done_ids),
    })
    # Screen results for the report: full result dicts of
    # interesting probes only, CONFIRMED downgraded — a screening
    # hit is not a finding until the control-pair re-run passes.
    report_results = []
    screen_by_id = {r.get("id"): r for r in screen.get("results") or []}
    for hit in screen.get("interesting") or []:
        result = screen_by_id.get(hit.get("probe_id"))
        if result is None:
            continue
        result = dict(result)
        result["binder_phase"] = "screen"
        result["triage_reason"] = hit.get("reason", "")
        binding, _tactic = registry.get(hit.get("probe_id"),
                                        (None, None))
        if binding is not None:
            result["binder_binding"] = binding.get("id")
        if result.get("verdict") == "CONFIRMED":
            result["verdict"] = "inconclusive"
            result["note"] = ((result.get("note") or "") +
                              "; screening hit only — CONFIRMED "
                              "downgraded until the control-pair "
                              "confirmation re-run passes")
        report_results.append(result)

    # ---- Phase 2: confirm ------------------------------------------
    # One group per (binding, bug class): the highest-interest hit
    # of the group is the confirmation candidate.
    groups = {}
    for hit in screen.get("interesting") or []:
        found = registry.get(hit.get("probe_id"))
        if not found:
            continue
        binding, tactic = found
        key = (binding["id"], tactic.get("bug_class", ""))
        if key not in groups:
            groups[key] = (binding, tactic, hit)
    confirmed_groups = []  # (binding, tactic) confirmed
    confirm_results = []
    for key in sorted(groups):
        if summary["budget_used"] >= budget:
            break
        if len(confirm_results) >= MAX_CONFIRM_GROUPS:
            break
        remaining = _remaining_seconds(started, max_time)
        if remaining is not None and remaining <= 0:
            summary["status"] = "partial"
            summary["reason"] = ("time-box exceeded during confirm "
                                 "phase")
            break
        binding, tactic, _hit = groups[key]
        try:
            result, ok, _basis = _confirm_hit(
                lab_url, binding, tactic, cookies, context,
                audit_dir, timeout, canary_suffix)
        except Exception as exc:  # lab hiccup — record, move on
            result = {"id": "binder-confirm-%s" % binding["id"],
                      "title": "confirm %s" % binding["id"],
                      "role": binding.get("role", "unauthenticated"),
                      "status_code": None, "expected": None,
                      "verdict": "inconclusive", "evidence": "",
                      "note": "confirm run failed: %s" % exc,
                      "binder_binding": binding.get("id"),
                      "binder_phase": "confirm"}
            ok = False
        confirm_results.append(result)
        summary["budget_used"] += 1
        if ok:
            confirmed_groups.append((binding, tactic))
            summary["confirmed"].append({
                "binding": binding["id"],
                "target": binding["target_id"],
                "param": binding["param"],
                "bug_class": binding["bug_class"],
                "probe_id": result.get("id"),
                "basis": result.get("confirm_basis", ""),
            })
            report_results.append(result)
    _write_binder_checkpoint(audit_dir, {
        "stage": "binder-confirm", "slug": slug,
        "completed": len(done_ids), "done_ids": sorted(done_ids),
        "confirmed": [c["probe_id"]
                      for c in summary["confirmed"]],
    })

    # ---- Phase 3: expand -------------------------------------------
    # On each confirmed hit, stream sibling tactics of the same
    # family (same base template) and screen them; new interesting
    # hits get ONE confirm round (same rule as phase 2).
    expanded_total = 0
    for _round in range(MAX_EXPAND_ROUNDS):
        if not confirmed_groups:
            break
        remaining = _remaining_seconds(started, max_time)
        if remaining is not None and remaining <= 0:
            summary["status"] = "partial"
            summary["reason"] = "time-box exceeded before expand phase"
            break
        room = budget - summary["budget_used"]
        if room <= 0:
            break
        expand_registry = {}

        def _expand_stream(confirmed=confirmed_groups, room=room):
            yielded = 0
            for binding, tactic in confirmed:
                if yielded >= room:
                    break
                bug_class, template = family_key(tactic)
                if not template:
                    continue
                for sibling in family_stream(
                        bug_class, template, plugin_type=plugin_type,
                        history=history, limit=expand_per_hit,
                        canary_suffix=canary_suffix):
                    if yielded >= room:
                        break
                    probe = build_probe(binding, sibling,
                                        canary_suffix=canary_suffix)
                    if probe["id"] in done_ids:
                        continue
                    expand_registry[probe["id"]] = (binding, sibling)
                    yield probe
                    yielded += 1

        expand = run_mass_probes(
            _expand_stream(), lab_url, cookies=cookies, context=context,
            audit_dir=None, checkpoint_every=0, timeout=timeout,
            workers=workers, progress=progress,
            session_store=session_store, credentials=credentials,
            max_probes=room, max_time=remaining)
        expanded_total += expand.get("completed", 0)
        summary["budget_used"] += expand.get("completed", 0)
        summary["expanded"] = {
            "total": expand.get("total", 0),
            "completed": expand.get("completed", 0),
            "timed_out": expand.get("timed_out", 0),
            "timebox_exceeded": expand.get("timebox_exceeded", False),
            "interesting": len(expand.get("interesting") or []),
            "summary": expand.get("summary") or {},
        }
        done_ids.update(r.get("id") for r in expand.get("results") or []
                        if r.get("id"))
        expand_by_id = {r.get("id"): r
                        for r in expand.get("results") or []}
        for hit in expand.get("interesting") or []:
            result = expand_by_id.get(hit.get("probe_id"))
            if result is None:
                continue
            result = dict(result)
            result["binder_phase"] = "expand"
            result["triage_reason"] = hit.get("reason", "")
            found = expand_registry.get(hit.get("probe_id"))
            if found is not None:
                result["binder_binding"] = found[0].get("id")
            if result.get("verdict") == "CONFIRMED":
                result["verdict"] = "inconclusive"
                result["note"] = ((result.get("note") or "") +
                                  "; screening hit only — CONFIRMED "
                                  "downgraded until the control-pair "
                                  "confirmation re-run passes")
            report_results.append(result)
        # Confirm the new interesting hits (one round, same rule).
        new_groups = {}
        for hit in expand.get("interesting") or []:
            found = expand_registry.get(hit.get("probe_id"))
            if not found:
                continue
            binding, tactic = found
            key = (binding["id"], tactic.get("bug_class", ""))
            if key not in new_groups:
                new_groups[key] = (binding, tactic)
        for key in sorted(new_groups):
            if summary["budget_used"] >= budget:
                break
            if len(confirm_results) >= MAX_CONFIRM_GROUPS:
                break
            remaining = _remaining_seconds(started, max_time)
            if remaining is not None and remaining <= 0:
                break
            binding, tactic = new_groups[key]
            try:
                result, ok, _basis = _confirm_hit(
                    lab_url, binding, tactic, cookies, context,
                    audit_dir, timeout, canary_suffix)
            except Exception as exc:
                result = {"id": "binder-confirm-%s" % binding["id"],
                          "title": "confirm %s" % binding["id"],
                          "role": binding.get("role", "unauthenticated"),
                          "status_code": None, "expected": None,
                          "verdict": "inconclusive", "evidence": "",
                          "note": "confirm run failed: %s" % exc,
                          "binder_binding": binding.get("id"),
                          "binder_phase": "confirm"}
                ok = False
            confirm_results.append(result)
            summary["budget_used"] += 1
            if ok:
                summary["confirmed"].append({
                    "binding": binding["id"],
                    "target": binding["target_id"],
                    "param": binding["param"],
                    "bug_class": binding["bug_class"],
                    "probe_id": result.get("id"),
                    "basis": result.get("confirm_basis", ""),
                })
                report_results.append(result)
        _write_binder_checkpoint(audit_dir, {
            "stage": "binder-expand", "slug": slug,
            "completed": len(done_ids), "done_ids": sorted(done_ids),
            "confirmed": [c["probe_id"]
                          for c in summary["confirmed"]],
        })
        # One expansion round only in v1 (MAX_EXPAND_ROUNDS); the
        # confirmed list does not grow a second round's groups.
        break

    # ---- OOB results -------------------------------------------------
    # After all phases: ask the listener which canaries fired. A
    # fired canary is blind-SSRF proof — the lab server called back
    # — so the matching screen/confirm results get the note, and
    # the summary records it per canary. The listener is stopped
    # here (it was only ever a lab-local decoy).
    if listener is not None and oob_canaries:
        for binding_id, (canary, _url) in oob_canaries.items():
            try:
                hits = listener.check_hits(canary)
            except Exception:
                hits = []
            entry = summary["oob"]["canaries"].get(canary)
            if entry is None:
                continue
            entry["fired"] = bool(hits)
            entry["hit_count"] = len(hits)
            if hits:
                entry["hits"] = hits
                for result in report_results:
                    if result.get("binder_binding") == binding_id:
                        note = ("OOB listener: canary %s fired "
                                "(%d hit%s) — the lab server made an "
                                "outbound request to the callback URL"
                                % (canary, len(hits),
                                   "s" if len(hits) != 1 else ""))
                        result["oob_canary"] = canary
                        result["note"] = ((result.get("note") or "")
                                          + "; " + note)
    if listener_started_here and listener is not None:
        try:
            listener.stop()
        except Exception:
            pass

    summary["results"] = report_results
    if screen.get("timebox_exceeded"):
        summary["status"] = "partial"
        summary["reason"] = "time-box exceeded during screen phase"
    return _finish(summary["status"], summary["reason"])


if __name__ == "__main__":
    # Dry-run only: counts from dummy static data, no execution.
    _demo_static = {
        "entry_points": [
            {"type": "ajax-nopriv", "name": "demo_search",
             "callback": "demo_search_cb", "file": "inc/ajax.php",
             "line": 10, "role": "unauthenticated",
             "gates": {"has_nonce": False, "has_cap_check": False,
                       "capabilities": []}},
            {"type": "rest", "name": "demo/v1/items",
             "callback": "demo_items", "file": "inc/rest.php",
             "line": 5, "role": "unauthenticated",
             "gates": {"has_permission_callback": False}},
        ],
        "sinks": [
            {"kind": "sink-echo", "pattern": "sink-echo-user-input",
             "file": "inc/ajax.php", "line": 22,
             "snippet": "echo $_GET['q'];", "severity_hint": "high"},
            {"kind": "sink-sql", "pattern": "sink-sql-interp",
             "file": "inc/rest.php", "line": 30,
             "snippet": "$wpdb->query(\"SELECT * FROM t WHERE id=$_GET['id']\");",
             "severity_hint": "critical"},
        ],
        "findings": [],
    }
    print("demo counts:", estimate_binder_counts(_demo_static, "form"))
    _built = build_bindings(_demo_static, "form")
    print("demo bindings: %d" % len(_built["bindings"]))
    for _b in _built["bindings"][:4]:
        print(" - %-28s %-6s score %s" % (
            _b["target_id"] + ":" + _b["param"], _b["bug_class"],
            _b["score"]))
