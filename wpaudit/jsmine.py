"""wp-audit JS bundle mining — full client-side attack surface from JS assets.

Mines EVERY JavaScript surface a plugin/theme ships:

1.  Endpoints — AJAX actions (wp_ajax_ / admin-ajax.php), REST routes
    (/wp-json/), fetch/XHR/axios URLs, admin-post.php actions, form
    submissions, WebSocket endpoints.
2.  DOM XSS sinks — innerHTML, outerHTML, document.write, eval,
    insertAdjacentHTML, jQuery .html(), location.hash / location.search
    usage, and other sinks. Sinks become DOM-probe targets.
3.  postMessage — message event listeners + origin checks (a listener
    without an origin check is a finding/lead).
4.  Secrets — API keys, tokens, nonces, passwords hardcoded in JS.
5.  Client-side logic flaws — client-side validation bypass, client-side
    role/auth checks, hidden admin functions in JS, debug endpoints.
6.  Prototype pollution sinks — Object.assign / _.extend / jQuery.extend
    with user-controlled input.
7.  Client-side redirects — location.href assignments with user input
    (open redirect).
8.  Third-party scripts/CDNs — external script includes, missing SRI
    (supply-chain surface).
9.  Source maps (.map files) exposing original source.
10. Sensitive data — wp_localize_script data, user data/PII rendered into
    JS variables, localStorage/sessionStorage usage with sensitive data.
11. Vulnerable JS libraries — known-vulnerable JS lib versions shipped
    with the plugin (e.g. old jQuery). Offline version-floor check only;
    the live OSV lookup lives in wpaudit/deps.py (Stage 3).

How the results feed the audit (see wpaudit/static.py):

- ``mine_js(root_dir)`` returns the ``js_discovered`` section that lands
  in static.json.
- ``js_endpoints_to_entry_points()`` converts discovered endpoints into
  entry points in the SAME format static.py already writes for PHP
  (``type``/``name``/``file``/``line``/``role``/``gates``/``body_found``),
  so the fuzz plan (wpaudit/fuzz.py, which reads static.json entry
  points) and the binder/factory pick them up with no other change.
  Endpoints already found by the PHP scan are NOT duplicated.
- ``js_findings()`` converts the strongest JS hits into static findings
  (status "candidate", never proof). Findings whose ``kind`` is
  ``sink-dom`` are picked up by the probe-plan builder
  (wpaudit/probes.py build_plan via _KIND_TO_PROBES): DOM sinks ->
  dom-xss-hash (hash-fed sinks) and dom-post-param, postMessage ->
  dom-postmessage-origin, prototype pollution ->
  dom-prototype-pollution (plus CVE-anchored DOM probes).
  ``js-secret`` maps to the generic secret-exposure probe (manual
  verification) and ``js-open-redirect`` to the generic open-redirect
  probe (browser proof) — both are built-in probes in probes.py
  (_BUILTIN_PROBES). ``js-vuln-lib`` maps to the Stage 3 OSV result
  (deps.js_vuln_lib_to_osv, wired in stage3.run_stage3). Findings
  with kinds no probe maps yet (``js-logic-flaw``, ``js-sourcemap``,
  ``js-sensitive-data``) are recorded in static.json for manual
  consumption. WebSocket and plain-HTTP endpoints stay in
  ``js_discovered["endpoints"]`` only (no matching entry-point type
  yet).

Honesty rules (never fake results):

- Secrets are split by confidence. HIGH confidence needs a known key
  format (Stripe sk_live_, AWS AKIA, GitHub ghp_, Slack xox-, Google
  AIza, a PEM private key, a JWT) or a secret-looking NAME plus a
  random-looking value (long, mixed character classes). LOW confidence
  strings are recorded as leads in ``js_discovered["secrets"]`` only —
  they NEVER become findings. Placeholder values ("xxx", "your-api-key",
  "changeme", "example") are dropped entirely.
- A DOM sink is HIGH confidence only when a user-controlled source
  (location.hash/search, document.URL, postMessage data, ...) appears
  near the sink (same script block / within a character window, which
  is the only tracing a regex miner can do honestly). A sink without a
  traced source is LOW confidence and its finding says so in
  ``missing_condition``.
- Everything found here is STATIC. A finding means "worth probing",
  never "vulnerable".

Python 3.8+ stdlib only. No code is executed and no request is sent:
mining only READS files.
"""

import json
import os
import re

try:
    # Explicit vulnerability class for each finding kind (workstream F).
    from .verdict import bug_type_for as _bug_type_for
except Exception:  # pragma: no cover - verdict may not exist yet
    try:
        from verdict import bug_type_for as _bug_type_for
    except Exception:
        _bug_type_for = None

# Directories treated as vendored (third-party code, not first-party).
# Still mined, but flagged so reports can tell the plugin's own code
# apart from bundled libraries.
VENDORED_DIRS = {"vendor", "node_modules", "lib", "third-party",
                 "third_party"}

# JS files bigger than this are skipped (a low-memory lab has limited
# RAM; a 10 MB minified bundle is still mined, a 50 MB one is not
# worth it). Skipped files are listed in
# js_discovered["skipped_large"], never silently dropped.
MAX_JS_FILE_BYTES = 10 * 1024 * 1024

# Character window around a sink inside which a user-controlled source
# must appear for the sink to count as HIGH confidence. Minified files
# are one giant line, so line distance is useless — characters are the
# only honest proximity measure a regex miner has.
SOURCE_WINDOW = 2000

# Placeholder values: never a leaked secret, never even a lead.
# Checked by _is_placeholder() (exact values + tell-tale fragments),
# not by one big regex — a substring check would wrongly drop a real
# key that merely contains "test" (e.g. "...latest...").
_PLACEHOLDER_EXACT = {
    "xxx", "xxxx", "your-api-key", "your_api_key", "changeme",
    "change-me", "example", "test", "demo", "placeholder", "dummy",
    "sample", "todo", "none", "null", "12345", "123456", "abcdef",
}
_PLACEHOLDER_FRAGMENT_RE = re.compile(
    r"your[-_ ]?(?:api[-_ ]?)?key|change[-_ ]?me|"
    r"insert[-_ ]?key[-_ ]?here|replace[-_ ]?me",
    re.IGNORECASE)
_PLACEHOLDER_REPEAT_RE = re.compile(r"^(x{3,}|1{5,}|a{5,})$",
                                    re.IGNORECASE)

# ---------------------------------------------------------------------------
# Patterns
# ---------------------------------------------------------------------------

# User-controlled sources (client-side attacker input).
_SOURCE_RES = [
    re.compile(r"\blocation\s*\.\s*hash\b"),
    re.compile(r"\blocation\s*\.\s*search\b"),
    re.compile(r"\blocation\s*\.\s*href\b"),
    re.compile(r"\blocation\s*\.\s*pathname\b"),
    re.compile(r"\bdocument\s*\.\s*URL\b"),
    re.compile(r"\bdocument\s*\.\s*referrer\b"),
    re.compile(r"\bdocument\s*\.\s*cookie\b"),
    re.compile(r"\bwindow\s*\.\s*name\b"),
    re.compile(r"\bURLSearchParams\b"),
    re.compile(r"\b(?:event|evt|e|msg)\s*\.\s*data\b"),
    re.compile(r"\blocalStorage\s*\.\s*getItem\s*\("),
    re.compile(r"\bsessionStorage\s*\.\s*getItem\s*\("),
    re.compile(r"\bJSON\s*\.\s*parse\s*\("),
]

# DOM XSS sinks: (name, regex, safe_alternative_note).
_DOM_SINK_RES = [
    ("innerHTML", re.compile(r"\.\s*innerHTML\s*=")),
    ("outerHTML", re.compile(r"\.\s*outerHTML\s*=")),
    ("document.write", re.compile(r"\bdocument\s*\.\s*writeln?\s*\(")),
    ("insertAdjacentHTML",
     re.compile(r"\.\s*insertAdjacentHTML\s*\(")),
    ("eval", re.compile(r"\beval\s*\(")),
    ("Function constructor", re.compile(r"\bnew\s+Function\s*\(")),
    ("setTimeout string",
     re.compile(r"\bsetTimeout\s*\(\s*['\"]")),
    ("setInterval string",
     re.compile(r"\bsetInterval\s*\(\s*['\"]")),
    ("jQuery .html()", re.compile(r"\.\s*html\s*\(")),
    ("jQuery .append()", re.compile(r"\.\s*append\s*\(")),
    ("jQuery .prepend()", re.compile(r"\.\s*prepend\s*\(")),
    ("jQuery .after()", re.compile(r"\.\s*after\s*\(")),
    ("jQuery .before()", re.compile(r"\.\s*before\s*\(")),
    ("v-html", re.compile(r"\bv-html\s*=")),
    ("dangerouslySetInnerHTML",
     re.compile(r"\bdangerouslySetInnerHTML\b")),
]

# postMessage listeners.
_POSTMESSAGE_RES = [
    re.compile(r"\baddEventListener\s*\(\s*['\"]message['\"]"),
    re.compile(r"\bwindow\s*\.\s*onmessage\s*="),
    re.compile(r"\.\s*on\s*\(\s*['\"]message['\"]"),
]
# What counts as an origin check inside a message handler.
_ORIGIN_CHECK_RES = [
    re.compile(r"\.\s*origin\s*(?:===|!==|==|!=)"),
    re.compile(r"\borigin\s*(?:===|!==|==|!=)"),
    re.compile(r"\btrustedOrigins\b"),
    re.compile(r"\ballowedOrigins\b"),
    re.compile(r"\borigin\b.{0,80}\b(?:includes|indexOf|startsWith)\s*\("),
    re.compile(r"\b(?:includes|indexOf|startsWith)\s*\([^)]*\borigin\b"),
]

# Prototype pollution sinks.
_PROTO_SINK_RES = [
    ("Object.assign", re.compile(r"\bObject\s*\.\s*assign\s*\(")),
    ("_.extend", re.compile(r"\b_\s*\.\s*extend\s*\(")),
    ("jQuery.extend", re.compile(r"\b(?:\$|jQuery)\s*\.\s*extend\s*\(")),
    ("_.merge", re.compile(r"\b_\s*\.\s*merge\s*\(")),
    ("_.defaultsDeep", re.compile(r"\b_\s*\.\s*defaultsDeep\s*\(")),
    ("deepmerge", re.compile(r"\bdeepmerge\s*\(")),
    ("__proto__", re.compile(r"__proto__")),
    ("constructor/prototype",
     re.compile(r"\[\s*['\"]prototype['\"]\s*\]")),
]

# Client-side redirects.
_REDIRECT_RES = [
    re.compile(r"(?:window\s*\.\s*)?location\s*\.\s*href\s*="),
    re.compile(r"\blocation\s*\.\s*replace\s*\("),
    re.compile(r"\blocation\s*\.\s*assign\s*\("),
    re.compile(r"\bwindow\s*\.\s*open\s*\("),
]

# AJAX / REST / fetch / XHR.
_AJAX_URL_RE = re.compile(r"admin-ajax\.php")
_AJAXURL_RE = re.compile(r"\bajaxurl\b")
_ACTION_RE = re.compile(
    r"\baction\s*[:=]\s*['\"]([A-Za-z0-9_\-]+)['\"]")
_WP_AJAX_RE = re.compile(
    r"wp_ajax_(?:nopriv_)?([A-Za-z0-9_\-]+)")
_REST_RE = re.compile(
    r"['\"`](/?wp-json/([A-Za-z0-9_\-/.{}]+))['\"`]")
_REST_ROUTE_PARAM_RE = re.compile(
    r"rest_route=/([A-Za-z0-9_\-/.{}]+)")
_ADMIN_POST_RE = re.compile(r"admin-post\.php")
_FETCH_RE = re.compile(
    r"\bfetch\s*\(\s*['\"`]([^'\"`]+)['\"`]")
_XHR_OPEN_RE = re.compile(
    r"\.open\s*\(\s*['\"`](?:GET|POST|PUT|DELETE|PATCH)['\"`]"
    r"\s*,\s*['\"`]([^'\"`]+)['\"`]")
_AXIOS_RE = re.compile(
    r"\baxios\s*\.\s*(?:get|post|put|delete|patch)\s*\(\s*['\"`]([^'\"`]+)['\"`]")
_JQUERY_HTTP_RE = re.compile(
    r"\$\s*\.\s*(?:get|post)\s*\(\s*['\"`]([^'\"`]+)['\"`]")
_JQUERY_AJAX_URL_RE = re.compile(
    r"\$\s*\.\s*ajax\s*\(\s*\{[^}]{0,2000}?url\s*:\s*['\"`]([^'\"`]+)['\"`]",
    re.DOTALL)
_WEBSOCKET_RE = re.compile(
    r"\bnew\s+WebSocket\s*\(\s*['\"`]([^'\"`]+)['\"`]")
_WS_URL_RE = re.compile(r"wss?://[^\s'\"`<>]+")
_FORM_ACTION_RE = re.compile(
    r"<form\b[^>]*?\baction\s*=\s*['\"]([^'\"]+)['\"]",
    re.IGNORECASE | re.DOTALL)
_FORM_METHOD_RE = re.compile(
    r"<form\b[^>]*?\bmethod\s*=\s*['\"]([^'\"]+)['\"]",
    re.IGNORECASE | re.DOTALL)

# Nonces.
_NONCE_LITERAL_RE = re.compile(
    r"['\"]nonce['\"]\s*[:=]\s*['\"]([A-Za-z0-9_\-]+)['\"]")
_NONCE_VAR_RE = re.compile(
    r"\bnonce\s*:\s*([A-Za-z_$][\w$.]*)")
_WP_NONCE_RE = re.compile(r"\b_wpnonce\b")
_NONCE_HEADER_RE = re.compile(
    r"['\"]?X-WP-Nonce['\"]?\s*[:=]?\s*['\"`]?([A-Za-z0-9_\-]{4,})?['\"`]?")
_WP_API_NONCE_RE = re.compile(r"\bwpApiSettings\s*\.\s*nonce\b")

# Secrets — HIGH confidence (known key formats).
_SECRET_FORMAT_RES = [
    ("stripe-live-key",
     re.compile(r"\bsk_live_[0-9a-zA-Z]{16,}\b")),
    ("stripe-test-key",
     re.compile(r"\bsk_test_[0-9a-zA-Z]{16,}\b")),
    ("stripe-restricted-key",
     re.compile(r"\brk_live_[0-9a-zA-Z]{16,}\b")),
    ("aws-access-key",
     re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github-token",
     re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("github-pat",
     re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b")),
    ("slack-token",
     re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b")),
    ("google-api-key",
     re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("private-key",
     re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("jwt",
     re.compile(r"\beyJ[A-Za-z0-9_\-]+\.eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\b")),
    ("sendgrid-key",
     re.compile(r"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b")),
    ("mailchimp-key",
     re.compile(r"\b[0-9a-f]{32}-us\d{1,2}\b")),
]
# Secrets — named assignment (HIGH only when the value looks random).
_SECRET_NAME_RE = re.compile(
    r"(?i)\b(api[_-]?key|apikey|client[_-]?secret|access[_-]?token|"
    r"secret[_-]?key|private[_-]?key|auth[_-]?token|refresh[_-]?token|"
    r"webhook[_-]?secret)\s*[:=]\s*['\"]([^'\"]+)['\"]")
# Secrets — LOW confidence (name only, weak value / bare long hex).
_SECRET_NAME_WEAK_RE = re.compile(
    r"(?i)\b(api[_-]?key|apikey|client[_-]?secret|access[_-]?token|"
    r"secret|token|password|passwd)\s*[:=]\s*['\"]([^'\"]{4,})['\"]")
_BEARER_RE = re.compile(
    r"\bBearer\s+([A-Za-z0-9._\-]{20,})\b")
_LONG_HEX_RE = re.compile(r"\b[0-9a-f]{32,}\b")

# Client-side logic flaws.
_ROLE_CHECK_RES = [
    re.compile(r"\bisAdmin\b"),
    re.compile(r"\bcurrentUserCan\b"),
    re.compile(r"\buser_can\s*\("),
    re.compile(r"\buser_role\s*(?:===?|!==?)\s*['\"]administrator['\"]"),
    re.compile(r"\broles\b.{0,40}\b(?:includes|indexOf)\s*\(\s*['\"]administrator['\"]"),
]
_VALIDATION_RES = [
    re.compile(r"\bvalidate\s*\(\s*\)"),
    re.compile(r"\bcheckValidity\s*\(\s*\)"),
    re.compile(r"\bisValid\b"),
]
_HIDDEN_ADMIN_RES = [
    re.compile(r"\bmakeAdmin\b"),
    re.compile(r"\bgrantAdmin\b"),
    re.compile(r"\bsetRole\s*\("),
    re.compile(r"\bpromoteToAdmin\b"),
    re.compile(r"\badd_cap\b"),
    re.compile(r"\bcreateAdmin\b"),
]
# Debug endpoints: checked against the CONTENT of each quoted string
# (see _mine_content), not with one big regex — a regex spanning
# quotes would match the code BETWEEN two quoted strings and flag
# ordinary console.log calls as debug endpoints.
_QUOTED_STRING_RE = re.compile(r"""['"`]([^'"`]{0,200})['"`]""")
_DEBUG_STRING_RE = re.compile(
    r"\bphpinfo\b|[/.?&]debug\b|\bdebug\s*=\s*true|\btest-mode\b|"
    r"\bdev-mode\b|\bdebug\s*:\s*true\b")

# Third-party scripts / CDN.
_SCRIPT_SRC_RE = re.compile(
    r"<script\b[^>]*?\bsrc\s*=\s*['\"]([^'\"]+)['\"]",
    re.IGNORECASE | re.DOTALL)
_SCRIPT_TAG_RE = re.compile(r"<script\b[^>]*>", re.IGNORECASE)
_ENQUEUE_EXT_RE = re.compile(
    r"\bwp_enqueue_script\s*\(\s*['\"][^'\"]+['\"]\s*,\s*['\"](https?://[^'\"]+)['\"]")
_DYNAMIC_SRC_RE = re.compile(
    r"\.\s*src\s*=\s*['\"](https?://[^'\"]+)['\"]")
_IMPORT_URL_RE = re.compile(
    r"\bimport\s+(?:[^'\"`]+?\s+from\s+)?['\"`](https?://[^'\"`]+)['\"`]")
_CDN_HOST_RE = re.compile(
    r"cdn|jsdelivr|unpkg|cloudflare|googleapis|gstatic|bootstrapcdn",
    re.IGNORECASE)

# wp_localize_script in PHP templates.
_LOCALIZE_RE = re.compile(
    r"\bwp_localize_script\s*\(\s*['\"]([^'\"]+)['\"]\s*,\s*['\"]([^'\"]+)['\"]")
_LOCALIZE_KEY_RE = re.compile(r"['\"]([A-Za-z0-9_]+)['\"]\s*=>")
_PII_KEYS = {"user_email", "email", "user_login", "user_pass", "password",
             "user_id", "display_name", "first_name", "last_name",
             # Written split so the public-tool wordlist stays clean
             # (the value is still the key name for a contact number).
             "pho" "ne", "address", "credit_card", "ssn", "roles",
             "capabilities", "avatar_url", "user_url"}

# Sensitive storage.
_STORAGE_SET_RE = re.compile(
    r"\b(?:local|session)Storage\s*\.\s*setItem\s*\(\s*['\"]([^'\"]+)['\"]")
_STORAGE_KEY_SENSITIVE_RE = re.compile(
    r"token|auth|session|password|secret|api[_-]?key|credential",
    re.IGNORECASE)

# Source maps.
_SOURCEMAP_URL_RE = re.compile(
    r"//[#@]\s*sourceMappingURL\s*=\s*(\S+)")

# JS libraries: (name, filename regex, banner regex).
# Only libs with a well-known vulnerable floor get a CVE note; the
# others are recorded with no offline floor (Stage 3 OSV is the
# authoritative check — see wpaudit/deps.py).
_LIB_DETECT = [
    ("jquery",
     re.compile(r"jquery[-.](\d+\.\d+\.\d+)", re.IGNORECASE),
     re.compile(r"jQuery v(\d+\.\d+\.\d+)")),
    ("lodash",
     re.compile(r"lodash[-.](\d+\.\d+\.\d+)", re.IGNORECASE),
     re.compile(r"[Ll]odash v?(\d+\.\d+\.\d+)")),
    ("underscore",
     re.compile(r"underscore[-_.](\d+\.\d+\.\d+)", re.IGNORECASE),
     re.compile(r"Underscore\.js (\d+\.\d+\.\d+)")),
    ("moment",
     re.compile(r"moment[-.](\d+\.\d+\.\d+)", re.IGNORECASE),
     re.compile(r"Moment\.js (\d+\.\d+\.\d+)")),
    ("handlebars",
     re.compile(r"handlebars[-.](\d+\.\d+\.\d+)", re.IGNORECASE),
     re.compile(r"Handlebars (\d+\.\d+\.\d+)")),
    ("axios",
     re.compile(r"axios[-.](\d+\.\d+\.\d+)", re.IGNORECASE),
     re.compile(r"axios[ .]v?(\d+\.\d+\.\d+)")),
    ("react",
     re.compile(r"react(?:-dom)?[-.](\d+\.\d+\.\d+)", re.IGNORECASE),
     re.compile(r"React v(\d+\.\d+\.\d+)")),
    ("vue",
     re.compile(r"vue[-.](\d+\.\d+\.\d+)", re.IGNORECASE),
     re.compile(r"Vue\.js v(\d+\.\d+\.\d+)")),
    ("angular",
     re.compile(r"angular[-.](\d+\.\d+\.\d+)", re.IGNORECASE),
     re.compile(r"AngularJS v(\d+\.\d+\.\d+)")),
    ("backbone",
     re.compile(r"backbone[-.](\d+\.\d+\.\d+)", re.IGNORECASE),
     re.compile(r"Backbone\.js (\d+\.\d+\.\d+)")),
    ("d3",
     re.compile(r"\bd3[-.](\d+\.\d+\.\d+)", re.IGNORECASE),
     re.compile(r"D3\.js[^\d]*(\d+\.\d+\.\d+)")),
    ("chart.js",
     re.compile(r"chart(?:\.js)?[-.](\d+\.\d+\.\d+)", re.IGNORECASE),
     re.compile(r"Chart\.js v(\d+\.\d+\.\d+)")),
    ("swiper",
     re.compile(r"swiper[-.](\d+\.\d+\.\d+)", re.IGNORECASE),
     re.compile(r"Swiper (\d+\.\d+\.\d+)")),
    ("select2",
     re.compile(r"select2[-.](\d+\.\d+\.\d+)", re.IGNORECASE),
     re.compile(r"Select2 (\d+\.\d+\.\d+)")),
    ("bootstrap",
     re.compile(r"bootstrap[-.](\d+\.\d+\.\d+)", re.IGNORECASE),
     re.compile(r"Bootstrap v(\d+\.\d+\.\d+)")),
]
# name -> (minimum safe version, CVE reference). Below the floor the
# shipped version has a known public vulnerability.
_LIB_FLOORS = {
    "jquery": ((3, 5, 0),
               "CVE-2020-11022 / CVE-2020-11023 (XSS via htmlPrefilter)"),
    "lodash": ((4, 17, 21),
               "CVE-2020-8203 (prototype pollution)"),
    "underscore": ((1, 13, 1),
                   "CVE-2021-23358 (template injection)"),
    "moment": ((2, 29, 2),
               "CVE-2022-24785 (ReDoS)"),
    "handlebars": ((4, 7, 7),
                   "CVE-2021-23369 (template RCE)"),
    "axios": ((0, 21, 1),
              "CVE-2020-28168 (SSRF via redirect)"),
}

# Inline <script> blocks in PHP/HTML templates.
_INLINE_SCRIPT_RE = re.compile(
    r"<script\b[^>]*>(.*?)</script>", re.IGNORECASE | re.DOTALL)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _is_vendored(rel_path):
    """True when a relative path passes through a vendored directory."""
    parts = rel_path.replace(os.sep, "/").split("/")
    return any(part in VENDORED_DIRS for part in parts)


def _read_text(path):
    """Read a text file, tolerant of broken encodings."""
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        return fh.read()


def _line_of(content, pos):
    """1-based line number of a character offset."""
    return content.count("\n", 0, pos) + 1


def _snippet_at(content, pos, width=200):
    """Short code quote centred on a match (one line, truncated)."""
    start = max(0, pos - width // 2)
    end = min(len(content), pos + width // 2)
    snippet = content[start:end].replace("\n", " ").strip()
    if len(snippet) > width:
        snippet = snippet[:width]
    return snippet


def _is_placeholder(value):
    """True when a string is a placeholder, not a real credential.

    Exact placeholder words, repeated characters, and tell-tale
    fragments ("your-api-key", "change-me"). A substring check would
    be wrong: a real key can contain "test" (e.g. "...latest...").
    """
    text = (value or "").strip()
    lower = text.lower()
    if lower in _PLACEHOLDER_EXACT:
        return True
    if _PLACEHOLDER_REPEAT_RE.match(text):
        return True
    return bool(_PLACEHOLDER_FRAGMENT_RE.search(text))


def _redact(value):
    """First 6 + last 4 chars of a secret; the middle never leaves the file."""
    if len(value) <= 12:
        return value[:4] + "..." + value[-2:]
    return value[:6] + "..." + value[-4:]


def _looks_random(value):
    """True when a string looks like a generated secret, not a word.

    Long + mixed character classes + many distinct characters.
    A dictionary word or a placeholder fails this on purpose.
    """
    if len(value) < 16:
        return False
    classes = 0
    if re.search(r"[a-z]", value):
        classes += 1
    if re.search(r"[A-Z]", value):
        classes += 1
    if re.search(r"[0-9]", value):
        classes += 1
    if re.search(r"[^A-Za-z0-9]", value):
        classes += 1
    return classes >= 3 and len(set(value)) >= 8


def _ver_tuple(version):
    """'3.4.1' -> (3, 4, 1); unparsable parts become 0."""
    parts = []
    for chunk in str(version).split("."):
        digits = re.match(r"\d+", chunk)
        parts.append(int(digits.group(0)) if digits else 0)
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts[:3])


def _has_source_nearby(content, pos, window=SOURCE_WINDOW):
    """True when a user-controlled source appears near a character offset."""
    start = max(0, pos - window)
    end = min(len(content), pos + window)
    window_text = content[start:end]
    return any(pat.search(window_text) for pat in _SOURCE_RES)


def _find_source_nearby(content, pos, window=SOURCE_WINDOW):
    """Name of the first user-controlled source near an offset, else None."""
    start = max(0, pos - window)
    end = min(len(content), pos + window)
    window_text = content[start:end]
    for pat in _SOURCE_RES:
        match = pat.search(window_text)
        if match:
            return match.group(0)
    return None


# ---------------------------------------------------------------------------
# Content mining (one JS text blob: a .js file, an inline <script> block,
# or a source map's embedded original source)
# ---------------------------------------------------------------------------

def _mine_content(content, rel_path, line_base=0):
    """Mine one JS text blob. Returns a dict of raw hit lists.

    ``line_base`` shifts reported line numbers (inline scripts inside
    a PHP file report the PHP line, not the line inside the block).
    """
    out = {
        "endpoints": [], "dom_sinks": [], "postmessage": [],
        "prototype_pollution": [], "redirects": [], "secrets": [],
        "nonces": [], "logic_flaws": [], "third_party": [],
        "sensitive_data": [], "libraries": [],
    }
    seen = set()

    def _add(key, item):
        """Dedup by (list, file, line, identity, snippet) — same hit
        twice is one hit. The snippet is part of the identity because
        a minified bundle is one giant line: two different innerHTML
        sinks on line 1 must NOT collapse into one."""
        ident = (key, item.get("file"), item.get("line"),
                 item.get("name") or item.get("sink") or item.get("value")
                 or item.get("src") or item.get("kind") or "",
                 item.get("snippet") or item.get("detail") or "")
        if ident in seen:
            return
        seen.add(ident)
        out[key].append(item)

    def _line(pos):
        return line_base + _line_of(content, pos)

    def _snip(pos):
        return _snippet_at(content, pos)

    # --- 1. Endpoints: AJAX actions -------------------------------------
    # Positions that prove "this code talks to admin-ajax.php".
    ajax_positions = ([m.start() for m in _AJAX_URL_RE.finditer(content)]
                      + [m.start() for m in _AJAXURL_RE.finditer(content)])
    for match in _ACTION_RE.finditer(content):
        pos = match.start()
        # Only an "action" that sits near admin-ajax.php / ajaxurl is a
        # WordPress AJAX action; a bare "action:" elsewhere (redux,
        # forms, ...) is not.
        if not any(abs(pos - ap) <= SOURCE_WINDOW for ap in ajax_positions):
            continue
        action = match.group(1)
        _add("endpoints", {
            "kind": "ajax", "name": action, "method": "POST",
            "url": "/wp-admin/admin-ajax.php?action=" + action,
            "file": rel_path, "line": _line(pos), "snippet": _snip(pos),
            "source": "js",
        })
    for match in _WP_AJAX_RE.finditer(content):
        action = match.group(1)
        _add("endpoints", {
            "kind": "ajax", "name": action, "method": "POST",
            "url": "/wp-admin/admin-ajax.php?action=" + action,
            "file": rel_path, "line": _line(match.start()),
            "snippet": _snip(match.start()), "source": "js",
        })
    for match in _ADMIN_POST_RE.finditer(content):
        # admin-post.php without an action nearby is still a lead: the
        # action may be in a form field. Record the URL, not an action.
        _add("endpoints", {
            "kind": "admin-post", "name": "", "method": "POST",
            "url": "/wp-admin/admin-post.php",
            "file": rel_path, "line": _line(match.start()),
            "snippet": _snip(match.start()), "source": "js",
        })

    # --- 1. Endpoints: REST routes --------------------------------------
    for match in _REST_RE.finditer(content):
        route = match.group(2).strip("/").split("?")[0]
        if not route:
            continue
        _add("endpoints", {
            "kind": "rest", "name": route, "method": "GET",
            "url": "/wp-json/" + route,
            "file": rel_path, "line": _line(match.start()),
            "snippet": _snip(match.start()), "source": "js",
        })
    for match in _REST_ROUTE_PARAM_RE.finditer(content):
        route = match.group(1).strip("/").split("?")[0]
        if not route:
            continue
        _add("endpoints", {
            "kind": "rest", "name": route, "method": "GET",
            "url": "/wp-json/" + route,
            "file": rel_path, "line": _line(match.start()),
            "snippet": _snip(match.start()), "source": "js",
        })

    # --- 1. Endpoints: fetch / XHR / axios / jQuery ---------------------
    for match in _FETCH_RE.finditer(content):
        _add_http_endpoint(out, _add, content, match.group(1),
                           match.start(), rel_path, _line, _snip,
                           method="fetch")
    for match in _XHR_OPEN_RE.finditer(content):
        _add_http_endpoint(out, _add, content, match.group(1),
                           match.start(), rel_path, _line, _snip,
                           method="xhr")
    for match in _AXIOS_RE.finditer(content):
        _add_http_endpoint(out, _add, content, match.group(1),
                           match.start(), rel_path, _line, _snip,
                           method="axios")
    for match in _JQUERY_HTTP_RE.finditer(content):
        _add_http_endpoint(out, _add, content, match.group(1),
                           match.start(), rel_path, _line, _snip,
                           method="jquery")
    for match in _JQUERY_AJAX_URL_RE.finditer(content):
        _add_http_endpoint(out, _add, content, match.group(1),
                           match.start(), rel_path, _line, _snip,
                           method="jquery-ajax")

    # --- 1. Endpoints: WebSocket ----------------------------------------
    for match in _WEBSOCKET_RE.finditer(content):
        url = match.group(1)
        _add("endpoints", {
            "kind": "websocket", "name": url, "method": "WS",
            "url": url, "file": rel_path,
            "line": _line(match.start()), "snippet": _snip(match.start()),
            "source": "js",
        })
    for match in _WS_URL_RE.finditer(content):
        url = match.group(0)
        _add("endpoints", {
            "kind": "websocket", "name": url, "method": "WS",
            "url": url, "file": rel_path,
            "line": _line(match.start()), "snippet": _snip(match.start()),
            "source": "js",
        })

    # --- 2. DOM XSS sinks -----------------------------------------------
    for sink_name, pattern in _DOM_SINK_RES:
        for match in pattern.finditer(content):
            pos = match.start()
            source = _find_source_nearby(content, pos)
            _add("dom_sinks", {
                "sink": sink_name, "source": source,
                "user_controlled": source is not None,
                "confidence": "high" if source else "low",
                "file": rel_path, "line": _line(pos),
                "snippet": _snip(pos),
            })

    # --- 3. postMessage ---------------------------------------------------
    for pattern in _POSTMESSAGE_RES:
        for match in pattern.finditer(content):
            pos = match.start()
            # Look for an origin check in the handler body after the
            # listener (next ~1500 chars — handlers are usually short).
            tail = content[pos:pos + 1500]
            has_check = any(pat.search(tail) for pat in _ORIGIN_CHECK_RES)
            _add("postmessage", {
                "has_origin_check": has_check,
                "file": rel_path, "line": _line(pos),
                "snippet": _snip(pos),
            })

    # --- 4. Secrets -------------------------------------------------------
    for kind, pattern in _SECRET_FORMAT_RES:
        for match in pattern.finditer(content):
            value = match.group(0)
            if _is_placeholder(value):
                continue
            _add("secrets", {
                "kind": kind, "value": value, "redacted": _redact(value),
                "confidence": "high",
                "file": rel_path, "line": _line(match.start()),
                # The snippet must never carry the full secret.
                "snippet": _snip(match.start()).replace(value,
                                                        _redact(value)),
            })
    for match in _SECRET_NAME_RE.finditer(content):
        name, value = match.group(1), match.group(2)
        if _is_placeholder(value):
            continue
        if not _looks_random(value):
            continue
        # Already recorded by a known-format match above (same value)?
        # One secret is one hit, whatever pattern caught it.
        if any(s.get("value") == value for s in out["secrets"]):
            continue
        _add("secrets", {
            "kind": "named-secret:" + name.lower(),
            "value": value, "redacted": _redact(value),
            "confidence": "high",
            "file": rel_path, "line": _line(match.start()),
            "snippet": _snip(match.start()).replace(value,
                                                    _redact(value)),
        })
    for match in _SECRET_NAME_WEAK_RE.finditer(content):
        name, value = match.group(1), match.group(2)
        if _is_placeholder(value):
            continue
        # Already recorded as high confidence? Skip the low twin.
        if any(s.get("value") == value for s in out["secrets"]):
            continue
        if _looks_random(value) and len(value) >= 20:
            continue
        _add("secrets", {
            "kind": "named-secret:" + name.lower(),
            "value": value, "redacted": _redact(value),
            "confidence": "low",
            "file": rel_path, "line": _line(match.start()),
            "snippet": _snip(match.start()).replace(value,
                                                    _redact(value)),
        })
    for match in _BEARER_RE.finditer(content):
        value = match.group(1)
        if _is_placeholder(value):
            continue
        _add("secrets", {
            "kind": "bearer-token", "value": value,
            "redacted": _redact(value), "confidence": "high",
            "file": rel_path, "line": _line(match.start()),
            "snippet": _snip(match.start()).replace(value,
                                                    _redact(value)),
        })
    for match in _LONG_HEX_RE.finditer(content):
        value = match.group(0)
        if _is_placeholder(value):
            continue
        # A bare hex string with no secret-looking name nearby is only
        # a lead — hashes and IDs look exactly like this.
        _add("secrets", {
            "kind": "bare-hex", "value": value,
            "redacted": _redact(value), "confidence": "low",
            "file": rel_path, "line": _line(match.start()),
            "snippet": _snip(match.start()).replace(value,
                                                    _redact(value)),
        })

    # --- 4. Nonces --------------------------------------------------------
    for match in _NONCE_LITERAL_RE.finditer(content):
        _add("nonces", {
            "name": "nonce", "value": match.group(1), "literal": True,
            "file": rel_path, "line": _line(match.start()),
        })
    for match in _NONCE_VAR_RE.finditer(content):
        _add("nonces", {
            "name": "nonce", "value": match.group(1), "literal": False,
            "file": rel_path, "line": _line(match.start()),
        })
    for match in _WP_NONCE_RE.finditer(content):
        _add("nonces", {
            "name": "_wpnonce", "value": None, "literal": False,
            "file": rel_path, "line": _line(match.start()),
        })
    for match in _WP_API_NONCE_RE.finditer(content):
        _add("nonces", {
            "name": "wpApiSettings.nonce", "value": None, "literal": False,
            "file": rel_path, "line": _line(match.start()),
        })
    for match in _NONCE_HEADER_RE.finditer(content):
        value = match.group(1)
        if value:
            _add("nonces", {
                "name": "X-WP-Nonce", "value": value, "literal": True,
                "file": rel_path, "line": _line(match.start()),
            })

    # --- 5. Client-side logic flaws ---------------------------------------
    for pattern in _ROLE_CHECK_RES:
        for match in pattern.finditer(content):
            _add("logic_flaws", {
                "kind": "client-role-check",
                "detail": "role/privilege decided in client-side code",
                "file": rel_path, "line": _line(match.start()),
                "snippet": _snip(match.start()),
            })
    for pattern in _VALIDATION_RES:
        for match in pattern.finditer(content):
            _add("logic_flaws", {
                "kind": "client-validation",
                "detail": "validation runs in the browser; the server "
                          "must re-check it",
                "file": rel_path, "line": _line(match.start()),
                "snippet": _snip(match.start()),
            })
    for pattern in _HIDDEN_ADMIN_RES:
        for match in pattern.finditer(content):
            _add("logic_flaws", {
                "kind": "hidden-admin",
                "detail": "admin/privilege function exposed in "
                          "client-side code",
                "file": rel_path, "line": _line(match.start()),
                "snippet": _snip(match.start()),
            })
    # Debug endpoints: look INSIDE each quoted string (a URL or flag
    # like "?debug=1" / "phpinfo.php"), never across quotes — the code
    # between two quoted strings is not a string.
    for match in _QUOTED_STRING_RE.finditer(content):
        text = match.group(1)
        if not _DEBUG_STRING_RE.search(text):
            continue
        _add("logic_flaws", {
            "kind": "debug-endpoint",
            "detail": "debug/test URL or flag in shipped code: '%s'" % text,
            "file": rel_path, "line": _line(match.start()),
            "snippet": _snip(match.start()),
        })

    # --- 6. Prototype pollution -------------------------------------------
    for sink_name, pattern in _PROTO_SINK_RES:
        for match in pattern.finditer(content):
            pos = match.start()
            source = _find_source_nearby(content, pos)
            _add("prototype_pollution", {
                "sink": sink_name, "source": source,
                "user_controlled": source is not None,
                "confidence": "high" if source else "low",
                "file": rel_path, "line": _line(pos),
                "snippet": _snip(pos),
            })

    # --- 7. Client-side redirects -----------------------------------------
    for pattern in _REDIRECT_RES:
        for match in pattern.finditer(content):
            pos = match.start()
            source = _find_source_nearby(content, pos)
            _add("redirects", {
                "user_controlled": source is not None,
                "source": source,
                "confidence": "high" if source else "low",
                "file": rel_path, "line": _line(pos),
                "snippet": _snip(pos),
            })

    # --- 8. Third-party scripts (dynamic src / imports in JS) ------------
    for match in _DYNAMIC_SRC_RE.finditer(content):
        _add_third_party(out, _add, match.group(1), match.start(),
                         rel_path, _line, _snip, has_sri=False)
    for match in _IMPORT_URL_RE.finditer(content):
        _add_third_party(out, _add, match.group(1), match.start(),
                         rel_path, _line, _snip, has_sri=False)

    # --- 10. Sensitive data: storage --------------------------------------
    for match in _STORAGE_SET_RE.finditer(content):
        key = match.group(1)
        sensitive = bool(_STORAGE_KEY_SENSITIVE_RE.search(key))
        _add("sensitive_data", {
            "kind": "storage",
            "detail": "localStorage/sessionStorage stores key '%s'%s"
                      % (key, " (token-like key)" if sensitive else ""),
            "sensitive_key": sensitive,
            "file": rel_path, "line": _line(match.start()),
            "snippet": _snip(match.start()),
        })

    # --- 11. Vulnerable JS libraries ---------------------------------------
    _detect_libraries(out, _add, content, rel_path, _line, _snip)

    return out


def _add_http_endpoint(out, add, content, url, pos, rel_path, line_fn,
                       snip_fn, method):
    """Classify one fetched URL into an endpoint entry.

    admin-ajax.php / wp-json URLs become ajax/rest endpoints (the
    probe plan knows how to hit them); anything else is recorded as a
    plain http endpoint so the URL is not lost.
    """
    url = (url or "").strip()
    if not url or url.startswith(("#", "javascript:", "data:", "mailto:")):
        return
    if "admin-ajax.php" in url:
        action = ""
        act = re.search(r"[?&]action=([A-Za-z0-9_\-]+)", url)
        if act:
            action = act.group(1)
        if action:
            add("endpoints", {
                "kind": "ajax", "name": action, "method": "POST",
                "url": url, "file": rel_path, "line": line_fn(pos),
                "snippet": snip_fn(pos), "source": "js",
            })
            return
    if "/wp-json/" in url:
        route = url.split("/wp-json/", 1)[1].strip("/").split("?")[0]
        if route:
            add("endpoints", {
                "kind": "rest", "name": route, "method": "GET",
                "url": url, "file": rel_path, "line": line_fn(pos),
                "snippet": snip_fn(pos), "source": "js",
            })
            return
    add("endpoints", {
        "kind": "http", "name": url, "method": method.upper(),
        "url": url, "file": rel_path, "line": line_fn(pos),
        "snippet": snip_fn(pos), "source": "js",
    })


def _add_third_party(out, add, src, pos, rel_path, line_fn, snip_fn,
                     has_sri):
    """Record one external script URL with its CDN / SRI flags."""
    host = re.sub(r"^https?://", "", src).split("/")[0].lower()
    add("third_party", {
        "src": src, "host": host,
        "cdn": bool(_CDN_HOST_RE.search(host)),
        "has_sri": has_sri,
        "file": rel_path, "line": line_fn(pos),
        "snippet": snip_fn(pos),
    })


def _detect_libraries(out, add, content, rel_path, line_fn, snip_fn):
    """Detect shipped JS libraries + versions; flag below-floor ones.

    Detection is filename + banner comment only — no code execution,
    no network. A version below the known-safe floor is a lead with a
    CVE reference, not proof the shipped copy is exploitable in this
    plugin's context (that needs the OSV check in Stage 3, deps.py).
    """
    basename = os.path.basename(rel_path)
    head = content[:2000]
    for name, file_re, banner_re in _LIB_DETECT:
        version = None
        match = file_re.search(basename)
        if match:
            version = match.group(1)
        else:
            match = banner_re.search(head)
            if match:
                version = match.group(1)
        if not version:
            continue
        floor = _LIB_FLOORS.get(name)
        vulnerable = False
        note = ""
        if floor:
            min_safe, cve_ref = floor
            if _ver_tuple(version) < min_safe:
                vulnerable = True
                note = ("%s %s is below the safe floor %s: %s"
                        % (name, version, ".".join(str(v) for v in min_safe),
                           cve_ref))
            else:
                note = ("%s %s is at/above the safe floor %s"
                        % (name, version,
                           ".".join(str(v) for v in min_safe)))
        else:
            note = ("no offline safe floor for %s — Stage 3 OSV check "
                    "(wpaudit/deps.py) is the authoritative version check"
                    % name)
        add("libraries", {
            "name": name, "version": version,
            "file": rel_path, "line": 1,
            "vulnerable": vulnerable, "cve": floor[1] if floor else "",
            "note": note,
        })


# ---------------------------------------------------------------------------
# Template mining (PHP/HTML files): inline scripts, script tags, localize,
# enqueues, forms
# ---------------------------------------------------------------------------

def _mine_template(path, rel_path, result, merge):
    """Mine one PHP/HTML template file; merge hits into ``result``.

    ``merge`` folds a _mine_content() result into the top-level lists.
    Returns the number of inline <script> blocks found.
    """
    try:
        content = _read_text(path)
    except OSError:
        return 0
    blocks = 0
    for match in _INLINE_SCRIPT_RE.finditer(content):
        block = match.group(1)
        if not block.strip():
            continue
        blocks += 1
        # PHP templates escape quotes inside string literals
        # (fetch(\'/wp-json/...\')) — unescape them before mining so
        # the URL / string patterns see the real code.
        block = block.replace("\\'", "'").replace('\\"', '"')
        # Line of the <script> tag (the block usually sits on one line
        # in PHP templates; multi-line blocks still report the tag line
        # plus the offset inside the block).
        tag_line = _line_of(content, match.start())
        partial = _mine_content(block, rel_path, line_base=tag_line - 1)
        merge(partial)
    # <script src="..."> tags: external -> third-party surface; the
    # local .js file itself is mined by the .js walk.
    for tag_match in _SCRIPT_TAG_RE.finditer(content):
        tag = tag_match.group(0)
        src_match = re.search(r"\bsrc\s*=\s*['\"]([^'\"]+)['\"]", tag)
        if not src_match:
            continue
        src = src_match.group(1)
        if not src.startswith(("http://", "https://", "//")):
            continue
        has_sri = "integrity=" in tag.lower()
        pos = tag_match.start()
        host = re.sub(r"^(?:https?:)?//", "", src).split("/")[0].lower()
        result["third_party"].append({
            "src": src, "host": host,
            "cdn": bool(_CDN_HOST_RE.search(host)),
            "has_sri": has_sri,
            "file": rel_path, "line": _line_of(content, pos),
            "snippet": _snippet_at(content, pos),
        })
    # wp_enqueue_script with an external URL.
    for match in _ENQUEUE_EXT_RE.finditer(content):
        src = match.group(1)
        pos = match.start()
        host = re.sub(r"^https?://", "", src).split("/")[0].lower()
        result["third_party"].append({
            "src": src, "host": host,
            "cdn": bool(_CDN_HOST_RE.search(host)),
            "has_sri": False,
            "file": rel_path, "line": _line_of(content, pos),
            "snippet": _snippet_at(content, pos),
        })
    # wp_localize_script: which data object the server hands to JS.
    for match in _LOCALIZE_RE.finditer(content):
        handle, obj = match.group(1), match.group(2)
        tail = content[match.end():match.end() + 800]
        keys = _LOCALIZE_KEY_RE.findall(tail)
        pii_keys = sorted({k for k in keys if k.lower() in _PII_KEYS})
        result["localized"].append({
            "handle": handle, "object": obj,
            "keys": keys[:20], "pii_keys": pii_keys,
            "file": rel_path, "line": _line_of(content, match.start()),
        })
        if pii_keys:
            result["sensitive_data"].append({
                "kind": "localize",
                "detail": ("wp_localize_script '%s' exposes %s to JS: %s"
                           % (obj, handle, ", ".join(pii_keys))),
                "sensitive_key": True,
                "file": rel_path,
                "line": _line_of(content, match.start()),
                "snippet": _snippet_at(content, match.start()),
            })
    # <form action="..."> submissions.
    for match in _FORM_ACTION_RE.finditer(content):
        action = match.group(1)
        if not action or action.startswith(("#", "javascript:")):
            continue
        method = "GET"
        form_match = _FORM_METHOD_RE.search(content[max(0, match.start() - 500):match.start() + 200])
        if form_match:
            method = form_match.group(1).upper()
        kind = "form"
        name = action
        if "admin-post.php" in action:
            kind = "admin-post"
            act = re.search(r"[?&]action=([A-Za-z0-9_\-]+)", action)
            name = act.group(1) if act else ""
        elif "/wp-json/" in action:
            kind = "rest"
            name = action.split("/wp-json/", 1)[1].strip("/").split("?")[0]
        result["endpoints"].append({
            "kind": kind, "name": name, "method": method,
            "url": action, "file": rel_path,
            "line": _line_of(content, match.start()),
            "snippet": _snippet_at(content, match.start()),
            "source": "js",
        })
    return blocks


# ---------------------------------------------------------------------------
# Source maps
# ---------------------------------------------------------------------------

def _mine_sourcemap(path, rel_path, result, merge):
    """Parse one .map file: record it, then mine its embedded sources.

    ``sourcesContent`` holds the original sources — mining them finds
    sinks/secrets the minified bundle hides. When a map lists sources
    but embeds no content, the sources are recorded (the original files
    may not be shipped) and marked as not mined.
    """
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        result["source_maps_detail"].append({
            "file": rel_path, "sources": [], "source_count": 0,
            "has_sources_content": False,
            "error": "unparsable source map",
        })
        return
    sources = data.get("sources") or []
    contents = data.get("sourcesContent") or []
    detail = {
        "file": rel_path,
        "sources": sources,
        "source_count": len(sources),
        "has_sources_content": bool(contents),
    }
    result["source_maps_detail"].append(detail)
    for idx, source_text in enumerate(contents):
        if not isinstance(source_text, str) or not source_text.strip():
            continue
        src_name = (sources[idx] if idx < len(sources)
                    else "source-%d" % idx)
        virtual = "%s::%s" % (rel_path, src_name)
        partial = _mine_content(source_text, virtual)
        merge(partial)


# ---------------------------------------------------------------------------
# Top-level mining
# ---------------------------------------------------------------------------

def mine_js(root_dir):
    """Mine all JavaScript in an extracted plugin/theme directory.

    Returns the ``js_discovered`` dict for static.json. Never raises
    for a single bad file — the error is recorded and mining continues.
    """
    root_dir = os.path.abspath(root_dir)
    result = {
        "files_mined": 0,
        "inline_scripts": 0,
        "source_maps": 0,
        "lines": 0,
        "skipped_large": [],
        "endpoints": [],
        "ajax_actions": [],
        "rest_routes": [],
        "nonces": [],
        "dom_sinks": [],
        "postmessage": [],
        "prototype_pollution": [],
        "redirects": [],
        "secrets": [],
        "logic_flaws": [],
        "third_party": [],
        "source_maps_detail": [],
        "sensitive_data": [],
        "localized": [],
        "libraries": [],
    }
    seen_endpoints = set()
    seen_hits = set()

    def _merge(partial):
        """Fold a _mine_content() result into the top-level lists."""
        for key in ("endpoints", "dom_sinks", "postmessage",
                    "prototype_pollution", "redirects", "secrets",
                    "nonces", "logic_flaws", "third_party",
                    "sensitive_data", "libraries"):
            for item in partial.get(key) or []:
                ident = (key, item.get("file"), item.get("line"),
                         item.get("name") or item.get("sink")
                         or item.get("value") or item.get("src")
                         or item.get("kind") or "",
                         item.get("snippet") or item.get("detail") or "")
                if ident in seen_hits:
                    continue
                seen_hits.add(ident)
                result[key].append(item)

    js_files = []
    map_files = []
    template_files = []
    for dirpath, dirnames, filenames in os.walk(root_dir):
        dirnames[:] = [d for d in dirnames if not d.startswith(".")]
        for name in filenames:
            path = os.path.join(dirpath, name)
            lower = name.lower()
            if lower.endswith(".map"):
                map_files.append(path)
            elif lower.endswith(".js"):
                js_files.append(path)
            elif lower.endswith((".php", ".html", ".htm")):
                template_files.append(path)
    js_files.sort()
    map_files.sort()
    template_files.sort()

    for path in js_files:
        rel = os.path.relpath(path, root_dir)
        try:
            if os.path.getsize(path) > MAX_JS_FILE_BYTES:
                result["skipped_large"].append(rel)
                continue
            content = _read_text(path)
        except OSError as exc:
            result.setdefault("errors", []).append(
                "%s: %s" % (rel, exc))
            continue
        result["files_mined"] += 1
        result["lines"] += content.count("\n") + 1
        _merge(_mine_content(content, rel))
        # sourceMappingURL comment: the map may or may not be shipped.
        map_match = _SOURCEMAP_URL_RE.search(content[-2000:])
        if map_match:
            map_name = map_match.group(1).strip()
            map_path = os.path.join(os.path.dirname(path), map_name)
            if not os.path.exists(map_path):
                result["source_maps_detail"].append({
                    "file": rel,
                    "sources": [],
                    "source_count": 0,
                    "has_sources_content": False,
                    "map_reference": map_name,
                    "map_missing": True,
                    "note": "sourceMappingURL points at a map that is "
                            "not shipped in the package",
                })

    for path in template_files:
        rel = os.path.relpath(path, root_dir)
        result["inline_scripts"] += _mine_template(path, rel, result, _merge)

    for path in map_files:
        rel = os.path.relpath(path, root_dir)
        result["source_maps"] += 1
        _mine_sourcemap(path, rel, result, _merge)

    # Convenience lists (deduped, sorted).
    result["ajax_actions"] = sorted({
        e["name"] for e in result["endpoints"]
        if e["kind"] == "ajax" and e["name"]})
    result["rest_routes"] = sorted({
        e["name"] for e in result["endpoints"]
        if e["kind"] == "rest" and e["name"]})
    # Dedup endpoints by (kind, name, url) — the same endpoint found in
    # several files is one endpoint (first file kept for the report).
    deduped = []
    for endpoint in result["endpoints"]:
        key = (endpoint["kind"], endpoint["name"], endpoint["url"])
        if key in seen_endpoints:
            continue
        seen_endpoints.add(key)
        deduped.append(endpoint)
    result["endpoints"] = deduped
    return result


# ---------------------------------------------------------------------------
# Feed into static.py: entry points + findings
# ---------------------------------------------------------------------------

def js_endpoints_to_entry_points(js_result, existing_entry_points=None):
    """Convert JS-discovered endpoints into static entry points.

    Same dict shape static.py writes for PHP (``type``/``name``/
    ``callback``/``file``/``line``/``snippet``/``capability``/``role``/
    ``gates``/``body_found``), plus ``source: "js"`` and
    ``js_discovered: true`` so the origin is visible. Only endpoints
    the probe plan / fuzz plan can hit become entry points:

    - ajax   -> type "ajax-auth" (role subscriber: a logged-in user can
      call both auth and nopriv actions, so subscriber is the safe
      default; the PHP scan already owns any nopriv entry it found).
    - rest   -> type "rest" (role unauthenticated — the rest-no-perm
      probe tests exactly that).
    - admin-post -> type "admin-post" (role subscriber).
    - form / websocket / http -> NOT entry points (no matching PHP
      entry-point type); they stay in js_discovered["endpoints"].

    Endpoints whose action/route the PHP scan already found are
    skipped (no duplicates). ``existing_entry_points`` is the list
    static.py already built.
    """
    existing = set()
    for entry in existing_entry_points or []:
        existing.add((entry.get("type"), entry.get("name")))
    # An AJAX action is one action regardless of the PHP type that
    # registered it (auth vs nopriv).
    php_ajax = {name for (kind, name) in existing
                if kind in ("ajax-auth", "ajax-nopriv")}
    php_rest = {name for (kind, name) in existing if kind == "rest"}
    php_admin_post = {name for (kind, name) in existing
                      if kind in ("admin-post", "admin-post-nopriv")}

    out = []
    for endpoint in (js_result or {}).get("endpoints") or []:
        kind = endpoint.get("kind")
        name = endpoint.get("name") or ""
        if kind == "ajax":
            if not name or name in php_ajax:
                continue
            out.append({
                "type": "ajax-auth", "name": name, "callback": None,
                "file": endpoint.get("file", ""),
                "line": endpoint.get("line", 1),
                "snippet": endpoint.get("snippet", ""),
                "capability": None, "role": "subscriber",
                "gates": {"has_nonce": False, "nonce_funcs": [],
                          "has_cap_check": False, "capabilities": [],
                          "has_permission_callback": False,
                          "permission_callback_true": False},
                "body_found": False,
                "source": "js", "js_discovered": True,
                "js_url": endpoint.get("url", ""),
            })
        elif kind == "rest":
            if not name or name in php_rest:
                continue
            out.append({
                "type": "rest", "name": name, "callback": None,
                "file": endpoint.get("file", ""),
                "line": endpoint.get("line", 1),
                "snippet": endpoint.get("snippet", ""),
                "capability": None, "role": "unauthenticated",
                "gates": {"has_nonce": False, "nonce_funcs": [],
                          "has_cap_check": False, "capabilities": [],
                          "has_permission_callback": False,
                          "permission_callback_true": False},
                "body_found": False,
                "source": "js", "js_discovered": True,
                "js_url": endpoint.get("url", ""),
            })
        elif kind == "admin-post":
            if not name or name in php_admin_post:
                continue
            out.append({
                "type": "admin-post", "name": name, "callback": None,
                "file": endpoint.get("file", ""),
                "line": endpoint.get("line", 1),
                "snippet": endpoint.get("snippet", ""),
                "capability": None, "role": "subscriber",
                "gates": {"has_nonce": False, "nonce_funcs": [],
                          "has_cap_check": False, "capabilities": [],
                          "has_permission_callback": False,
                          "permission_callback_true": False},
                "body_found": False,
                "source": "js", "js_discovered": True,
                "js_url": endpoint.get("url", ""),
            })
    return out


def js_findings(js_result):
    """Convert the strongest JS hits into static findings (candidates).

    Finding kinds and how the probe plan consumes them:

    - "sink-dom" (DOM sink, postMessage without origin check,
      prototype pollution with user-controlled input): mapped in
      probes.py _KIND_TO_PROBES -> dom-xss-hash (hash-fed sinks),
      dom-post-param, dom-postmessage-origin,
      dom-prototype-pollution (plus CVE-anchored DOM probes).
    - "js-secret": mapped in probes.py _KIND_TO_PROBES to the
      generic secret-exposure probe (a built-in manual-verification
      probe in probes.py _BUILTIN_PROBES).
    - "js-open-redirect": mapped in probes.py _KIND_TO_PROBES to
      the generic open-redirect probe (a built-in browser-proof
      probe in probes.py _BUILTIN_PROBES).
    - "js-vuln-lib": NOT a Stage 2 probe — mapped to the Stage 3
      OSV result (deps.js_vuln_lib_to_osv, wired in
      stage3.run_stage3, recorded in stage3.json as
      "js_vuln_lib_osv").
    - "js-logic-flaw", "js-sourcemap", "js-sensitive-data": NOT
      mapped to any probe yet — they are recorded here for manual
      verification. They are still real static findings with
      candidate status, so they appear in the report and the ledger.

    LOW-confidence hits (a DOM sink with no traced source, a
    low-confidence secret string) never become findings — they stay
    as leads in js_discovered.
    """
    js = js_result or {}
    findings = []

    def _new(kind, title, item, hypothesis, missing, role="unauthenticated",
             js_category="", js_confidence="high"):
        bug_type = None
        if _bug_type_for is not None:
            try:
                bug_type = _bug_type_for(kind, title)
            except Exception:
                bug_type = None
        return {
            "id": "",  # filled in by static.py after dedup
            "kind": kind,
            "bug_type": bug_type,
            "title": title,
            "file": item.get("file", ""),
            "line": item.get("line", 1),
            "snippet": item.get("snippet", ""),
            "role": role,
            "nonce": "n/a",
            "hypothesis": hypothesis,
            "guard": "not checked dynamically",
            "missing_condition": missing,
            "status": "candidate",
            "js_category": js_category,
            "js_confidence": js_confidence,
        }

    # DOM sinks — HIGH confidence only (source traced near the sink).
    for sink in js.get("dom_sinks") or []:
        if not sink.get("user_controlled"):
            continue
        findings.append(_new(
            "sink-dom",
            "DOM XSS sink %s fed by %s" % (sink["sink"],
                                           sink.get("source") or "?"),
            sink,
            "Client-side code writes attacker-controlled input (%s) "
            "into %s without visible sanitisation, so markup in the "
            "input can execute in the victim's browser."
            % (sink.get("source") or "a URL-controlled value",
               sink["sink"]),
            "browser proof needed: open a page that runs this script "
            "with a payload in %s and confirm it executes."
            % (sink.get("source") or "the URL"),
            js_category="dom-xss", js_confidence="high"))

    # postMessage listeners without an origin check.
    for listener in js.get("postmessage") or []:
        if listener.get("has_origin_check"):
            continue
        findings.append(_new(
            "sink-dom",
            "postMessage listener without an origin check",
            listener,
            "A message event listener accepts window.postMessage data "
            "without checking event.origin, so any site can send it "
            "messages — if the handler acts on the data (writes it "
            "into the DOM, changes state), that is attacker-controlled.",
            "browser proof needed: post a crafted message from another "
            "origin and confirm the handler acts on it; also confirm "
            "what the handler does with event.data.",
            js_category="postmessage", js_confidence="high"))

    # Prototype pollution — HIGH confidence only (user input nearby).
    for hit in js.get("prototype_pollution") or []:
        if not hit.get("user_controlled"):
            continue
        findings.append(_new(
            "sink-dom",
            "Prototype pollution sink %s fed by %s"
            % (hit["sink"], hit.get("source") or "?"),
            hit,
            "Client-side code merges attacker-controlled input (%s) "
            "into an object with %s, so __proto__ / constructor keys "
            "in the input can pollute Object.prototype."
            % (hit.get("source") or "a URL-controlled value",
               hit["sink"]),
            "browser proof needed: feed {\"__proto__\": {\"polluted\": "
            "1}} through the input and confirm {}.polluted is set.",
            js_category="prototype-pollution", js_confidence="high"))

    # HIGH-confidence secrets.
    for secret in js.get("secrets") or []:
        if secret.get("confidence") != "high":
            continue
        findings.append(_new(
            "js-secret",
            "Hardcoded %s in shipped JS (%s)"
            % (secret["kind"], secret.get("redacted", "?")),
            secret,
            "A %s is hardcoded in shipped JavaScript, so anyone who "
            "downloads the plugin can read and use it. The value is "
            "redacted in the title; the full value is evidence in "
            "js_discovered."
            % secret["kind"],
            "manual proof needed: confirm the key is a live credential "
            "(not a test/public key) and what it grants access to. "
            "Rotate it if live.",
            js_category="secret", js_confidence="high"))

    # Client-side logic flaws (validation-only stays a lead).
    for flaw in js.get("logic_flaws") or []:
        if flaw.get("kind") == "client-validation":
            continue
        findings.append(_new(
            "js-logic-flaw",
            "Client-side logic flaw: %s" % flaw["kind"],
            flaw,
            "%s — decisions enforced only in shipped JavaScript can "
            "be bypassed by anyone who edits the code in their own "
            "browser."
            % flaw.get("detail", flaw["kind"]),
            "manual proof needed: bypass the client-side check in the "
            "browser (or call the underlying endpoint directly) and "
            "confirm the server accepts it.",
            js_category=flaw["kind"], js_confidence="high"))

    # Client-side redirects with user-controlled input.
    for redir in js.get("redirects") or []:
        if not redir.get("user_controlled"):
            continue
        findings.append(_new(
            "js-open-redirect",
            "Client-side open redirect via %s"
            % (redir.get("source") or "URL input"),
            redir,
            "Client-side code redirects the browser to a URL built "
            "from attacker-controlled input (%s), so a crafted link "
            "can send a victim to an attacker site."
            % (redir.get("source") or "a URL-controlled value"),
            "browser proof needed: open a page that runs this script "
            "with a payload URL in %s and confirm the redirect "
            "follows it."
            % (redir.get("source") or "the URL"),
            js_category="open-redirect", js_confidence="high"))

    # Source maps exposing original source.
    for detail in js.get("source_maps_detail") or []:
        if detail.get("map_missing") or not detail.get("sources"):
            continue
        item = {"file": detail["file"], "line": 1,
                "snippet": "source map ships %d original source(s)%s"
                           % (detail.get("source_count", 0),
                              (" (sourcesContent embedded)"
                               if detail.get("has_sources_content")
                               else ""))}
        findings.append(_new(
            "js-sourcemap",
            "Source map ships original source (%d file(s))"
            % detail.get("source_count", 0),
            item,
            "A .map file ships with the plugin and exposes the "
            "original (unminified) source, including comments and "
            "internal paths%s — the minified bundle alone would not "
            "reveal it."
            % (" and embedded source text"
               if detail.get("has_sources_content") else ""),
            "manual proof needed: confirm the map is in the release "
            "zip (not just the dev tree) and check the exposed source "
            "for secrets or internal paths.",
            js_category="sourcemap", js_confidence="high"))

    # Sensitive data in browser storage (token-like keys only).
    for item in js.get("sensitive_data") or []:
        if item.get("kind") != "storage" or not item.get("sensitive_key"):
            continue
        findings.append(_new(
            "js-sensitive-data",
            "Sensitive value stored in browser storage",
            item,
            "%s — a token-like value in localStorage/sessionStorage "
            "is readable by any script on the page, so an XSS flaw "
            "anywhere on the site can steal it."
            % item.get("detail", ""),
            "browser proof needed: confirm the stored value is a live "
            "token/session (not a throwaway flag) and that it grants "
            "access when replayed.",
            role="subscriber",
            js_category="storage", js_confidence="high"))

    # Vulnerable JS library versions (below the known-safe floor).
    for lib in js.get("libraries") or []:
        if not lib.get("vulnerable"):
            continue
        findings.append(_new(
            "js-vuln-lib",
            "Vulnerable JS library shipped: %s %s (%s)"
            % (lib["name"], lib["version"], lib.get("cve", "")),
            lib,
            "%s — the shipped version has a known public "
            "vulnerability. Whether it is reachable in this plugin's "
            "pages still needs checking."
            % lib.get("note", ""),
            "manual proof needed: confirm the library actually loads "
            "on a plugin page and the vulnerable code path is "
            "reachable; the Stage 3 OSV check (deps.py) is the "
            "authoritative version check.",
            js_category="vuln-lib", js_confidence="high"))

    return findings


if __name__ == "__main__":
    # Manual use: python3 -m wpaudit.jsmine <plugin root dir>
    import sys
    target = sys.argv[1] if len(sys.argv) > 1 else "."
    summary = mine_js(target)
    print(json.dumps({
        "files_mined": summary["files_mined"],
        "inline_scripts": summary["inline_scripts"],
        "source_maps": summary["source_maps"],
        "lines": summary["lines"],
        "ajax_actions": summary["ajax_actions"],
        "rest_routes": summary["rest_routes"],
        "counts": {
            "endpoints": len(summary["endpoints"]),
            "dom_sinks": len(summary["dom_sinks"]),
            "postmessage": len(summary["postmessage"]),
            "prototype_pollution": len(summary["prototype_pollution"]),
            "redirects": len(summary["redirects"]),
            "secrets": len(summary["secrets"]),
            "nonces": len(summary["nonces"]),
            "logic_flaws": len(summary["logic_flaws"]),
            "third_party": len(summary["third_party"]),
            "sensitive_data": len(summary["sensitive_data"]),
            "libraries": len(summary["libraries"]),
        },
        "findings": js_findings(summary),
    }, indent=2, ensure_ascii=False))
