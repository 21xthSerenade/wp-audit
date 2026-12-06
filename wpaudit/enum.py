"""Enumerate the attack surface from plugin/theme code (static, no network).

This module answers the question "what can an attacker call?"
BEFORE dynamic probes run:

- ``enumerate_ajax_actions``  : all ``wp_ajax_`` / ``wp_ajax_nopriv_`` actions.
- ``enumerate_rest_routes``   : all ``register_rest_route`` with their methods,
  callbacks, and permission_callbacks.
- ``harvest_nonces_from_text``: harvest WordPress nonces (10 hex) from HTML/JS.
- ``build_rest_matrix_plan``  : route x method x role probe plan (vector
  rest-method-role-matrix).
- ``build_ajax_plan``         : action x (missing/invalid nonce) x role plan
  (vector ajax-enumeration).
- ``build_mass_assignment_plan``: plan to send extra params to each endpoint
  (vector mass-assignment-extra-params).

All functions here are PURE: they only read local files / strings, with no
network I/O and without touching the lab. The only thing needing the lab is
RUNNING the generated plans (that is probes.py job, not this module).

Python 3.8+ stdlib only. English comments.
"""

import os
import re

# Roles still in standard Patchstack scope for dynamic probes.
# Contributor+ is only documented out-of-scope without an mVDP.
DEFAULT_ROLES = ("unauthenticated", "subscriber", "customer")

# HTTP methods tested in the REST matrix (PATCH treated like PUT).
MATRIX_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE")

# Mapping of WP_REST_Server constants to HTTP methods.
# CREATABLE = POST, READABLE = GET, EDITABLE = PUT/PATCH, DELETABLE = DELETE.
_METHOD_CONSTANTS = {
    "READABLE": ["GET"],
    "CREATABLE": ["POST"],
    # WP core: EDITABLE = 'POST, PUT, PATCH, DELETE'. An earlier
    # mapping listed only PUT/PATCH, so POST routes registered with
    # EDITABLE (e.g. Redirection's POST /redirect create endpoint)
    # were never recognised as POST-capable.
    "EDITABLE": ["POST", "PUT", "PATCH", "DELETE"],
    "DELETABLE": ["DELETE"],
    "ALLMETHODS": ["GET", "POST", "PUT", "PATCH", "DELETE"],
}

# Extra parameters for mass assignment tests (internal fields low roles
# must not write). Values are deliberately conspicuous so they are easy
# to spot in responses / re-GETs of the object.
MASS_ASSIGNMENT_PARAMS = {
    "role": "administrator",
    "status": "publish",
    "author": "1",
    "is_admin": "1",
    "capabilities": '{"administrator":true}',
}

# add_action wp_ajax_ / wp_ajax_nopriv_ pattern.
# Group 1: "nopriv_" when present. Group 2: action name. Group 3: raw
# callback (string 'function', array('Class','method'), [$this,'method'],
# or closure).
_AJAX_RE = re.compile(
    r"""add_action\s*\(\s*['"]wp_ajax_(nopriv_)?([A-Za-z0-9_\-]+)['"]\s*,\s*"""
    r"""(.{0,120}?)\)""",
    re.DOTALL,
)

# register_rest_route( 'namespace', '/route', ... ) pattern. The
# namespace may be a quoted literal ('demo/v1'), a bare constant
# (REDIRECTION_API_NAMESPACE) or a variable ($api_namespace) -- the
# group accepts all three; the value is resolved to a literal by
# restns.resolve_rest_namespace in enumerate_rest_routes.
_REST_ROUTE_RE = re.compile(
    r"""register_rest_route\s*\(\s*['"]?([A-Za-z0-9_$/:.\- ]+?)['"]?\s*,\s*['"]([^'"]+)['"]""")

# Inside a route args block: 'methods' => 'POST' / array('GET','POST') /
# WP_REST_Server::READABLE (can be combined with |).
_METHODS_RE = re.compile(
    r"""['"]methods['"]\s*=>\s*"""
    r"""(?:array\s*\(|\[)?\s*([^\)\]\n]{0,200})""")
_METHOD_TOKEN_RE = re.compile(
    r"""WP_REST_Server::(READABLE|CREATABLE|EDITABLE|DELETABLE|ALLMETHODS)"""
    r"""|['"](GET|POST|PUT|PATCH|DELETE|HEAD)['"]""")

# 'callback' => 'function' / array('Class','method') / [$this,'method'].
_CALLBACK_RE = re.compile(
    r"""['"]callback['"]\s*=>\s*"""
    r"""(?:['"]([A-Za-z0-9_\\:]+)['"]"""
    r"""|(?:array\s*\(|\[)\s*(?:['"]([A-Za-z0-9_\\]+)['"]|\$this)\s*,\s*['"]([A-Za-z0-9_]+)['"]"""
    r"""|function\s*\()""")

# 'permission_callback' => ... (raw value, cut to 160 characters; array
# form parsed separately in _parse_permission so 'can_manage' is read).
_PERMISSION_RE = re.compile(
    r"""['"]permission_callback['"]\s*=>\s*([^\n]{0,160})""")

# WordPress nonce = 10 hex characters (lowercase). Used in hidden fields
# (_wpnonce), localized scripts, and wpApiSettings.
_NONCE_LABELED_RE = re.compile(
    r"""(?:nonce|_wpnonce|wp_rest)["']?\s*[:=]\s*["']?([0-9a-f]{10})\b""")
_NONCE_HEX_RE = re.compile(r"""\b[0-9a-f]{10}\b""")


def _php_files(root_dir):
    """Collect all .php files under root_dir, sorted (deterministic).

    Files under vendor/node_modules directories are skipped: that is
    third-party code, not the plugin own surface.
    """
    hasil = []
    for dirpath, dirnames, filenames in os.walk(root_dir):
        dirnames[:] = sorted(d for d in dirnames
                             if d not in ("vendor", "node_modules", ".git"))
        for nama in sorted(filenames):
            if nama.endswith(".php"):
                hasil.append(os.path.join(dirpath, nama))
    return hasil


def _relpath(root_dir, path):
    """Path relative to the plugin root (used in reports)."""
    return os.path.relpath(path, root_dir)


def _line_number(text, pos):
    """Line number (1-based) for a character position in the text."""
    return text.count("\n", 0, pos) + 1


def _callback_name(raw):
    """Normalize a raw callback into one string.

    'function' -> 'function'; array('Class','method') -> 'Class::method';
    [$this,'method'] -> '$this->method'; closure -> '{closure}'.
    When unrecognized, return its raw piece (cut to 80 characters).
    """
    raw = (raw or "").strip()
    if not raw:
        return ""
    if raw.startswith("function"):
        return "{closure}"
    m = re.match(r"""['"]([A-Za-z0-9_\\:]+)['"]""", raw)
    if m:
        return m.group(1)
    m = re.match(
        r"""(?:array\s*\(|\[)\s*(?:['"]([A-Za-z0-9_\\]+)['"]|\$this)\s*,\s*"""
        r"""['"]([A-Za-z0-9_]+)['"]""", raw)
    if m:
        kelas = m.group(1) or "$this"
        if kelas == "$this":
            return "$this->" + m.group(2)
        return kelas + "::" + m.group(2)
    return raw[:80]


def enumerate_ajax_actions(root_dir):
    """Enumerate all AJAX actions from plugin/theme code.

    Reads the ``add_action('wp_ajax_<action>' | 'wp_ajax_nopriv_<action>', ...)``
    pattern in all .php files under ``root_dir``.

    Returns: list of dicts, sorted (file, line):
        {"action": str, "nopriv": bool, "callback": str,
         "file": str (relative), "line": int}
    ``nopriv`` True means the action can be called WITHOUT login (pre-auth)
    \u2014 the most valuable surface. ``callback`` "{closure}" means the
    handler is an inline closure (its body is in the lines after add_action).
    """
    hasil = []
    for path in _php_files(root_dir):
        with open(path, encoding="utf-8", errors="ignore") as f:
            text = f.read()
        for m in _AJAX_RE.finditer(text):
            hasil.append({
                "action": m.group(2),
                "nopriv": bool(m.group(1)),
                "callback": _callback_name(m.group(3)),
                "file": _relpath(root_dir, path),
                "line": _line_number(text, m.start()),
            })
    return hasil


def _parse_methods(block):
    """Get the HTTP method list from a route args block.

    Recognizes literal 'GET'/'POST'/..., method arrays, and
    WP_REST_Server::* constants. A route often registers several
    endpoint arrays (e.g. READABLE for GET, EDITABLE for the create
    handler), so EVERY 'methods' entry in the block is collected,
    not just the first -- otherwise a POST create endpoint hides
    behind its GET list sibling. When not found, return ["GET"] as a
    safe guess (the REST route default is GET) and the caller must
    verify manually.
    """
    methods = []
    for m in _METHODS_RE.finditer(block):
        for token in _METHOD_TOKEN_RE.finditer(m.group(1)):
            if token.group(1):  # WP_REST_Server::* constant
                methods.extend(_METHOD_CONSTANTS[token.group(1)])
            elif token.group(2):
                methods.append(token.group(2))
    # Drop duplicates but keep order.
    seen = []
    for method in methods:
        if method not in seen:
            seen.append(method)
    return seen or ["GET"]


def _parse_callback(block):
    """Get the callback handler name from a route args block."""
    m = _CALLBACK_RE.search(block)
    if not m:
        return ""
    if m.group(0).rstrip().endswith("function(") or "function(" in m.group(0):
        return "{closure}"
    if m.group(1):
        return m.group(1)
    if m.group(2) or m.group(3):
        kelas = m.group(2)
        if kelas:
            return kelas + "::" + (m.group(3) or "")
        return "$this->" + (m.group(3) or "")
    return ""


def _parse_permission(block):
    """Get the permission_callback value from a route args block.

    "" = not found (the route uses the WP default = login required, but
    still must be verified); "__return_true" = public route without auth;
    array('Class','method') / [$this,'method'] normalized to
    'Class::method' / '$this->method'; closure -> '{closure}'.
    """
    m = _PERMISSION_RE.search(block)
    if not m:
        return ""
    raw = m.group(1).strip()
    if raw.startswith("function"):
        return "{closure}"
    arr = re.match(
        r"""(?:array\s*\(|\[)\s*(?:['"]([A-Za-z0-9_\\]+)['"]|\$this)\s*,\s*"""
        r"""['"]([A-Za-z0-9_]+)['"]""", raw)
    if arr:
        if arr.group(1):
            return arr.group(1) + "::" + arr.group(2)
        return "$this->" + arr.group(2)
    s = re.match(r"""['"]([A-Za-z0-9_\\:]+)['"]""", raw)
    if s:
        return s.group(1)
    # Fallback: cut at the first comma/paren.
    return re.split(r"[,\)\]]", raw)[0].strip()[:80]


def enumerate_rest_routes(root_dir):
    """Enumerate all REST routes from plugin/theme code.

    Reads the ``register_rest_route('namespace', '/route', ...)`` pattern in
    all .php files. For each route, the args block after it (up to the
    next register_rest_route or 3000 characters) is scanned for
    'methods', 'callback', and 'permission_callback'.

    Returns: list of dicts, sorted (file, line):
        {"namespace": str, "route": str, "methods": [str],
         "callback": str, "permission_callback": str,
         "file": str (relative), "line": int}
    Honest limitation: routes registered with a variable (not a literal
    string) or with a complex multi-endpoint array are only partly read
    \u2014 the results are candidates to check manually in the /wp-json/ index.
    """
    from .restns import build_namespace_table, resolve_rest_namespace
    namespace_table = build_namespace_table(root_dir)
    hasil = []
    for path in _php_files(root_dir):
        with open(path, encoding="utf-8", errors="ignore") as f:
            text = f.read()
        matches = list(_REST_ROUTE_RE.finditer(text))
        for i, m in enumerate(matches):
            akhir = matches[i + 1].start() if i + 1 < len(matches) else len(text)
            # The args block is limited to 3000 characters so it does not swallow the next route.
            block = text[m.end():min(akhir, m.end() + 3000)]
            hasil.append({
                "namespace": resolve_rest_namespace(m.group(1),
                                                    namespace_table),
                "route": m.group(2),
                "methods": _parse_methods(block),
                "callback": _parse_callback(block),
                "permission_callback": _parse_permission(block),
                "file": _relpath(root_dir, path),
                "line": _line_number(text, m.start()),
            })
    return hasil


def harvest_nonces_from_text(text):
    """Harvest WordPress nonces from HTML/JS text (dashboard, localized script).

    A WP nonce = 10 hex characters. Two stages: (1) values labeled nonce /
    _wpnonce / wp_rest; (2) other 10-hex patterns in the text (e.g. in
    wpApiSettings without a label). Results are unique, first-appearance
    order kept.

    Returns: list of str (may be empty when the page holds no nonce).

    Note: stage (2) is heuristic \u2014 other 10-hex strings (e.g. hash
    fragments) may get harvested too (false positive). A harvested nonce is
    NOT proof of vulnerability; the proof is a reuse probe (a nonce from
    context A working in context B).
    """
    hasil = []
    for m in _NONCE_LABELED_RE.finditer(text):
        if m.group(1) not in hasil:
            hasil.append(m.group(1))
    for m in _NONCE_HEX_RE.finditer(text):
        if m.group(0) not in hasil:
            hasil.append(m.group(0))
    return hasil


def _route_url(namespace, route):
    """Build a REST url_template from namespace + route.

    WP regex placeholders (?P<id>[\\d]+) are turned into {id} so the engine
    can fill them from fixtures (e.g. {post_id})."""
    url = "/wp-json/" + namespace.strip("/") + "/" + route.strip("/")
    url = re.sub(r"\(\?P<([A-Za-z0-9_]+)>[^)]+\)", r"{\1}", url)
    return "{lab}" + url


def build_rest_matrix_plan(routes, roles=DEFAULT_ROLES):
    """Build a matrix probe plan: each route x each method x each role.

    Arguments:
        routes: list of dicts from enumerate_rest_routes().
        roles: tuple of attacker roles (default unauthenticated/subscriber/
            customer; do NOT add contributor+ without a confirmed mVDP).

    Returns: list of probe dicts ready to run (one dict = one matrix cell):
        {"vector_id": "rest-method-role-matrix",
         "probe_id": "rest-matrix-<method>",
         "method": str, "role": str,
         "url_template": "{lab}/wp-json/<namespace><route>",
         "expected_status": 401, "expected_marker": "rest_forbidden",
         "route": str, "namespace": str}
    This probe is a generic template: the engine (probes.py) fills in the
    cookie per role and scores the response against expected_status/marker.
    """
    rencana = []
    for route in routes:
        url = _route_url(route.get("namespace", ""), route.get("route", ""))
        for method in route.get("methods") or ["GET"]:
            for role in roles:
                rencana.append({
                    "vector_id": "rest-method-role-matrix",
                    "probe_id": "rest-matrix-" + method.lower(),
                    "method": method,
                    "role": role,
                    "url_template": url,
                    "expected_status": 401,
                    "expected_marker": "rest_forbidden",
                    "route": route.get("route", ""),
                    "namespace": route.get("namespace", ""),
                })
    return rencana


def build_ajax_plan(actions, roles=DEFAULT_ROLES):
    """Build an AJAX probe plan: each action x (missing/invalid nonce) x role.

    Arguments:
        actions: list of dicts from enumerate_ajax_actions().
        roles: tuple of attacker roles (default standard Patchstack scope).
            Nopriv actions are also tested as unauthenticated; auth actions
            are tested as subscriber/customer (unauthenticated is still
            tried as a negative control \u2014 must be 0/-1).

    Returns: list of probe dicts ready to run:
        {"vector_id": "ajax-enumeration",
         "probe_id": "ajax-enum-missing-nonce" | "ajax-enum-invalid-nonce",
         "method": "POST", "role": str,
         "url_template": "{lab}/wp-admin/admin-ajax.php",
         "data": "action=<action>[&_wpnonce=0000000000]",
         "expected_status": 403, "expected_marker": "-1",
         "action": str, "nopriv": bool, "nonce": "missing" | "invalid"}
    """
    rencana = []
    for aksi in actions:
        for role in roles:
            # Auth actions need not be tested as unauthenticated with a nonce
            # (certainly 0), but are still tried once as a negative control.
            for varian, data in (
                ("missing", "action=" + aksi["action"]),
                ("invalid", "action=" + aksi["action"] + "&_wpnonce=0000000000"),
            ):
                rencana.append({
                    "vector_id": "ajax-enumeration",
                    "probe_id": "ajax-enum-" + varian + "-nonce",
                    "method": "POST",
                    "role": role,
                    "url_template": "{lab}/wp-admin/admin-ajax.php",
                    "data": data,
                    "expected_status": 403,
                    "expected_marker": "-1",
                    "action": aksi["action"],
                    "nopriv": aksi.get("nopriv", False),
                    "nonce": varian,
                })
    return rencana


def build_mass_assignment_plan(endpoints):
    """Build a mass assignment probe plan: each endpoint + extra params.

    Arguments:
        endpoints: list of dicts, each dict at minimum has "url_template"
            and "method" (e.g. from enumerate_rest_routes() converted to
            {"url_template": "{lab}/wp-json/...", "method": "POST",
            "role": "subscriber"}). When "role" is missing, "subscriber"
            is used.

    Returns: list of probe dicts ready to run:
        {"vector_id": "mass-assignment-extra-params",
         "probe_id": "mass-assignment-role" / "mass-assignment-extra-fields",
         "method": str, "role": str, "url_template": str,
         "data": str (JSON containing extra params),
         "extra_params": {name: value}, "expected_status": 401,
         "expected_marker": "rest_forbidden"}
    Two variants per endpoint: (1) only role=administrator (sharp, easy
    to score); (2) all extra params at once (broad; when one passes,
    analyze them one by one manually).
    """
    import json as _json

    rencana = []
    for ep in endpoints:
        url = ep.get("url_template") or ep.get("url") or ""
        method = ep.get("method", "POST")
        role = ep.get("role", "subscriber")
        for probe_id, params in (
            ("mass-assignment-role", {"role": MASS_ASSIGNMENT_PARAMS["role"]}),
            ("mass-assignment-extra-fields", dict(MASS_ASSIGNMENT_PARAMS)),
        ):
            rencana.append({
                "vector_id": "mass-assignment-extra-params",
                "probe_id": probe_id,
                "method": method,
                "role": role,
                "url_template": url,
                "data": _json.dumps(params),
                "extra_params": params,
                "expected_status": 401,
                "expected_marker": "rest_forbidden",
            })
    return rencana


if __name__ == "__main__":
    # Quick manual test: python3 -m wpaudit.enum <root-plugin>
    import sys

    root = sys.argv[1] if len(sys.argv) > 1 else "."
    aksi = enumerate_ajax_actions(root)
    route = enumerate_rest_routes(root)
    print("AJAX actions:", len(aksi))
    for a in aksi:
        print(" ", a)
    print("REST routes:", len(route))
    for r in route:
        print(" ", r)
    print("matrix plan:", len(build_rest_matrix_plan(route)))
    print("AJAX plan:", len(build_ajax_plan(aksi)))
