"""lab.py — interaction with the local WordPress lab (LAB-ONLY).

All functions here ONLY talk to localhost. A lab_url whose host
is not localhost is rejected with ValueError — never point it at a
live site. All accounts and passwords here are lab dummies.

Pattern used following previous manual audits:
- login via POST wp-login.php; 302 from wp-login.php = login SUCCESS (not failed)
- cookies saved in a jar file (cookies-<user>.txt), checked for contents containing
  `wordpress_logged_in`
- REST nonce taken from `wpApiSettings` in /wp-admin/index.php
- fixtures use unique WP-AUDIT-CANARY-* markers so they are easy to trace
"""

import html
import http.cookiejar
import json
import os
import re
import shutil
import subprocess
import urllib.error
import urllib.parse
import urllib.request

# LOCAL_HOSTS taken from config.py once it already exists (owner: fetch/cli);
# local fallback so that this module can still be imported/tested standalone.
try:
    from .config import LOCAL_HOSTS
except Exception:  # pragma: no cover - config not yet written subagent other
    LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}

try:  # used as a package
    from . import i18n as _i18n
except ImportError:  # used as a standalone module
    _i18n = None


def _t(key, default):
    """Localised user-facing string; English `default` when i18n is absent.

    The catalog entry is used when present; otherwise the English
    default is returned unchanged (output stays identical).
    """
    if _i18n is not None:
        try:
            if key in _i18n.STRINGS:
                return _i18n.t(key)
        except Exception:
            pass
    return default

# Marker fixture — used also by probes as canary.
CANARY_PUBLIC = "WP-AUDIT-CANARY-PUBLIC"
CANARY_PRIVATE = "WP-AUDIT-CANARY-PRIVATE"
CANARY_DRAFT = "WP-AUDIT-CANARY-DRAFT"

# Last install failure reason if install_plugin fails (read caller).
LAST_MANUAL_STEPS = ""


def _require_local(lab_url):
    """Reject a lab_url whose host is not localhost. Return (host, base).

    Safety lock (spec update #5): guard this default reject host
    non-localhost. The only one running open is flag env
    ``WP_AUDIT_ALLOW_REMOTE_LAB=1`` — that is ONLY set by the CLI
    after the user gives ``--allow-remote-lab`` AND confirm
    interactive prompt. Never install the env manually for
    a target that is not your own lab.
    """
    parsed = urllib.parse.urlparse(lab_url)
    host = (parsed.hostname or "").lower()
    if (host not in LOCAL_HOSTS
            and os.environ.get("WP_AUDIT_ALLOW_REMOTE_LAB") != "1"):
        raise ValueError(
            "lab_url must localhost (127.0.0.1/localhost/::1), "
            "not %r — wp-audit may only attack the local lab" % host
        )
    if parsed.scheme not in ("http", "https"):
        raise ValueError(_t("lab_url_must_http", 'lab_url must http(s), not %r') % parsed.scheme)
    return host, lab_url.rstrip("/")


def _opener_with_jar(jar_path=None):
    """Opener urllib with cookie jar (Mozilla format, match for curl)."""
    jar = http.cookiejar.MozillaCookieJar()
    if jar_path and os.path.exists(jar_path):
        try:
            jar.load(jar_path, ignore_discard=True, ignore_expires=True)
        except Exception:
            pass  # jar broken/empty -> start from jar empty
    opener = urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(jar))
    opener.addheaders = [("User-Agent", "wp-audit/0.1 (lab-only)")]
    return opener, jar


def _http(opener, url, data=None, headers=None, timeout=20):
    """GET/POST simple. Return (status, body_teks). 0 if it fails total.

    Redirects are NOT followed automatically here (we need to see the 302 login),
    so install handler that not following redirect.
    """
    req = urllib.request.Request(url, data=data)
    for key, value in (headers or {}).items():
        req.add_header(key, value)
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read().decode("utf-8", "replace")
        except Exception:
            body = ""
        return exc.code, body
    except Exception:
        return 0, ""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Handler that reject following redirect — 302 still visible."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _opener_no_redirect(jar_path=None):
    jar = http.cookiejar.MozillaCookieJar()
    if jar_path and os.path.exists(jar_path):
        try:
            jar.load(jar_path, ignore_discard=True, ignore_expires=True)
        except Exception:
            pass
    opener = urllib.request.build_opener(
        _NoRedirect(), urllib.request.HTTPCookieProcessor(jar))
    opener.addheaders = [("User-Agent", "wp-audit/0.1 (lab-only)")]
    return opener, jar


def _pgrep(pattern):
    """True if a process exists whose cmdline matches the pattern (same machine).

    If pgrep is not available/fails -> None (unknown, not False).
    """
    if shutil.which("pgrep") is None:
        return None
    try:
        proc = subprocess.run(["pgrep", "-f", pattern],
                              capture_output=True, timeout=10)
        return proc.returncode == 0
    except Exception:
        return None


def lab_status(lab_url):
    """Check the lab. Return {"http", "wordpress", "mariadb", "php"}.

    - http: HTTP GET status to lab_url (0 if unreachable)
    - wordpress: True if GET {lab_url}/wp-json/ return 200
    - mariadb/php: pgrep result on the same machine; None if cannot
      checked (e.g. pgrep not present / lab running on another machine) -> "unknown".
    DO NOT crash if the lab is dead.
    """
    _require_local(lab_url)
    base = lab_url.rstrip("/")
    opener, _jar = _opener_with_jar()
    try:
        status, _body = _http(opener, base + "/", timeout=5)
    except Exception:
        status = 0
    wordpress = False
    try:
        rest_status, _body = _http(opener, base + "/wp-json/", timeout=5)
        wordpress = rest_status == 200
    except Exception:
        wordpress = False
    return {
        "http": status,
        "wordpress": wordpress,
        "mariadb": _pgrep("mysqld_safe"),
        # "php.*-S" matches both the old `php -S ...` cmdline and the
        # new `php -d ... -S ...` one (lab-up.sh adds -d upload/memory
        # overrides since 2026-12-07); "php -S" would miss the latter.
        "php": _pgrep(r"php.*-S"),
    }


def wp_login(lab_url, username, password, cookie_dir):
    """Login to wp-login.php, save cookie to jar, return path jar.

    A browser loads the login page first (WordPress sets the
    ``wordpress_test_cookie``), then POSTs log/pwd + testcookie.
    Without that test cookie WordPress still authenticates the user
    (the ``wordpress_logged_in`` cookie is set) but answers 200 with
    the login form instead of the 302 redirect to /wp-admin/ — so
    this function first GETs wp-login.php (same opener/jar, so the
    test cookie is collected), then POSTs. Success = the
    ``wordpress_logged_in`` cookie is present in the jar after the
    POST (that cookie is the proof of authentication, set only by
    wp_signon on success) and the status is 200/302/303. A 200
    without the cookie is still a failure (wrong password / lab
    down). Stale ``wordpress_logged_in`` cookies from an earlier
    jar are dropped before the POST so only a fresh cookie counts.
    """
    _require_local(lab_url)
    base = lab_url.rstrip("/")
    os.makedirs(cookie_dir, exist_ok=True)
    jar_path = os.path.join(cookie_dir, "cookies-%s.txt" % username)
    opener, jar = _opener_no_redirect(jar_path)
    # 1. GET the login page first, like a browser: WordPress sets the
    # test cookie, which the jar then sends with the POST. Without it
    # WordPress answers 200 + the form instead of redirecting.
    try:
        _http(opener, base + "/wp-login.php", timeout=20)
    except Exception:
        pass
    # 2. Drop any stale logged-in cookies from an earlier jar, so the
    # check below only sees a cookie set by THIS login attempt.
    try:
        for cookie in list(jar):
            if cookie.name.startswith("wordpress_logged_in"):
                jar.clear(cookie.domain, cookie.path, cookie.name)
    except Exception:
        pass
    payload = urllib.parse.urlencode({
        "log": username,
        "pwd": password,
        "wp-submit": "Log In",
        "redirect_to": base + "/wp-admin/",
        "testcookie": "1",
    }).encode("utf-8")
    status, _body = _http(
        opener, base + "/wp-login.php", data=payload,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        timeout=20)
    # Save the jar whatever the result — useful for debugging.
    try:
        jar.save(jar_path, ignore_discard=True, ignore_expires=True)
    except Exception:
        pass
    # The logged-in cookie is the proof of authentication: WordPress
    # sets it only on successful sign-on. A 200 that carries it is a
    # success (WordPress re-displays the form when the test cookie
    # was missing); a 200 without it is a failure.
    logged_in = False
    if os.path.exists(jar_path):
        with open(jar_path, "r", errors="replace") as handle:
            logged_in = "wordpress_logged_in" in handle.read()
    if not logged_in or status not in (200, 302, 303):
        raise ValueError(
            "login failed for user %r (HTTP %s, cookie wordpress_logged_in "
            "%s found) — check username/password and lab" % (
                username, status, "already" if logged_in else "not"))
    return jar_path


def _rest_nonce(lab_url, jar_path):
    """Take REST nonce (X-WP-Nonce) for the logged-in admin.

    Primary source is core's admin-ajax rest-nonce action, which
    returns the nonce as plain text for any logged-in user. The old
    source, wpApiSettings in /wp-admin/index.php, is only present
    when the wp-api script is enqueued on that screen; on labs where
    it is not, every REST call died here (user/fixtures/factory),
    even with a perfectly valid admin cookie. wpApiSettings stays
    as fallback.
    """
    _require_local(lab_url)
    base = lab_url.rstrip("/")
    opener, _jar = _opener_with_jar(jar_path)
    status, body = _http(
        opener, base + "/wp-admin/admin-ajax.php?action=rest-nonce",
        timeout=20)
    nonce = (body or "").strip()
    if status == 200 and re.fullmatch(r"[A-Za-z0-9]{6,}", nonce):
        return nonce
    _status, body = _http(opener, base + "/wp-admin/index.php", timeout=20)
    match = re.search(
        r"wpApiSettings\s*=\s*\{[^}]*?\"nonce\"\s*:\s*\"([^\"]+)\"", body)
    if not match:
        match = re.search(r'"nonce"\s*:\s*"([A-Za-z0-9]+)"', body)
    if not match:
        raise ValueError(
            "cannot take REST nonce (admin-ajax rest-nonce HTTP %s, "
            "no wpApiSettings in /wp-admin/index.php) — whether "
            "cookie admin valid and user has access wp-admin?"
            % status)
    return match.group(1)


def _rest(lab_url, jar_path, method, path, payload=None):
    """One REST WP call with cookie + nonce. Return (status, json/dict)."""
    _require_local(lab_url)
    base = lab_url.rstrip("/")
    nonce = _rest_nonce(lab_url, jar_path)
    opener, _jar = _opener_with_jar(jar_path)
    headers = {"X-WP-Nonce": nonce, "Content-Type": "application/json"}
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(base + path, data=data, method=method)
    for key, value in headers.items():
        req.add_header(key, value)
    try:
        with opener.open(req, timeout=20) as resp:
            raw = resp.read().decode("utf-8", "replace")
            return resp.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        try:
            raw = exc.read().decode("utf-8", "replace")
            return exc.code, json.loads(raw) if raw else {}
        except Exception:
            return exc.code, {}
    except Exception:
        return 0, {}


def _cookie_jar_path(admin_cookies):
    """Accept cookie admin as path jar (str) or dict {role: path}."""
    if isinstance(admin_cookies, str):
        return admin_cookies
    if isinstance(admin_cookies, dict):
        for key in ("admin", "administrator"):
            if key in admin_cookies:
                return admin_cookies[key]
        if admin_cookies:
            return next(iter(admin_cookies.values()))
    raise ValueError(_t("admin_cookies_must_jar_or_dict", 'admin_cookies must path file jar or dict role->jar'))


def ensure_user(lab_url, admin_cookies, username, role, password):
    """Create a dummy user if it does not yet exist, reuse once already exists.

    Return {"username", "id", "created": bool}.
    """
    _require_local(lab_url)
    jar_path = _cookie_jar_path(admin_cookies)
    query = urllib.parse.urlencode({"search": username, "context": "edit"})
    status, users = _rest(lab_url, jar_path, "GET",
                          "/wp-json/wp/v2/users?" + query)
    if status == 200 and isinstance(users, list):
        for user in users:
            if user.get("slug") == username or user.get("name") == username:
                return {"username": username, "id": user["id"],
                        "created": False}
    status, created = _rest(lab_url, jar_path, "POST", "/wp-json/wp/v2/users", {
        "username": username,
        "email": "%s@lab.local" % username,
        "password": password,
        "roles": [role],
    })
    if status in (200, 201) and isinstance(created, dict) and "id" in created:
        return {"username": username, "id": created["id"], "created": True}
    raise ValueError(
        "failed to create user %r (role %s): HTTP %s %s" % (
            username, role, status, created))


def _find_post_by_marker(lab_url, jar_path, marker, post_type="posts"):
    """Search for a fixture via REST search. Return id or None."""
    query = urllib.parse.urlencode({"search": marker, "per_page": 10})
    status, items = _rest(lab_url, jar_path, "GET",
                          "/wp-json/wp/v2/%s?%s" % (post_type, query))
    if status == 200 and isinstance(items, list):
        for item in items:
            content = ""
            if isinstance(item.get("content"), dict):
                content = item["content"].get("rendered", "")
            title = ""
            if isinstance(item.get("title"), dict):
                title = item["title"].get("rendered", "")
            if marker in content or marker in title:
                return item["id"]
    return None


def ensure_fixtures(lab_url, admin_cookies):
    """Create (or reuse) a canary fixture. Return id each fixture.

    {"public_post": id, "private_post": id, "draft_post": id, "page": id,
     "created": {"public_post": bool, ...}}
    """
    _require_local(lab_url)
    jar_path = _cookie_jar_path(admin_cookies)
    specs = [
        ("public_post", "posts", CANARY_PUBLIC, "publish"),
        ("private_post", "posts", CANARY_PRIVATE, "private"),
        ("draft_post", "posts", CANARY_DRAFT, "draft"),
        ("page", "pages", "WP-AUDIT-CANARY-PAGE", "publish"),
    ]
    result = {}
    created = {}
    for key, post_type, marker, status_wanted in specs:
        found = _find_post_by_marker(lab_url, jar_path, marker, post_type)
        if found is not None:
            result[key] = found
            created[key] = False
            continue
        status, item = _rest(lab_url, jar_path, "POST",
                             "/wp-json/wp/v2/%s" % post_type, {
                                 "title": "wp-audit fixture %s" % marker,
                                 "content": "<p>%s — content dummy lab, "
                                            "not data original.</p>" % marker,
                                 "status": status_wanted,
                             })
        if status in (200, 201) and isinstance(item, dict) and "id" in item:
            result[key] = item["id"]
            created[key] = True
        else:
            raise ValueError(
                "failed to create fixture %s (%s): HTTP %s %s" % (
                    key, marker, status, item))
    result["created"] = created
    return result


def _admin_nonce_from_page(lab_url, jar_path, page_path, action):
    """Take _wpnonce for one action from page wp-admin.

    Search for a link `...action=<action>...&_wpnonce=<hex>` in the page HTML.
    """
    _require_local(lab_url)
    base = lab_url.rstrip("/")
    opener, _jar = _opener_with_jar(jar_path)
    _status, body = _http(opener, base + page_path, timeout=20)
    pattern = re.compile(
        r"action=" + re.escape(action) + r"[^\"' ]*?_wpnonce=([a-f0-9]{10,})")
    match = pattern.search(body)
    if match:
        return match.group(1)
    # Form nonce field, attribute order independent: core prints
    # id/name/value, but filters and other WP versions reorder them,
    # and the old name-then-value regex missed those pages entirely
    # ("nonce upload not found" on a healthy lab).
    for tag in re.finditer(r"<input[^>]*>", body or ""):
        text = tag.group(0)
        if 'name="_wpnonce"' in text or "name='_wpnonce'" in text:
            value = re.search(r"value=[\"']([a-f0-9]{10,})[\"']", text)
            if value:
                return value.group(1)
    # Localized plugin nonces: wp_localize_script data such as
    # {"createNonce":"abc123..."} (Forminator) or
    # {"nonce":"...","security":"..."}. Prefer a key that mentions
    # creating or the action itself; otherwise take the first
    # nonce-like value on the page.
    candidates = re.findall(
        r"[\"']([A-Za-z0-9_]*(?:[Nn]once|security)[A-Za-z0-9_]*)"
        r"[\"']\s*:\s*[\"']([a-f0-9]{10,})[\"']", body or "")
    if candidates:
        action_words = [w for w in re.split(r"[^a-z]+", action.lower())
                        if len(w) > 3]
        for key, value in candidates:
            lowered = key.lower()
            if "create" in lowered or any(
                    w in lowered for w in action_words):
                return value
        return candidates[0][1]
    return None


def _multipart_body(fields, file_field, filename, file_bytes):
    """Build a multipart/form-data body manually (stdlib just)."""
    boundary = "----wp-audit-boundary-7d3f9a1c"
    chunks = []
    for name, value in fields.items():
        chunks.append(("--%s\r\nContent-Disposition: form-data; "
                       "name=\"%s\"\r\n\r\n%s\r\n" % (boundary, name, value)
                       ).encode("utf-8"))
    chunks.append((
        "--%s\r\nContent-Disposition: form-data; name=\"%s\"; "
        "filename=\"%s\"\r\nContent-Type: application/zip\r\n\r\n"
        % (boundary, file_field, filename)).encode("utf-8"))
    chunks.append(file_bytes)
    chunks.append(("\r\n--%s--\r\n" % boundary).encode("utf-8"))
    return b"".join(chunks), "multipart/form-data; boundary=" + boundary


def _clean_text_excerpt(body, limit=300):
    """Readable excerpt of a WordPress admin answer for failure logs.

    Drops <style> and <script> blocks FIRST, then strips tags,
    decodes entities and truncates, so the real reason shows up in
    the log instead of a bare HTTP status. The <style> drop matters:
    a WordPress error page starts with a big CSS block, so the old
    version returned only CSS -- the 2026-12-07 AMP upload failed
    with HTTP 500 and the log showed nothing but
    "html { background: #f1f1f1; } ..." while the real error sat
    further down the page.
    """
    text = str(body or "")
    text = re.sub(r"<(style|script)[^>]*>.*?</\1>", " ", text,
                  flags=re.IGNORECASE | re.DOTALL)
    text = re.sub(r"<[^>]+>", " ", text)
    text = html.unescape(text)
    text = " ".join(text.split())
    if len(text) > limit:
        text = text[:limit].rstrip() + " ..."
    return text or "(empty response)"


def _install_plugin_via_rest(lab_url, jar_path, slug):
    """Autonomous install+activate via the WP REST plugins endpoint.

    Fallback when the wp-admin upload form path fails (missing upload
    nonce, blocked form). Core can install a wordpress.org plugin by
    slug and activate it in one call; when it is already on disk,
    activate the installed copy instead. Returns True only when the
    plugin reports status active afterwards.
    """
    try:
        status, item = _rest(lab_url, jar_path, "POST",
                             "/wp-json/wp/v2/plugins",
                             {"slug": slug, "status": "active"})
        if status in (200, 201) and isinstance(item, dict) \
                and item.get("status") == "active":
            return True
        # Already installed (or install refused): find and activate.
        status, items = _rest(lab_url, jar_path, "GET",
                              "/wp-json/wp/v2/plugins")
        if status == 200 and isinstance(items, list):
            for entry in items:
                plugin_file = str(entry.get("plugin") or "")
                if plugin_file.split("/")[0] != slug:
                    continue
                if entry.get("status") == "active":
                    return True
                status, item = _rest(
                    lab_url, jar_path, "PUT",
                    "/wp-json/wp/v2/plugins/" + plugin_file,
                    {"status": "active"})
                return bool(status == 200 and isinstance(item, dict)
                            and item.get("status") == "active")
    except Exception:
        return False
    return False


def install_plugin(lab_url, admin_cookies, zip_path):
    """Upload + activate a plugin from a local zip. Return True/False.

    Autonomous spec: when the upload-form path fails, fall back to
    the REST plugins endpoint. If every automatic path fails, return
    False with the reason recorded in LAST_MANUAL_STEPS (kept name
    for callers) and printed as a coverage gap -- never a manual
    tutorial for the user to perform.
    """
    global LAST_MANUAL_STEPS
    _require_local(lab_url)
    base = lab_url.rstrip("/")
    jar_path = _cookie_jar_path(admin_cookies)
    zip_name = os.path.basename(zip_path)
    slug = zip_name[:-4] if zip_name.endswith(".zip") else zip_name
    LAST_MANUAL_STEPS = ""

    def _fail(reason):
        global LAST_MANUAL_STEPS
        if _install_plugin_via_rest(lab_url, jar_path, slug):
            print("install_plugin: %s -- recovered via REST "
                  "plugins endpoint, plugin active." % reason)
            return True
        LAST_MANUAL_STEPS = reason
        print("install_plugin: %s -- autonomous install exhausted; "
              "dynamic probes for this plugin are skipped "
              "(coverage gap, no manual step)." % reason)
        return False
    try:
        with open(zip_path, "rb") as handle:
            zip_bytes = handle.read()
    except OSError as exc:
        print(_t("install_plugin_failed_cannot_read_s_s", 'install_plugin failed: cannot read %s (%s)') % (zip_path, exc))
        return _fail("cannot read zip")
    try:
        # 1. nonce upload from the upload FORM page. NOTE: do NOT fetch
        # update.php?action=upload-plugin here — that is the POST-only
        # submission endpoint; WordPress checks the nonce before it
        # renders anything, so a GET there can never carry a nonce (it
        # answers "Are you sure..." instead). The nonce lives on the
        # form page plugin-install.php?tab=upload.
        nonce = _admin_nonce_from_page(
            lab_url, jar_path, "/wp-admin/plugin-install.php?tab=upload",
            "upload-plugin")
        if not nonce:
            print(_t("install_plugin_failed_nonce_upload_missing", 'install_plugin failed: nonce upload not found.'))
            return _fail("upload-form path failed")
        # 2. POST multipart to update.php
        opener, _jar = _opener_with_jar(jar_path)
        body, content_type = _multipart_body(
            {"_wpnonce": nonce, "_wp_http_referer": "/wp-admin/update.php?action=upload-plugin"},
            "pluginzip", zip_name, zip_bytes)
        status, resp_body = _http(
            opener,
            base + "/wp-admin/update.php?action=upload-plugin&_wpnonce=" + nonce,
            data=body, headers={"Content-Type": content_type}, timeout=60)
        # Core prints either "Plugin installed successfully."
        # (process_success) or "Successfully installed the plugin ..."
        # (process_success_specific) — accept both wordings.
        _lower = resp_body.lower()
        if status != 200 or ("successfully installed" not in _lower
                             and "installed successfully" not in _lower):
            if "destination folder already exists" in _lower:
                # The plugin is already on disk (earlier run / manual
                # install): the upload is refused, but the plugin is
                # NOT missing. Continue to the activation step below
                # instead of failing the whole install.
                print(_t("install_plugin_folder_exists", 'install_plugin: plugin folder already exists in the lab -- continuing to activation.'))
            else:
                print(_t("install_plugin_failed_upload_http", 'install_plugin failed in step upload (HTTP %s).') % status)
                print("  upload response: %s"
                      % _clean_text_excerpt(resp_body))
                return _fail("upload step failed")
        # 3. find the installed plugin's main file + its activation
        # nonce in the plugins page. The activate nonce is PER-PLUGIN:
        # WordPress checks check_admin_referer('activate-plugin_' .
        # $plugin), so a nonce harvested from ANOTHER plugin's link
        # (Akismet, Hello Dolly, ...) dies with 403. Never take the
        # first "activate" nonce on the page — match the link for THIS
        # plugin's main file. The plugin= value is URL-encoded in real
        # WP HTML (plugin=slug%2Ffile.php), so match on the decoded
        # value.
        _status, plugins_body = _http(
            opener, base + "/wp-admin/plugins.php", timeout=20)
        # guess the main file: <slug>/<slug>.php first, if present in the page
        main_file = None
        for candidate in ("%s/%s.php" % (slug, slug), "%s/plugin.php" % slug):
            if candidate in plugins_body:
                main_file = candidate
                break
        if main_file is None:
            # fallback: the activation (or deactivation, when already
            # active) link whose plugin value decodes to <slug>/...
            for action in ("activate", "deactivate"):
                for match in re.finditer(
                        r"action=" + action + r"[^\"' ]*?plugin=([^&\"' ]+)",
                        plugins_body):
                    decoded = urllib.parse.unquote(match.group(1))
                    if decoded.startswith(slug + "/"):
                        main_file = decoded
                        break
                if main_file is not None:
                    break
        if main_file is None:
            print(_t("install_plugin_upload_ok_main_file_missing", 'install_plugin: upload OK but the main file %s was not found in plugins.php — main file not found.') % slug)
            return _fail("upload-form path failed")
        activate_nonce = None
        for match in re.finditer(
                r"action=activate[^\"' ]*?plugin=([^&\"' ]+)[^\"' ]*?_wpnonce=([a-f0-9]{10,})",
                plugins_body):
            if urllib.parse.unquote(match.group(1)) == main_file:
                activate_nonce = match.group(2)
                break
        if activate_nonce is None:
            # No activate link, but a deactivate link for the same file
            # means the plugin is already active — nothing to activate.
            for match in re.finditer(
                    r"action=deactivate[^\"' ]*?plugin=([^&\"' ]+)",
                    plugins_body):
                if urllib.parse.unquote(match.group(1)) == main_file:
                    return True
            print(_t("install_plugin_upload_ok_activation_nonce_missing", 'install_plugin: upload OK but the activation nonce was not found — activation nonce not found.'))
            return _fail("upload-form path failed")
        # 4. activation
        activate_url = (base + "/wp-admin/plugins.php?action=activate&plugin="
                        + urllib.parse.quote(main_file, safe="/")
                        + "&_wpnonce=" + activate_nonce)
        status, _body = _http(opener, activate_url, timeout=20)
        if status in (200, 302):
            return True
        print(_t("install_plugin_failed_activation_http", 'install_plugin failed in the activation step (HTTP %s).') % status)
        return _fail("cannot read zip")
    except Exception as exc:  # do not crash caller
        print(_t("install_plugin_failed_s", 'install_plugin failed: %s') % exc)
        return _fail("cannot read zip")


def admin_nonce_from_page(lab_url, jar_path, page_path, action):
    """Public wrapper for _admin_nonce_from_page (used by the factory).

    Harvest a ``_wpnonce`` for one admin action from a wp-admin page.
    Return the nonce string or None when the page carries no such nonce.
    """
    return _admin_nonce_from_page(lab_url, jar_path, page_path, action)


def _rest_raw(lab_url, jar_path, method, path, data_bytes, extra_headers=None):
    """One REST WP call with a raw (non-JSON) body + cookie + nonce.

    Used for endpoints that do not take JSON, e.g. media upload.
    Return (status, parsed_json_or_dict).
    """
    _require_local(lab_url)
    base = lab_url.rstrip("/")
    nonce = _rest_nonce(lab_url, jar_path)
    opener, _jar = _opener_with_jar(jar_path)
    headers = {"X-WP-Nonce": nonce}
    headers.update(extra_headers or {})
    req = urllib.request.Request(base + path, data=data_bytes, method=method)
    for key, value in headers.items():
        req.add_header(key, value)
    try:
        with opener.open(req, timeout=60) as resp:
            raw = resp.read().decode("utf-8", "replace")
            return resp.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        try:
            raw = exc.read().decode("utf-8", "replace")
            return exc.code, json.loads(raw) if raw else {}
        except Exception:
            return exc.code, {}
    except Exception:
        return 0, {}


def rest_upload_media(lab_url, jar_path, filename, file_bytes,
                      mime="image/png", title=None):
    """Upload one file to the media library via REST. Return (status, item).

    ``item`` is the parsed media object on success (it carries ``id`` and
    ``source_url``); on failure it is the parsed error body (often a dict
    with a ``code`` key). The caller decides what counts as success.
    """
    _require_local(lab_url)
    headers = {
        "Content-Type": mime,
        "Content-Disposition": (
            'attachment; filename="%s"' % filename.replace('"', "")),
    }
    status, item = _rest_raw(lab_url, jar_path, "POST", "/wp-json/wp/v2/media",
                             file_bytes, headers)
    if (status in (200, 201) and isinstance(item, dict)
            and "id" in item and title):
        # Set a canary title so the upload can be found again later.
        _rest(lab_url, jar_path, "POST",
              "/wp-json/wp/v2/media/%s" % item["id"], {"title": title})
    return status, item


def admin_ajax(lab_url, jar_path, action, fields=None, nonce=None,
               nonce_field="_ajax_nonce"):
    """One POST to /wp-admin/admin-ajax.php as the admin. Return (status, body).

    ``fields`` is a dict of form fields (values are converted to str).
    When ``nonce`` is given it is sent both as ``nonce_field`` (default
    ``_ajax_nonce``, what check_ajax_referer reads) and as ``_wpnonce``.
    The body is returned as text — AJAX handlers answer JSON, "0", "-1"
    or plain HTML depending on the plugin, so the caller parses it.
    """
    _require_local(lab_url)
    base = lab_url.rstrip("/")
    payload = {"action": action}
    for key, value in (fields or {}).items():
        payload[key] = value if isinstance(value, str) else str(value)
    if nonce:
        payload[nonce_field] = nonce
        payload["_wpnonce"] = nonce
        # Plugins read the nonce under different field names
        # (Forminator reads "nonce"); send the common aliases.
        payload.setdefault("nonce", nonce)
        payload.setdefault("security", nonce)
    data = urllib.parse.urlencode(payload).encode("utf-8")
    opener, _jar = _opener_with_jar(jar_path)
    return _http(opener, base + "/wp-admin/admin-ajax.php", data=data,
                 headers={"Content-Type":
                          "application/x-www-form-urlencoded"}, timeout=30)


if __name__ == "__main__":
    import sys
    url = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8080"
    print(json.dumps(lab_status(url), indent=2))
