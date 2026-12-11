"""compat.py — lab compatibility pre-check (v1.1).

Before any dynamic probing, compare what the target plugin/theme
requires against what the local lab actually runs, and AUTO-INSTALL
what is missing (lab-only, via wp-cli / the lab upload path), then
continue the audit.

Sources for the requirements (in priority order):
  1. The plugin readme (readme.txt / README.md) headers
     "Requires at least:", "Requires PHP:", "Requires Plugins:"
     — the shipped artifact wins over the directory listing.
  2. The wordpress.org metadata (fetch stage): "requires",
     "requires_php". The API does not return "Requires Plugins:",
     so plugin dependencies only come from the readme / composer
     data (see depgraph.py for the full graph).
  3. For themes, style.css carries the same "Requires at least:"
     / "Requires PHP:" headers.

Lab versions come from wp-cli when present ("wp core version",
"wp plugin list --format=json", "php -r"), with local-file
fallbacks (wp-includes/version.php, the wp-content/plugins
directory listing). Nothing here talks to the lab over HTTP and
nothing touches a live site: the localhost safety lock from
lab.py applies to every lab path, and the check NEVER aborts the
audit — a gap it cannot close is recorded as a coverage item and
the audit continues with what is available.

Never return a fake result: a version that cannot be determined
is reported as unknown ("could not be determined"), never as a
match. Every gap, every install, and every unresolved item is
recorded in the result dict under "coverage" so the audit's
coverage statement notes it (report.py reads data["compat"]).

Python 3.8+ stdlib only. The command runner and the installer are
injectable so tests can use fakes — no real install ever runs from
a unit test.
"""

import json
import os
import re
import subprocess
import tempfile
import urllib.request

from .lab import _require_local
from .lab import install_plugin as _lab_install_plugin

__all__ = [
    "parse_requirements",
    "parse_version",
    "version_satisfies",
    "default_runner",
    "get_lab_info",
    "install_plugin_dependency",
    "update_wordpress_core",
    "run_compat_check",
    "retry_plugin_installs",
    "format_compat_banner",
]

# Readme / style.css requirement headers.
_REQUIRES_WP_RE = re.compile(
    r"^\s*Requires at least:\s*([0-9][^\s]*)\s*$",
    re.IGNORECASE | re.MULTILINE)
_REQUIRES_PHP_RE = re.compile(
    r"^\s*Requires PHP:\s*([0-9][^\s]*)\s*$",
    re.IGNORECASE | re.MULTILINE)
_REQUIRES_PLUGINS_RE = re.compile(
    r"^\s*Requires Plugins:\s*(.+?)\s*$",
    re.IGNORECASE | re.MULTILINE)

# "$wp_version = '6.8.1';" in wp-includes/version.php.
_WP_VERSION_RE = re.compile(
    r"\$wp_version\s*=\s*['\"]([^'\"]+)['\"]")
# First "X.Y.Z" in "PHP 8.1.2-1ubuntu..." (php -v fallback).
_PHP_VERSION_RE = re.compile(r"(\d+\.\d+(?:\.\d+)?)")
# A version token, with an optional leading operator / "v".
_VERSION_TOKEN_RE = re.compile(r"^[^0-9]*([0-9][0-9.]*)")

_WPORG_PLUGIN_DOWNLOAD = (
    "https://downloads.wordpress.org/plugin/%s.latest-stable.zip")


def _default_wp_dir():
    """Default lab WordPress directory: $WP_DIR or $HOME/wordpress."""
    env_dir = os.environ.get("WP_DIR")
    if env_dir:
        return env_dir
    return os.path.join(os.path.expanduser("~"), "wordpress")


def _read_text_head(path, limit=65536):
    """First ``limit`` bytes of a text file, or "" when unreadable."""
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as handle:
            return handle.read(limit)
    except OSError:
        return ""


def _readme_text(root_dir):
    """Header text of the first readme / style.css found, or ""."""
    if not root_dir or not os.path.isdir(root_dir):
        return ""
    for name in ("readme.txt", "README.txt", "readme.md", "README.md",
                 "style.css"):
        text = _read_text_head(os.path.join(root_dir, name))
        if text:
            return text
    return ""


def parse_requirements(meta, root_dir=None):
    """Requirements of one target.

    ``meta`` is the fetch-stage metadata dict (wordpress.org fields
    "requires" / "requires_php"); ``root_dir`` is the extracted
    plugin/theme root (readme headers win over the metadata when
    both are present). Returns::

        {"requires_wp": str|None, "requires_php": str|None,
         "requires_plugins": [slug, ...],
         "sources": {"wp": "readme"|"meta"|None,
                     "php": "readme"|"meta"|None,
                     "plugins": "readme"|None}}

    Nothing is invented: a missing header stays None / [].
    """
    meta = meta or {}
    requires_wp = None
    requires_php = None
    source_wp = None
    source_php = None
    # Metadata first (always available for wordpress.org targets).
    if meta.get("requires"):
        requires_wp = str(meta["requires"]).strip() or None
        source_wp = "meta" if requires_wp else None
    if meta.get("requires_php"):
        requires_php = str(meta["requires_php"]).strip() or None
        source_php = "meta" if requires_php else None
    # Readme / style.css headers override the metadata.
    text = _readme_text(root_dir)
    if text:
        match = _REQUIRES_WP_RE.search(text)
        if match:
            requires_wp = match.group(1).strip()
            source_wp = "readme"
        match = _REQUIRES_PHP_RE.search(text)
        if match:
            requires_php = match.group(1).strip()
            source_php = "readme"
    requires_plugins = []
    plugins_source = None
    if text:
        match = _REQUIRES_PLUGINS_RE.search(text)
        if match:
            requires_plugins = [
                slug.strip().lower() for slug in
                match.group(1).split(",") if slug.strip()]
            plugins_source = "readme"
    return {
        "requires_wp": requires_wp,
        "requires_php": requires_php,
        "requires_plugins": requires_plugins,
        "sources": {"wp": source_wp, "php": source_php,
                    "plugins": plugins_source},
    }


def parse_version(text):
    """Version string -> tuple of ints, or None when unparseable.

    Accepts "6.5", "6.5.0", "v7.4", ">= 8.1", "8.1.2-1ubuntu2".
    Only the leading numeric dotted part is used.
    """
    if text is None:
        return None
    match = _VERSION_TOKEN_RE.match(str(text).strip())
    if not match:
        return None
    parts = []
    for piece in match.group(1).split("."):
        if not piece.isdigit():
            return None
        parts.append(int(piece))
    return tuple(parts) if parts else None


def _pad(version, length):
    """Pad a version tuple with trailing zeros to ``length``."""
    return tuple(list(version) + [0] * (length - len(version)))


def version_satisfies(have, required):
    """True if ``have`` >= ``required``, False if below, None if unknown.

    Either side unparseable / missing -> None (unknown, never a
    guessed match).
    """
    have_v = parse_version(have)
    required_v = parse_version(required)
    if have_v is None or required_v is None:
        return None
    width = max(len(have_v), len(required_v))
    return _pad(have_v, width) >= _pad(required_v, width)


def default_runner(argv, timeout=60):
    """Run a command; return (returncode, stdout, stderr).

    Missing binary -> (-1, "", "not found"). Never raises.

    WP-CLI refuses to run as root unless told otherwise, and the
    lab runs as root — so ``WP_CLI_ALLOW_ROOT=1`` is set for every
    child here. It only affects wp-cli; every other command
    ignores the variable.
    """
    env = dict(os.environ)
    env["WP_CLI_ALLOW_ROOT"] = "1"
    try:
        proc = subprocess.run(argv, capture_output=True, timeout=timeout,
                              env=env)
        return (proc.returncode,
                proc.stdout.decode("utf-8", "replace"),
                proc.stderr.decode("utf-8", "replace"))
    except FileNotFoundError:
        return -1, "", "command not found: %s" % (argv[0] if argv else "?")
    except Exception as exc:
        return -1, "", str(exc)


def _wp_cli_present(runner, wp_dir):
    """True when ``wp --version`` succeeds (wp-cli on PATH)."""
    rc, _out, _err = runner(["wp", "--version"], timeout=20)
    return rc == 0


def _read_wp_version_from_dir(wp_dir):
    """WordPress version from wp-includes/version.php, or None."""
    if not wp_dir:
        return None
    text = _read_text_head(
        os.path.join(wp_dir, "wp-includes", "version.php"), limit=8192)
    if not text:
        return None
    match = _WP_VERSION_RE.search(text)
    return match.group(1) if match else None


def _read_plugins_from_dir(wp_dir):
    """{slug: version|None} from the lab plugins dir, or None.

    None means the directory could not be listed at all (unknown,
    not "nothing installed"). A version is read from the plugin's
    main file header when it can be found, else None.
    """
    if not wp_dir:
        return None
    plugins_dir = os.path.join(wp_dir, "wp-content", "plugins")
    if not os.path.isdir(plugins_dir):
        return None
    try:
        names = os.listdir(plugins_dir)
    except OSError:
        return None
    plugins = {}
    for name in sorted(names):
        path = os.path.join(plugins_dir, name)
        if not os.path.isdir(path):
            continue
        slug = name.lower()
        version = None
        for candidate in (os.path.join(path, slug + ".php"),
                          os.path.join(path, "plugin.php")):
            head = _read_text_head(candidate, limit=8192)
            if not head:
                continue
            match = re.search(
                r"^\s*\*?\s*Version:\s*([0-9][^\s]*)\s*$",
                head, re.IGNORECASE | re.MULTILINE)
            if match:
                version = match.group(1).strip()
                break
        plugins[slug] = version
    return plugins


def get_lab_info(lab_url, wp_dir=None, runner=None):
    """What the lab runs: WP version, PHP version, installed plugins.

    ``runner`` is a ``(argv, timeout) -> (rc, out, err)`` callable
    (default: subprocess). Returns::

        {"wp_version": str|None, "php_version": str|None,
         "plugins": {slug: version|None} | None,
         "wp_cli": bool, "wp_dir": str,
         "errors": [str, ...]}

    A value that cannot be determined is None, with the reason in
    "errors" — never a guessed value. Raises ValueError when the
    lab URL is not localhost (the lab safety lock).
    """
    _require_local(lab_url)
    runner = runner or default_runner
    wp_dir = wp_dir or _default_wp_dir()
    errors = []
    wp_cli = _wp_cli_present(runner, wp_dir)
    wp_version = None
    php_version = None
    plugins = None
    if wp_cli:
        rc, out, _err = runner(
            ["wp", "core", "version", "--path=%s" % wp_dir], timeout=30)
        if rc == 0 and out.strip():
            wp_version = out.strip().split()[0]
        else:
            errors.append("wp-cli could not report the core version")
        rc, out, _err = runner(
            ["wp", "plugin", "list", "--path=%s" % wp_dir,
             "--format=json"], timeout=60)
        if rc == 0:
            try:
                listed = json.loads(out)
                plugins = {}
                for entry in listed if isinstance(listed, list) else []:
                    if isinstance(entry, dict) and entry.get("name"):
                        plugins[str(entry["name"]).lower()] = (
                            entry.get("version") or None)
            except ValueError:
                errors.append("wp-cli plugin list was not JSON")
                plugins = None
        else:
            errors.append("wp-cli could not list plugins")
        rc, out, _err = runner(
            ["php", "-r", "echo PHP_VERSION;"], timeout=20)
        if rc == 0 and out.strip():
            php_version = out.strip().split()[0]
        else:
            rc, out, _err = runner(["php", "-v"], timeout=20)
            if rc == 0:
                match = _PHP_VERSION_RE.search(out)
                php_version = match.group(1) if match else None
            if not php_version:
                errors.append("PHP version could not be determined")
    if wp_version is None:
        wp_version = _read_wp_version_from_dir(wp_dir)
        if wp_version is None:
            errors.append("WordPress version could not be read from "
                          "%s" % os.path.join(wp_dir, "wp-includes",
                                              "version.php"))
    if php_version is None and not wp_cli:
        rc, out, _err = runner(
            ["php", "-r", "echo PHP_VERSION;"], timeout=20)
        if rc == 0 and out.strip():
            php_version = out.strip().split()[0]
        else:
            rc, out, _err = runner(["php", "-v"], timeout=20)
            if rc == 0:
                match = _PHP_VERSION_RE.search(out)
                php_version = match.group(1) if match else None
        if php_version is None:
            errors.append("PHP version could not be determined")
    if plugins is None:
        plugins = _read_plugins_from_dir(wp_dir)
        if plugins is None:
            errors.append("installed plugins could not be listed from "
                          "%s" % os.path.join(wp_dir, "wp-content",
                                              "plugins"))
    return {
        "wp_version": wp_version,
        "php_version": php_version,
        "plugins": plugins,
        "wp_cli": wp_cli,
        "wp_dir": wp_dir,
        "errors": errors,
    }


def _download_plugin_zip(slug, downloader=None):
    """Download a plugin zip from wordpress.org; return the path or None.

    ``downloader`` is an injectable ``(slug) -> path|None`` for tests.
    The default downloads the latest-stable zip into a temp dir.
    """
    if downloader is not None:
        try:
            return downloader(slug)
        except Exception:
            return None
    url = _WPORG_PLUGIN_DOWNLOAD % slug
    try:
        tmp_dir = tempfile.mkdtemp(prefix="wp-audit-compat-")
        zip_path = os.path.join(tmp_dir, slug + ".zip")
        req = urllib.request.Request(
            url, headers={"User-Agent": "wp-audit/0.1 (lab-only)"})
        with urllib.request.urlopen(req, timeout=60) as resp:
            data = resp.read()
        if len(data) < 1024:
            return None
        with open(zip_path, "wb") as handle:
            handle.write(data)
        return zip_path
    except Exception:
        return None


def install_plugin_dependency(slug, lab_url, wp_dir=None,
                              admin_cookies=None, runner=None,
                              downloader=None):
    """Auto-install one plugin dependency into the lab (lab-only).

    Order: (1) wp-cli ``wp plugin install <slug> --activate``;
    (2) download the wordpress.org zip and install it through the
    lab's wp-admin upload path (needs ``admin_cookies`` — the admin
    cookie jar from the lab login). Returns::

        {"ok": bool, "method": "wp-cli"|"wp-admin upload"|"none",
         "detail": str}

    Never raises; a failure reports the reason so the caller can
    record it as an unresolved gap.
    """
    _require_local(lab_url)
    runner = runner or default_runner
    wp_dir = wp_dir or _default_wp_dir()
    slug = (slug or "").strip().lower()
    if not slug:
        return {"ok": False, "method": "none",
                "detail": "empty plugin slug"}
    if _wp_cli_present(runner, wp_dir):
        rc, out, err = runner(
            ["wp", "plugin", "install", slug, "--activate",
             "--path=%s" % wp_dir], timeout=300)
        if rc == 0:
            return {"ok": True, "method": "wp-cli",
                    "detail": "installed and activated via wp-cli"}
        return {"ok": False, "method": "wp-cli",
                "detail": "wp-cli install failed (exit %s): %s"
                          % (rc, (err or out or "").strip()[:200])}
    if not admin_cookies:
        return {"ok": False, "method": "none",
                "detail": "wp-cli is not available and no admin session "
                          "was given for the wp-admin upload path"}
    zip_path = _download_plugin_zip(slug, downloader=downloader)
    if not zip_path or not os.path.isfile(zip_path):
        return {"ok": False, "method": "none",
                "detail": "could not download %s from wordpress.org"
                          % slug}
    try:
        ok = _lab_install_plugin(lab_url, admin_cookies, zip_path)
    except Exception as exc:
        ok = False
        detail = "wp-admin upload raised: %s" % exc
    else:
        detail = ("installed and activated via wp-admin upload"
                  if ok else
                  "wp-admin upload failed — see the manual steps in "
                  "the lab log")
    finally:
        try:
            tmp_dir = os.path.dirname(os.path.abspath(zip_path))
            if os.path.basename(tmp_dir).startswith("wp-audit-compat-"):
                import shutil
                shutil.rmtree(tmp_dir, ignore_errors=True)
        except Exception:
            pass
    return {"ok": bool(ok),
            "method": "wp-admin upload" if ok else "none",
            "detail": detail}


def update_wordpress_core(lab_url, wp_dir=None, runner=None):
    """Auto-update the lab WordPress core via wp-cli (lab-only).

    Only possible when wp-cli is present; returns::

        {"ok": bool, "method": "wp-cli"|"none", "detail": str}

    Never raises. PHP itself is NOT auto-installed — that is a
    system package, outside what wp-cli can do.
    """
    _require_local(lab_url)
    runner = runner or default_runner
    wp_dir = wp_dir or _default_wp_dir()
    if not _wp_cli_present(runner, wp_dir):
        return {"ok": False, "method": "none",
                "detail": "wp-cli is not available — the core cannot "
                          "be auto-updated"}
    rc, out, err = runner(
        ["wp", "core", "update", "--path=%s" % wp_dir], timeout=600)
    if rc == 0:
        return {"ok": True, "method": "wp-cli",
                "detail": "core updated via wp-cli: %s"
                          % (out or "").strip().splitlines()[:1]}
    return {"ok": False, "method": "wp-cli",
            "detail": "wp-cli core update failed (exit %s): %s"
                      % (rc, (err or out or "").strip()[:200])}


def run_compat_check(meta, root_dir, lab_url, wp_dir=None,
                     admin_cookies=None, runner=None, installer=None,
                     core_updater=None, install=True):
    """Full compatibility pre-check for one audit target.

    Parses the target's requirements, compares them with the lab,
    auto-installs what is missing (when ``install`` is True), and
    records everything — gaps, installs, and what could NOT be
    installed — in the result dict. NEVER raises and NEVER aborts
    the audit: any failure is recorded and the audit continues.

    ``installer`` is an injectable ``(slug) -> {"ok","method",
    "detail"}`` (default: install_plugin_dependency);
    ``core_updater`` is an injectable ``() -> {"ok","method",
    "detail"}`` (default: update_wordpress_core). Returns::

        {"slug": str, "checked": bool, "skipped": bool,
         "requirements": {...}, "lab": {...},
         "gaps": [{"kind", "what", "required", "have",
                   "status", "detail"}, ...],
         "installed": [{"kind", "what", "method", "detail"}, ...],
         "unresolved": [{"kind", "what", "required", "have",
                         "reason"}, ...],
         "coverage": [{"item", "reason"}, ...]}
    """
    slug = (meta or {}).get("slug") or ""
    result = {
        "slug": slug,
        "checked": False,
        "skipped": False,
        "requirements": {"requires_wp": None, "requires_php": None,
                         "requires_plugins": [], "sources": {}},
        "lab": {"wp_version": None, "php_version": None,
                "plugins": None, "wp_cli": False, "wp_dir": None,
                "errors": []},
        "gaps": [],
        "installed": [],
        "unresolved": [],
        "coverage": [],
    }
    if not install:
        # Static-only run: compare and record below, but do not install.
        pass
    try:
        requirements = parse_requirements(meta, root_dir)
    except Exception as exc:
        result["coverage"].append({
            "item": "Compatibility pre-check could not read the "
                    "target requirements (%s)" % exc,
            "reason": "requirements were not verified; the audit "
                      "continued without the check"})
        return result
    result["requirements"] = requirements
    try:
        lab_info = get_lab_info(lab_url, wp_dir=wp_dir, runner=runner)
    except ValueError as exc:
        # Localhost safety lock (or bad lab URL): record, continue.
        result["coverage"].append({
            "item": "Compatibility pre-check could not run: %s" % exc,
            "reason": "requirements were not verified against the "
                      "lab; the audit continued without the check"})
        return result
    except Exception as exc:
        result["coverage"].append({
            "item": "Compatibility pre-check failed (%s)" % exc,
            "reason": "requirements were not verified against the "
                      "lab; the audit continued without the check"})
        return result
    result["lab"] = lab_info
    result["checked"] = True
    target = slug or "target"
    installer = installer or (lambda dep_slug: install_plugin_dependency(
        dep_slug, lab_url, wp_dir=wp_dir, admin_cookies=admin_cookies,
        runner=runner))
    core_updater = core_updater or (lambda: update_wordpress_core(
        lab_url, wp_dir=wp_dir, runner=runner))

    def _gap(kind, what, required, have, status, detail):
        entry = {"kind": kind, "what": what, "required": required,
                 "have": have, "status": status, "detail": detail}
        result["gaps"].append(entry)
        return entry

    # --- WordPress floor ("Requires at least:") ---
    required_wp = requirements.get("requires_wp")
    if required_wp:
        verdict = version_satisfies(lab_info.get("wp_version"),
                                    required_wp)
        if verdict is False:
            have = lab_info.get("wp_version")
            wp_unresolved = None
            if install:
                update = core_updater()
                if update.get("ok"):
                    # Re-read the lab version to confirm the update.
                    try:
                        fresh = get_lab_info(lab_url, wp_dir=wp_dir,
                                             runner=runner)
                        result["lab"] = fresh
                        have = fresh.get("wp_version")
                    except Exception:
                        have = None
                    if version_satisfies(have, required_wp):
                        result["installed"].append({
                            "kind": "wordpress",
                            "what": "WordPress core",
                            "method": update.get("method"),
                            "detail": "updated to %s (required >= %s)"
                                      % (have or "unknown", required_wp)})
                        _gap("wordpress", "WordPress core", required_wp,
                             lab_info.get("wp_version"), "installed",
                             "auto-updated via %s"
                             % (update.get("method") or "wp-cli"))
                        result["coverage"].append({
                            "item": "Lab WordPress was below the "
                                    "required version (%s < %s) — "
                                    "auto-updated to %s before probing"
                                    % (lab_info.get("wp_version") or
                                       "unknown", required_wp,
                                       have or "unknown"),
                            "reason": "required by %s ('Requires at "
                                      "least: %s'); the audit ran "
                                      "against the updated core"
                                      % (target, required_wp)})
                    else:
                        wp_unresolved = {
                            "kind": "wordpress", "what": "WordPress core",
                            "required": required_wp, "have": have,
                            "reason": "core update ran but the lab "
                                      "still reports %s"
                                      % (have or "unknown")}
                        _gap("wordpress", "WordPress core", required_wp,
                             have, "unresolved",
                             "core update did not reach the required "
                             "version")
                else:
                    wp_unresolved = {
                        "kind": "wordpress", "what": "WordPress core",
                        "required": required_wp, "have": have,
                        "reason": update.get("detail") or
                                  "core update failed"}
                    _gap("wordpress", "WordPress core", required_wp,
                         have, "unresolved",
                         update.get("detail") or "core update failed")
            else:
                wp_unresolved = {
                    "kind": "wordpress", "what": "WordPress core",
                    "required": required_wp, "have": have,
                    "reason": "static-only run — the core was not "
                              "auto-updated"}
                _gap("wordpress", "WordPress core", required_wp, have,
                     "unresolved", "static-only run, no auto-update")
            if wp_unresolved is not None:
                result["unresolved"].append(wp_unresolved)
                result["coverage"].append({
                    "item": "Lab WordPress %s is below the required "
                            "version %s"
                            % (wp_unresolved.get("have") or "unknown",
                               required_wp),
                    "reason": "required by %s ('Requires at least: "
                              "%s'); %s — behavior may differ from a "
                              "supported install"
                              % (target, required_wp,
                                 wp_unresolved.get("reason") or
                                 "could not be updated")})
        elif verdict is None:
            result["coverage"].append({
                "item": "Lab WordPress version could not be "
                        "determined",
                "reason": "requirement 'Requires at least: %s' could "
                          "not be checked — treated as unknown, not "
                          "as a match" % required_wp})

    # --- PHP floor ("Requires PHP:") ---
    required_php = requirements.get("requires_php")
    if required_php:
        verdict = version_satisfies(lab_info.get("php_version"),
                                    required_php)
        if verdict is False:
            have = lab_info.get("php_version")
            result["unresolved"].append({
                "kind": "php", "what": "PHP", "required": required_php,
                "have": have,
                "reason": "PHP cannot be auto-installed by wp-audit — "
                          "it is a system package"})
            _gap("php", "PHP", required_php, have, "unresolved",
                 "PHP cannot be auto-installed")
            result["coverage"].append({
                "item": "Lab PHP %s is below the required version %s"
                        % (have or "unknown", required_php),
                "reason": "required by %s ('Requires PHP: %s'); PHP "
                          "cannot be auto-installed — upgrade PHP in "
                          "the lab and re-run; behavior may differ "
                          "from a supported install"
                          % (target, required_php)})
        elif verdict is None:
            result["coverage"].append({
                "item": "Lab PHP version could not be determined",
                "reason": "requirement 'Requires PHP: %s' could not "
                          "be checked — treated as unknown, not as a "
                          "match" % required_php})

    # --- Plugin dependencies ("Requires Plugins:") ---
    installed_plugins = lab_info.get("plugins")
    for dep in requirements.get("requires_plugins") or []:
        if installed_plugins is None:
            result["unresolved"].append({
                "kind": "plugin", "what": dep, "required": "installed",
                "have": None,
                "reason": "the lab plugin list could not be read, so "
                          "it is unknown whether %s is installed" % dep})
            _gap("plugin", dep, "installed", None, "unresolved",
                 "lab plugin list unknown")
            result["coverage"].append({
                "item": "Dependency '%s' status unknown — the lab "
                        "plugin list could not be read" % dep,
                "reason": "required by %s ('Requires Plugins:'); "
                          "code paths guarded by this dependency may "
                          "not have been tested as the author intended"
                          % target})
            continue
        if dep in installed_plugins:
            continue
        if not install:
            result["unresolved"].append({
                "kind": "plugin", "what": dep, "required": "installed",
                "have": None,
                "reason": "static-only run — the dependency was not "
                          "auto-installed"})
            _gap("plugin", dep, "installed", None, "unresolved",
                 "static-only run, no auto-install")
            result["coverage"].append({
                "item": "Dependency '%s' is not installed in the lab "
                        "(static-only run — not auto-installed)" % dep,
                "reason": "required by %s ('Requires Plugins:'); "
                          "code paths guarded by this dependency were "
                          "not tested as the author intended"
                          % target})
            continue
        try:
            outcome = installer(dep)
        except Exception as exc:
            outcome = {"ok": False, "method": "none",
                       "detail": "installer raised: %s" % exc}
        if outcome.get("ok"):
            result["installed"].append({
                "kind": "plugin", "what": dep,
                "method": outcome.get("method") or "unknown",
                "detail": outcome.get("detail") or ""})
            _gap("plugin", dep, "installed", None, "installed",
                 "auto-installed via %s"
                 % (outcome.get("method") or "unknown"))
            result["coverage"].append({
                "item": "Dependency '%s' was missing — auto-installed "
                        "and activated via %s before probing"
                        % (dep, outcome.get("method") or "unknown"),
                "reason": "required by %s ('Requires Plugins:'); "
                          "installed so guarded code paths run as the "
                          "author intended" % target})
        else:
            reason = outcome.get("detail") or "install failed"
            result["unresolved"].append({
                "kind": "plugin", "what": dep, "required": "installed",
                "have": None, "reason": reason})
            _gap("plugin", dep, "installed", None, "unresolved", reason)
            result["coverage"].append({
                "item": "Dependency '%s' is not installed in the lab "
                        "and could not be auto-installed (%s)"
                        % (dep, reason),
                "reason": "required by %s ('Requires Plugins:'); "
                          "code paths guarded by this dependency were "
                          "not tested as the author intended — install "
                          "it in the lab and re-run for full coverage"
                          % target})
    return result


def retry_plugin_installs(compat_data, lab_url, admin_cookies,
                          wp_dir=None, runner=None, installer=None):
    """Retry unresolved plugin dependencies with an admin session.

    Used after the lab admin login (Stage 2): dependencies the
    pre-check could not install without wp-cli get a second attempt
    through the wp-admin upload path. Mutates ``compat_data`` in
    place (moves entries from "unresolved" to "installed", updates
    "gaps" and "coverage") and returns it. Never raises.
    """
    if not isinstance(compat_data, dict):
        return compat_data
    unresolved = compat_data.get("unresolved") or []
    pending = [entry for entry in unresolved
               if entry.get("kind") == "plugin"]
    if not pending:
        return compat_data
    target = compat_data.get("slug") or "target"
    installer = installer or (lambda dep_slug: install_plugin_dependency(
        dep_slug, lab_url, wp_dir=wp_dir, admin_cookies=admin_cookies,
        runner=runner))
    remaining = []
    for entry in unresolved:
        if entry.get("kind") != "plugin":
            remaining.append(entry)
            continue
        dep = entry.get("what")
        try:
            outcome = installer(dep)
        except Exception as exc:
            outcome = {"ok": False, "method": "none",
                       "detail": "installer raised: %s" % exc}
        if outcome.get("ok"):
            compat_data.setdefault("installed", []).append({
                "kind": "plugin", "what": dep,
                "method": outcome.get("method") or "unknown",
                "detail": outcome.get("detail") or ""})
            for gap in compat_data.get("gaps") or []:
                if gap.get("kind") == "plugin" \
                        and gap.get("what") == dep:
                    gap["status"] = "installed"
                    gap["detail"] = ("auto-installed via %s (retry "
                                     "with admin session)"
                                     % (outcome.get("method")
                                        or "unknown"))
            coverage = compat_data.setdefault("coverage", [])
            coverage[:] = [
                item for item in coverage
                if not (isinstance(item, dict)
                        and dep in (item.get("item") or "")
                        and "could not be auto-installed" in
                        (item.get("item") or ""))]
            coverage.append({
                "item": "Dependency '%s' was missing — auto-installed "
                        "and activated via %s before probing"
                        % (dep, outcome.get("method") or "unknown"),
                "reason": "required by %s ('Requires Plugins:'); "
                          "installed so guarded code paths run as the "
                          "author intended" % target})
        else:
            entry["reason"] = outcome.get("detail") or entry.get("reason")
            remaining.append(entry)
    compat_data["unresolved"] = remaining
    return compat_data


def format_compat_banner(result):
    """Console lines for a compat result (empty when nothing to say)."""
    result = result or {}
    lines = []
    if not result.get("checked"):
        lines.append("Compat pre-check: could not run — requirements "
                     "were not verified against the lab; audit "
                     "continues.")
        return lines
    lab = result.get("lab") or {}
    lines.append(
        "Compat pre-check: lab WordPress %s, PHP %s%s."
        % (lab.get("wp_version") or "unknown",
           lab.get("php_version") or "unknown",
           "" if lab.get("wp_cli") else " (wp-cli not available)"))
    requirements = result.get("requirements") or {}
    if requirements.get("requires_wp"):
        lines.append("  Requires WordPress >= %s (lab: %s)."
                     % (requirements["requires_wp"],
                        lab.get("wp_version") or "unknown"))
    if requirements.get("requires_php"):
        lines.append("  Requires PHP >= %s (lab: %s)."
                     % (requirements["requires_php"],
                        lab.get("php_version") or "unknown"))
    if requirements.get("requires_plugins"):
        lines.append("  Requires plugins: %s."
                     % ", ".join(requirements["requires_plugins"]))
    for entry in result.get("installed") or []:
        lines.append("  Installed missing %s '%s' via %s — audit "
                     "continues."
                     % (entry.get("kind"), entry.get("what"),
                        entry.get("method") or "unknown"))
    for entry in result.get("unresolved") or []:
        lines.append("  WARNING: %s '%s' could not be resolved "
                     "(required %s, lab has %s): %s — audit continues "
                     "with what is available; see the coverage "
                     "statement."
                     % (entry.get("kind"), entry.get("what"),
                        entry.get("required") or "?",
                        entry.get("have") or "unknown",
                        entry.get("reason") or "no reason recorded"))
    # Unknown lab versions land in coverage, not gaps/unresolved.
    # They must never read as satisfied: unknown is not a match.
    unknown = [entry for entry in (result.get("coverage") or [])
               if isinstance(entry, dict)
               and "could not be determined" in
               str(entry.get("item") or "")]
    for entry in unknown:
        lines.append("  WARNING: %s — requirement not verified "
                     "(unknown is not a match); see the coverage "
                     "statement." % entry.get("item"))
    if not result.get("gaps") and not result.get("unresolved") \
            and not unknown:
        lines.append("  All declared requirements satisfied — lab "
                     "WordPress/PHP are new enough (no lab upgrade needed; "
                     "this is about the lab, not the plugin install).")
    return lines
