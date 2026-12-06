"""wp-audit — check the lab WordPress version vs the newest (P2, REAL implementation).

The audit lab must run WordPress that is not far behind the newest
stable release: findings on an old lab WP may already be fixed in
core (false positive), or conversely the lab behavior may no longer
represent a real install.

The ``check_lab_wp(lab_url)`` function is REAL (not a stub):
1. Get the lab version from <meta name="generator" content="WordPress
   X.Y.Z"> on the lab front page (the most reliable way without
   logging in — the /wp-json/ endpoint does not return the core
   version number).
2. Get the newest stable version from the wordpress.org core version
   check API (https://api.wordpress.org/core/version-check/1.7/).
3. Compare; return a dict + a list of warnings when the lab is
   behind (behind by a minor = warning, behind by a major = strong
   warning — the audit may still run, but note it in the report).

When the lab is down / unreachable / the version cannot be read, this
function returns clean warnings (lab_reachable=False), NOT a crash —
the caller (cli.py) decides whether to continue or stop.
It only uses public HTTP GET + GET to the local lab; it never logs in
or writes anything to the lab.

Core checksum verification (verify_core_checksums, `wp-audit wpcore
verify`, pre-audit check in the audit flow):

- Fetches the official MD5 checksum list for the lab's WordPress
  version from the wordpress.org core checksums API
  (https://api.wordpress.org/core/checksums/1.0/?version=X&locale=Y —
  the same endpoint WordPress core itself uses), hashes the lab's
  core files locally, and reports modified files, missing files and
  extra files in the core directories (wp-admin, wp-includes).
- Only the version + locale are sent to wordpress.org. No file
  contents ever leave the lab.
- The official API publishes MD5 hashes only. MD5 is not
  collision-resistant, so this check detects accidental edits and
  ordinary tampering — it is a tamper signal, not a forensic
  guarantee. WordPress core itself carries the same caveat.
- If the checksum list cannot be fetched, the result is "unknown"
  with the error recorded — it NEVER claims the core is clean.
- WARN-VS-BLOCK DECISION (deliberate, documented): the pre-audit
  check WARNS, it never blocks the audit. Reasons: (1) the lab is
  the operator's own machine — modified core files are often
  deliberate (a local debug patch, a core fix being tested); blocking
  would halt legitimate audits. (2) Static analysis (Stage 1) never
  touches the lab, so a tampered core cannot affect it. (3) Dynamic
  probes run against the operator's own dummy-data lab only, so a
  tampered core cannot leak or harm anything outside the lab — it can
  only make dynamic results less representative, which the loud
  warning plus the core-check.json record in the audit folder covers.
  (4) Blocking on an unreachable checksums endpoint would make
  offline audits impossible; the check must degrade to "unknown",
  never to a block. The check is NEVER silent: a mismatch or an
  unverifiable core always prints a loud banner and is recorded in
  the audit report warnings. --skip-core-check turns it off.
"""

import hashlib
import json
import os
import re
import urllib.request

try:
    from . import i18n as _i18n
except ImportError:
    _i18n = None


def _t(key, default):
    """Localised user-facing string; English `default` when i18n is absent."""
    if _i18n is not None:
        try:
            if key in _i18n.STRINGS:
                return _i18n.t(key)
        except Exception:
            pass
    return default


try:  # used as a package
    from .utils import http_get
except ImportError:  # used as a standalone module
    from utils import http_get

__all__ = ["check_lab_wp", "cmd_wpcore", "cmd_wpcore_verify",
           "verify_core_checksums", "pre_audit_core_check",
           "format_core_check_banner"]

# wordpress.org core version-check API (public, no key).
WP_CORE_VERSION_CHECK_URL = \
    "https://api.wordpress.org/core/version-check/1.7/"

# The <meta name="generator" content="WordPress 7.1.5"> pattern in front-page HTML.
_GENERATOR_RE = re.compile(
    r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']WordPress\s+'
    r'([\d.]+)["\']', re.IGNORECASE)
_GENERATOR_RE_ALT = re.compile(
    r'<meta[^>]+content=["\']WordPress\s+([\d.]+)["\'][^>]+name=["\']'
    r'generator["\']', re.IGNORECASE)


def _version_tuple(version):
    """Turn '7.1.5' into (7, 1, 5) for comparison; None on failure."""
    if not version:
        return None
    try:
        return tuple(int(x) for x in str(version).strip().split("."))
    except ValueError:
        return None


def _fetch_latest_wp_version():
    """Newest stable WP version from wordpress.org; None on failure."""
    status, body = http_get(WP_CORE_VERSION_CHECK_URL, timeout=20)
    if status != 200:
        return None, "wordpress.org version-check: HTTP %s" % status
    try:
        data = json.loads(body)
    except ValueError:
        return None, "wordpress.org version-check: response is not JSON"
    offers = data.get("offers") or []
    for offer in offers:
        if isinstance(offer, dict) and offer.get("response") == "upgrade":
            version = offer.get("current") or offer.get("version")
            if version:
                return version, None
    # Fallback: offer whatever "latest" is available.
    if offers and isinstance(offers[0], dict):
        version = offers[0].get("current") or offers[0].get("version")
        if version:
            return version, None
    return None, "wordpress.org version-check: no upgrade offer"


def _fetch_lab_version(lab_url):
    """Lab WP version from the front-page meta generator; None on failure."""
    url = lab_url.rstrip("/") + "/"
    status, body = http_get(url, timeout=10)
    if status == 0:
        return None, "lab unreachable (%s)" % body
    if status != 200:
        return None, "lab returned HTTP %s" % status
    for pattern in (_GENERATOR_RE, _GENERATOR_RE_ALT):
        match = pattern.search(body)
        if match:
            return match.group(1), None
    # The generator can be disabled (security hardening) — try /wp-json/
    # as proof WP is running, even though the version cannot be read.
    status_json, body_json = http_get(lab_url.rstrip("/") + "/wp-json/",
                                      timeout=10)
    if status_json == 200 and "namespaces" in body_json:
        return None, ("lab is running (WP detected via /wp-json/), but "
                      "the meta generator is disabled — version cannot be "
                      "read without logging in")
    return None, ("an HTTP server is running at %s but it is NOT "
                  "WordPress (no meta generator, /wp-json/ does not "
                  "respond as WP) — lab is not running yet" % lab_url)


def check_lab_wp(lab_url):
    """Check the lab WP version vs the newest; return a dict (never raises).

    Dict: {"lab_url", "lab_reachable": bool, "lab_version": str|None,
    "latest_version": str|None, "up_to_date": bool|None,
    "behind_by": str|None ("patch"/"minor"/"major"/None),
    "warnings": [str, ...]}.
    """
    lab_url = (lab_url or "").rstrip("/")
    result = {"lab_url": lab_url, "lab_reachable": False,
              "lab_version": None, "latest_version": None,
              "up_to_date": None, "behind_by": None, "warnings": []}

    # The newest version is fetched first so the result stays useful
    # even when the lab is down (lab_reachable=False but latest_version
    # is filled in).
    latest, latest_error = _fetch_latest_wp_version()
    if latest is not None:
        result["latest_version"] = latest
    else:
        result["warnings"].append(
            "Newest WP version could not be confirmed: %s. Version "
            "comparison skipped — the lab can still be used." % latest_error)

    lab_version, lab_error = _fetch_lab_version(lab_url)
    if lab_error and lab_version is None:
        # Tell "lab is down" apart from "lab runs but version unreadable".
        if ("unreachable" in lab_error or "HTTP" in lab_error
                or "NOT WordPress" in lab_error):
            result["warnings"].append(
                "Lab WordPress unreachable / not running at %s: %s. "
                "Start the lab first (`wp-audit lab up`) before a "
                "dynamic audit." % (lab_url, lab_error))
            return result
        result["lab_reachable"] = True
        result["warnings"].append(lab_error)
    else:
        result["lab_reachable"] = True
        result["lab_version"] = lab_version

    if result["latest_version"] is None:
        return result  # warning about the newest version already recorded above

    if result["lab_version"] is None:
        return result  # a warning about the unreadable version already exists

    lab_t = _version_tuple(result["lab_version"])
    latest_t = _version_tuple(latest)
    if lab_t is None or latest_t is None:
        result["warnings"].append(
            "Versions cannot be compared (lab %s vs newest %s)."
            % (result["lab_version"], latest))
        return result
    # Equalise tuple lengths (7.1 vs 7.1.0).
    length = max(len(lab_t), len(latest_t))
    lab_t = lab_t + (0,) * (length - len(lab_t))
    latest_t = latest_t + (0,) * (length - len(latest_t))
    if lab_t >= latest_t:
        result["up_to_date"] = True
        return result
    result["up_to_date"] = False
    if lab_t[0] < latest_t[0]:
        behind = "major"
    elif len(lab_t) > 1 and lab_t[1] < latest_t[1]:
        behind = "minor"
    else:
        behind = "patch"
    result["behind_by"] = behind
    if behind == "major":
        result["warnings"].append(
            "STRONG WARNING: lab WP %s is behind by a MAJOR version "
            "from the newest %s — dynamic audit results may not "
            "represent a real install. Update the lab before an "
            "important audit."
            % (result["lab_version"], latest))
    elif behind == "minor":
        result["warnings"].append(
            "Lab WP %s is behind by a minor version from the newest "
            "%s — consider updating the lab before an audit."
            % (result["lab_version"], latest))
    else:
        result["warnings"].append(
            "Lab WP %s is behind by a patch from the newest %s."
            % (result["lab_version"], latest))
    return result


def cmd_wpcore(args):
    """CLI handler for `wp-audit wpcore` (returns an exit code).

    --lab-url URL (default http://127.0.0.1:8080). Prints the lab
    version vs the newest + warnings. Exit 0 when the lab runs (even
    when behind), 1 when the lab is unreachable.
    """
    lab_url = getattr(args, "lab_url", None) or "http://127.0.0.1:8080"
    result = check_lab_wp(lab_url)
    print(_t("lab_wordpress", "Lab WordPress: %s") % lab_url)
    print(_t("reachable", "  Reachable     : %s") % ("yes" if result["lab_reachable"]
                                    else "NO"))
    print(_t("lab_version", "  Lab version   : %s") % (result["lab_version"] or "?"))
    print(_t("newest_version", "  Newest version: %s") % (result["latest_version"] or "?"))
    if result["up_to_date"] is True:
        print(_t("status_up_to_date", "  Status        : up to date"))
    elif result["up_to_date"] is False:
        print(_t("status_behind", "  Status        : behind (%s)") % result["behind_by"])
    for warning in result["warnings"]:
        print(_t("warning", "  WARNING: %s") % warning)
    return 0 if result["lab_reachable"] else 1


# ---------------------------------------------------------------------------
# WordPress core checksum verification (official wordpress.org API)
# ---------------------------------------------------------------------------

# Official WordPress.org core checksums API (public, no key): returns a
# JSON object {"checksums": {"wp-admin/admin.php": "<md5>", ...}} with the
# MD5 hash of every file in the given core release / locale. The same
# endpoint WordPress core itself uses (get_core_checksums()).
WP_CORE_CHECKSUMS_URL = (
    "https://api.wordpress.org/core/checksums/1.0/"
    "?version={version}&locale={locale}")

# Core-only directories: every file under these two is a core file, so a
# file there that is NOT in the official checksum list is an extra file.
# wp-content is deliberately NOT walked (plugins, themes and uploads live
# there), and extra files at the install root are ignored on purpose
# (wp-config.php, .htaccess and similar site files live there by design).
_CORE_DIRS = ("wp-admin", "wp-includes")

# Version line in wp-includes/version.php: $wp_version = '6.8.1';
_WP_VERSION_RE = re.compile(r"""\$wp_version\s*=\s*['"]([\d.]+)['"]""")


def _default_wp_dir():
    """Default lab WordPress directory: $HOME/wordpress."""
    return os.path.join(os.path.expanduser("~"), "wordpress")


def _read_wp_version_from_dir(wp_dir):
    """WordPress version from wp-includes/version.php; (version, error)."""
    version_file = os.path.join(wp_dir, "wp-includes", "version.php")
    try:
        with open(version_file, "r", encoding="utf-8",
                  errors="replace") as handle:
            content = handle.read(8192)
    except OSError as exc:
        return None, "cannot read %s: %s" % (version_file, exc)
    match = _WP_VERSION_RE.search(content)
    if not match:
        return None, ("no $wp_version line in %s — not a WordPress "
                      "install?" % version_file)
    return match.group(1), None


def _fetch_core_checksums(version, locale="en_US", fetch_fn=None):
    """Official checksums for one core version; (dict|None, error|None).

    fetch_fn(url, timeout) -> (status, body); defaults to http_get so
    tests can inject a fake transport (never hits the network in tests).
    """
    fetch = fetch_fn or http_get
    url = WP_CORE_CHECKSUMS_URL.format(version=version, locale=locale)
    status, body = fetch(url, timeout=20)
    if status == 0:
        return None, "checksums endpoint unreachable (%s)" % body
    if status != 200:
        return None, ("checksums endpoint returned HTTP %s for "
                      "WordPress %s (%s)" % (status, version, locale))
    try:
        data = json.loads(body)
    except ValueError:
        return None, "checksums endpoint returned non-JSON data"
    checksums = None
    if isinstance(data, dict):
        checksums = data.get("checksums")
        if checksums is None and data and all(
                isinstance(value, str) for value in data.values()):
            checksums = data  # bare {path: md5} mapping
    if not isinstance(checksums, dict) or not checksums:
        return None, ("checksums endpoint returned no checksum list "
                      "for WordPress %s (%s)" % (version, locale))
    return checksums, None


def _md5_file(path):
    """MD5 hex digest of one file, read in chunks; None on OSError."""
    digest = hashlib.md5()
    try:
        with open(path, "rb") as handle:
            while True:
                chunk = handle.read(65536)
                if not chunk:
                    break
                digest.update(chunk)
    except OSError:
        return None
    return digest.hexdigest()


def verify_core_checksums(wp_dir, version=None, locale="en_US",
                          fetch_fn=None):
    """Verify the lab core files against the official checksums.

    wp_dir: lab WordPress directory. version: core version to verify
    against (default: read from wp-includes/version.php). locale:
    checksum locale (default en_US). fetch_fn: injectable transport
    for tests; defaults to http_get.

    Returns a dict (never raises):
      {"wp_dir", "version", "locale", "status", "checked",
       "modified": [...], "missing": [...], "extra": [...],
       "unreadable": [...], "error": str|None, "warnings": [...]}
    status: "clean" (every listed file matches, no extras),
    "mismatch" (modified / missing / extra files found),
    "unknown" (checksums could not be fetched, version unreadable, or
    files unreadable — NEVER a false "clean"), "skipped" (no lab
    WordPress directory — nothing to verify, e.g. a static-only audit).
    """
    result = {"wp_dir": wp_dir, "version": version, "locale": locale,
              "status": "unknown", "checked": 0, "modified": [],
              "missing": [], "extra": [], "unreadable": [],
              "error": None, "warnings": []}
    if not wp_dir or not os.path.isdir(wp_dir):
        result["status"] = "skipped"
        result["error"] = ("WordPress directory not found: %s — lab not "
                           "installed yet; core check skipped" % wp_dir)
        return result
    if not version:
        version, error = _read_wp_version_from_dir(wp_dir)
        if error:
            result["error"] = ("cannot determine the lab WordPress "
                               "version: %s" % error)
            result["warnings"].append(
                "Core integrity could NOT be verified: %s. The lab core "
                "is NOT claimed clean." % result["error"])
            return result
        result["version"] = version
    checksums, error = _fetch_core_checksums(version, locale, fetch_fn)
    if error:
        result["error"] = error
        result["warnings"].append(
            "Core integrity could NOT be verified: %s. The lab core is "
            "NOT claimed clean — fix the network or check manually "
            "before trusting dynamic results." % error)
        return result
    expected = set(checksums)
    modified, missing, unreadable = [], [], []
    checked = 0
    for rel_path, expected_md5 in sorted(checksums.items()):
        if not isinstance(expected_md5, str):
            continue  # guard against odd entries in the API response
        full = os.path.join(wp_dir, *rel_path.split("/"))
        if not os.path.isfile(full):
            missing.append(rel_path)
            continue
        actual = _md5_file(full)
        if actual is None:
            unreadable.append(rel_path)
            continue
        checked += 1
        if actual.lower() != expected_md5.lower():
            modified.append(rel_path)
    extra = []
    for core_dir in _CORE_DIRS:
        base = os.path.join(wp_dir, core_dir)
        if not os.path.isdir(base):
            continue
        for root, _dirs, files in os.walk(base):
            for name in files:
                full = os.path.join(root, name)
                rel = os.path.relpath(full, wp_dir).replace(os.sep, "/")
                if rel not in expected:
                    extra.append(rel)
    result["checked"] = checked
    result["modified"] = sorted(modified)
    result["missing"] = sorted(missing)
    result["extra"] = sorted(extra)
    result["unreadable"] = sorted(unreadable)
    if modified or missing or extra:
        result["status"] = "mismatch"
        result["warnings"].append(
            "LAB WORDPRESS CORE IS TAMPERED OR INCOMPLETE for "
            "WordPress %s: %d modified, %d missing, %d extra file(s) "
            "in core directories. Dynamic results from this lab may "
            "not represent a clean install — inspect the files in "
            "core-check.json before trusting the audit."
            % (version, len(modified), len(missing), len(extra)))
    elif unreadable:
        result["status"] = "unknown"
        result["error"] = ("%d core file(s) could not be read: %s"
                           % (len(unreadable),
                              ", ".join(unreadable[:5])))
        result["warnings"].append(
            "Core integrity could NOT be fully verified: %s."
            % result["error"])
    else:
        result["status"] = "clean"
    return result


def pre_audit_core_check(lab_url, wp_dir=None, locale="en_US",
                         fetch_fn=None):
    """Pre-audit core integrity check for the audit flow.

    Resolves the lab directory (arg, else ~/wordpress), reads the core
    version from wp-includes/version.php (falling back to the lab's
    meta generator via check_lab_wp when version.php cannot be read),
    then runs verify_core_checksums. Returns the same dict plus
    "ran": bool (False when there is no lab directory to check).

    WARN, never block — see the module docstring for the decision.
    Never raises: any unexpected failure becomes status "unknown" with
    the error recorded, never a crash and never a false "clean".
    """
    try:
        wp_dir = wp_dir or _default_wp_dir()
        if not os.path.isdir(wp_dir):
            return {"ran": False, "wp_dir": wp_dir, "version": None,
                    "locale": locale, "status": "skipped", "checked": 0,
                    "modified": [], "missing": [], "extra": [],
                    "unreadable": [],
                    "error": ("WordPress directory not found: %s — lab "
                              "not installed yet; core check skipped"
                              % wp_dir),
                    "warnings": []}
        version, _error = _read_wp_version_from_dir(wp_dir)
        if not version:
            try:
                version = (check_lab_wp(lab_url) or {}).get("lab_version")
            except Exception:
                version = None
        result = verify_core_checksums(wp_dir, version=version,
                                       locale=locale, fetch_fn=fetch_fn)
        result["ran"] = True
        return result
    except Exception as exc:  # never fail the audit on the check
        return {"ran": False, "wp_dir": wp_dir, "version": None,
                "locale": locale, "status": "unknown", "checked": 0,
                "modified": [], "missing": [], "extra": [],
                "unreadable": [],
                "error": "core check failed unexpectedly: %s" % exc,
                "warnings": ["Core integrity could NOT be verified "
                             "(check crashed: %s). The lab core is NOT "
                             "claimed clean." % exc]}


def format_core_check_banner(result):
    """Loud, human-readable lines for a core check result (print as-is)."""
    result = result or {}
    status = result.get("status")
    if status == "clean":
        return ["Core integrity: OK — %d core file(s) match the official "
                "checksums for WordPress %s (%s)."
                % (result.get("checked") or 0, result.get("version"),
                   result.get("locale") or "en_US")]
    if status == "skipped":
        return ["Core integrity check skipped: %s"
                % (result.get("error") or "lab not installed")]
    lines = ["=" * 64]
    if status == "mismatch":
        lines.append("WARNING: LAB WORDPRESS CORE DOES NOT MATCH THE "
                     "OFFICIAL CHECKSUMS")
        lines.append("WordPress %s at %s — %d file(s) modified, %d "
                     "missing, %d extra in core directories."
                     % (result.get("version"), result.get("wp_dir"),
                        len(result.get("modified") or []),
                        len(result.get("missing") or []),
                        len(result.get("extra") or [])))
        for label, key in (("Modified", "modified"),
                           ("Missing", "missing"),
                           ("Extra", "extra")):
            items = result.get(key) or []
            for item in items[:10]:
                lines.append("  %s: %s" % (label, item))
            if len(items) > 10:
                lines.append("  %s: ... and %d more (see core-check.json)"
                             % (label, len(items) - 10))
        lines.append("The audit CONTINUES (warn, not block — see "
                     "wpaudit/wpcore.py), but dynamic results from this "
                     "lab may not represent a clean install.")
    else:  # unknown
        lines.append("WARNING: WORDPRESS CORE INTEGRITY COULD NOT BE "
                     "VERIFIED")
        lines.append("%s" % (result.get("error") or "unknown error"))
        lines.append("The lab core is NOT claimed clean. The audit "
                     "continues; verify the core manually before "
                     "trusting dynamic results.")
    lines.append("=" * 64)
    return lines


def cmd_wpcore_verify(args):
    """CLI handler for `wp-audit wpcore verify` (returns an exit code).

    --wp-dir PATH (default ~/wordpress), --lab-url URL (fallback for
    the version when version.php cannot be read), --locale (default
    en_US), --version (override the lab version).
    Exit 0 = clean, 1 = mismatch, 2 = could not verify / skipped.
    """
    wp_dir = getattr(args, "wp_dir", None) or _default_wp_dir()
    lab_url = getattr(args, "lab_url", None) or "http://127.0.0.1:8080"
    locale = getattr(args, "locale", None) or "en_US"
    version = getattr(args, "version", None) or None
    if not version:
        version, _error = _read_wp_version_from_dir(wp_dir)
        if not version:
            try:
                version = (check_lab_wp(lab_url) or {}).get("lab_version")
            except Exception:
                version = None
    result = verify_core_checksums(wp_dir, version=version, locale=locale)
    for line in format_core_check_banner(result):
        print(line)
    if result["status"] == "clean":
        print(_t("checked_file_s", "  Checked       : %d file(s)") % result["checked"])
        return 0
    if result["status"] == "mismatch":
        print(_t("checked_file_s", "  Checked       : %d file(s)") % result["checked"])
        return 1
    return 2


if __name__ == "__main__":
    # Demo: a dead lab VM (must give a clean warning, not a crash).
    import sys
    _url = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8080"
    print(check_lab_wp(_url))
