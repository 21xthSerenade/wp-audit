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
"""

import json
import re
import urllib.request

try:  # used as a package
    from .utils import http_get
except ImportError:  # used as a standalone module
    from utils import http_get

__all__ = ["check_lab_wp", "cmd_wpcore"]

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
    print("Lab WordPress: %s" % lab_url)
    print("  Reachable     : %s" % ("yes" if result["lab_reachable"]
                                    else "NO"))
    print("  Lab version   : %s" % (result["lab_version"] or "?"))
    print("  Newest version: %s" % (result["latest_version"] or "?"))
    if result["up_to_date"] is True:
        print("  Status        : up to date")
    elif result["up_to_date"] is False:
        print("  Status        : behind (%s)" % result["behind_by"])
    for warning in result["warnings"]:
        print("  WARNING: %s" % warning)
    return 0 if result["lab_reachable"] else 1


if __name__ == "__main__":
    # Demo: a dead lab VM (must give a clean warning, not a crash).
    import sys
    _url = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8080"
    print(check_lab_wp(_url))
