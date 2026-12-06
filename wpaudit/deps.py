"""wp-audit — audit vendored JavaScript dependencies (via the OSV API).

WordPress plugins often bundle old JS libraries (jQuery, lodash,
moment, etc.) directly inside the plugin folder — those old versions can
have known CVEs. This module:

1. Scans .js files in the plugin root, detecting known libraries
   from the file name + version patterns in the file header/comments.
2. Asks the OSV API (https://api.osv.dev/v1/query,
   POST JSON, no API key, 15 second timeout) about each library+version.
3. Returns {"libraries": [...], "vulns": [...]} — each OSV vuln
   becomes 1 Stage 3 lead via deps_to_leads().

HONEST limits:
- Only known libraries (see KNOWN_LIBS) + versions readable from
  the checked file header/name. Libraries without a readable version
  are NOT queried (recorded in libraries with version None).
- OSV needs network. When there is no network / OSV fails, the function
  returns {"libraries": [...], "vulns": [], "error": "..."} —
  NOT a crash, and 0 leads. "No vulns" here means "could not
  check", not "safe" — the caller must tell them apart via
  the "error" field.
- OSV ecosystem used: "npm" (every library in this list exists
  on npm under the same name).

Python 3.8+ stdlib only (urllib). English comments.
"""

import http.client
import json
import os
import re
import time
import urllib.error
import urllib.request

# OSV API — no API key, POST JSON.
OSV_URL = "https://api.osv.dev/v1/query"
OSV_TIMEOUT = 15  # seconds

# Skipped directories (not shipped plugin code).
_SKIP_DIRS = {".git", ".svn", "node_modules", "tests", "test", "__pycache__"}

# Known JS libraries: file name + version patterns in the header.
# - "file": substring that must be in the file name (lowercase).
# - "header": regex pattern (with 1 group = version) in the first 4KB of the file.
# - "osv_name": package name in OSV (npm ecosystem).
KNOWN_LIBS = {
    "jquery": {
        "file": "jquery",
        "header": [r"jQuery JavaScript Library v([\d.]+)",
                   r"jQuery v([\d.]+)"],
        "filename_version": r"jquery[.-]([\d.]+)",
        "osv_name": "jquery",
    },
    "lodash": {
        "file": "lodash",
        "header": [r"[Ll]odash v([\d.]+)"],
        "filename_version": r"lodash[.-]([\d.]+)",
        "osv_name": "lodash",
    },
    "moment": {
        "file": "moment",
        "header": [r"Moment\.js v([\d.]+)"],
        "filename_version": r"moment[.-]([\d.]+)",
        "osv_name": "moment",
    },
    "underscore": {
        "file": "underscore",
        "header": [r"Underscore\.js ([\d.]+)"],
        "filename_version": r"underscore[.-]([\d.]+)",
        "osv_name": "underscore",
    },
    "backbone": {
        "file": "backbone",
        "header": [r"Backbone\.js ([\d.]+)"],
        "filename_version": r"backbone[.-]([\d.]+)",
        "osv_name": "backbone",
    },
    "react": {
        "file": "react",
        "header": [r"React v([\d.]+)"],
        "filename_version": r"react[.-]([\d.]+)",
        "osv_name": "react",
    },
}

# Lead note (same as stage3.LEAD_NOTE — copied here so this
# module does not import stage3 and cause a circular import).
_LEAD_NOTE = ("Scanner leads are NOT findings — confirm with a Stage 2 "
              "probe first.")


def _detect_in_file(path, fname):
    """Detect a library + version from one .js file.

    Returns (lib_name, version_or_None) or (None, None).
    The version is searched first in the file header (first 4KB),
    then in the file name.
    """
    low = fname.lower()
    for name, spec in KNOWN_LIBS.items():
        if spec["file"] not in low:
            continue
        version = None
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as fh:
                head = fh.read(4096)
        except OSError:
            head = ""
        for pat in spec["header"]:
            m = re.search(pat, head)
            if m:
                version = m.group(1)
                break
        if not version:
            m = re.search(spec["filename_version"], low)
            if m:
                version = m.group(1)
        return name, version
    return None, None


def _query_osv(package, version):
    """Ask the OSV API about one library+version.

    Returns a list of raw vulns (OSV dicts) or [] when there are none.
    Raises urllib.error.URLError / ValueError when the network / response
    fails — the caller turns it into the "error" field.
    """
    payload = json.dumps({
        "package": {"name": package, "ecosystem": "npm"},
        "version": version,
    }).encode("utf-8")
    # Explicit header: "Connection: close" — without this header the VM
    # egress proxy cuts the response at ~28-30KB (IncompleteRead). Even
    # so truncation still happens occasionally (unstable proxy),
    # so the query is retried up to 3x; when a partial response
    # turns out to be complete JSON, that partial is used.
    req = urllib.request.Request(
        OSV_URL, data=payload,
        headers={"Content-Type": "application/json",
                 "User-Agent": "wp-audit/1.0",
                 "Accept-Encoding": "identity",
                 "Connection": "close"})
    last_exc = None
    for _attempt in range(3):
        try:
            with urllib.request.urlopen(req, timeout=OSV_TIMEOUT) as resp:
                data = json.load(resp)
            return data.get("vulns") or []
        except http.client.IncompleteRead as exc:
            last_exc = exc
            try:
                data = json.loads(exc.partial)
                return data.get("vulns") or []
            except ValueError:
                pass  # partial truncated mid-JSON — try again
            time.sleep(0.5)
        except urllib.error.HTTPError as exc:
            # 400/429/5xx from OSV (or the proxy) — this query is idempotent,
            # so it is safe to retry. Other 4xx (e.g. 404) fail immediately.
            last_exc = exc
            if exc.code in (400, 429, 500, 502, 503, 504):
                time.sleep(0.5)
                continue
            raise
    raise last_exc


def _cvss_to_hint(vuln):
    """Map OSV severity (CVSS score) to the lead severity_hint.

    The OSV "score" field can be a number ("6.1") OR a CVSS vector
    ("CVSS:3.1/AV:N/...") — a vector score is computed via
    wpaudit.cvss.score(). When there is no score at all, default
    "medium" (needs a manual check).
    """
    best = 0.0
    for sev in vuln.get("severity") or []:
        if not isinstance(sev, dict):
            continue
        raw = sev.get("score")
        if raw is None:
            continue
        score = 0.0
        try:
            score = float(raw)
        except (TypeError, ValueError):
            if isinstance(raw, str) and raw.startswith("CVSS:"):
                try:
                    from . import cvss as cvss_mod
                    # Base score only: drop temporal metrics (E/RL/RC)
                    # that make cvss.score() reject the vector.
                    base = "/".join(
                        p for p in raw.split("/")
                        if not p.startswith(("E:", "RL:", "RC:")))
                    score = cvss_mod.score(base)
                except Exception:
                    score = 0.0
        best = max(best, score)
    if best >= 7.0:
        return "high", best
    if best >= 4.0:
        return "medium", best
    if best > 0:
        return "low", best
    return "medium", 0.0  # no score: assume medium (needs a manual check)


def audit_js_deps(root_dir, query_osv=True):
    """Audit vendored JS libraries in `root_dir`.

    Returns a dict:
        {"libraries": [{"name", "version", "file", "ecosystem"}],
         "vulns": [{"library", "version", "id", "summary",
                    "aliases": [...], "severity_hint", "cvss_score"}],
         "osv_queried": True when the OSV API was actually asked
            (False with query_osv=False — "no vulns" then means
            "not checked", never "clean"),
         "error": "..."}   # only when OSV fails / is unreachable

    - `query_osv=False`: only detect libraries, without asking OSV
      (for offline tests / a lab without network).
    - When root_dir does not exist: {"libraries": [], "vulns": [],
      "error": "root_dir not found: ..."}.
    """
    root_dir = os.path.abspath(root_dir) if root_dir else ""
    if not os.path.isdir(root_dir):
        return {"libraries": [], "vulns": [],
                "error": "root_dir not found: %s" % root_dir}
    libraries = []
    seen = set()
    for dirpath, dirnames, filenames in os.walk(root_dir):
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
        for fname in filenames:
            if not fname.endswith(".js"):
                continue
            path = os.path.join(dirpath, fname)
            name, version = _detect_in_file(path, fname)
            if not name:
                continue
            key = (name, version)
            if key in seen:
                continue
            seen.add(key)
            libraries.append({
                "name": name,
                "version": version,
                "file": os.path.relpath(path, root_dir),
                "ecosystem": "npm",
            })
    result = {"libraries": libraries, "vulns": [], "osv_queried": False}
    if not query_osv:
        return result
    # Ask OSV per library with a known version.
    result["osv_queried"] = True
    for lib in libraries:
        if not lib.get("version"):
            continue
        spec = KNOWN_LIBS[lib["name"]]
        try:
            vulns = _query_osv(spec["osv_name"], lib["version"])
        except Exception as exc:  # network/OSV failed -> error, not a crash
            result["error"] = ("OSV unreachable: %s" % exc)
            return result
        for vuln in vulns:
            hint, score = _cvss_to_hint(vuln)
            result["vulns"].append({
                "library": lib["name"],
                "version": lib["version"],
                "id": vuln.get("id") or "?",
                "summary": (vuln.get("summary") or vuln.get("details")
                            or "")[:500],
                "aliases": vuln.get("aliases") or [],
                "severity_hint": hint,
                "cvss_score": score if score > 0 else None,
            })
    return result


def deps_to_leads(result, target=""):
    """Turn an audit_js_deps() result into a Stage 3-format lead list.

    Each OSV vuln = 1 lead (status always "lead", not a finding).
    When the result contains an "error" or no vulns -> empty list.
    """
    leads = []
    for vuln in (result or {}).get("vulns") or []:
        aliases = vuln.get("aliases") or []
        # Prefer CVE aliases (better known) over other aliases.
        ref = next((a for a in aliases if a.startswith("CVE-")),
                   aliases[0] if aliases else vuln.get("id") or "?")
        leads.append({
            "tool": "deps-osv",
            "target": target,
            "title": ("OSV: %s %s vulnerable (%s)"
                       % (vuln.get("library"), vuln.get("version"), ref)),
            "evidence": ("%s %s — %s: %s"
                         % (vuln.get("library"), vuln.get("version"),
                            vuln.get("id"), vuln.get("summary") or ""))[:500],
            "severity_hint": vuln.get("severity_hint") or "medium",
            "status": "lead",
            "needs_probe": "manual",
            "note": _LEAD_NOTE,
        })
    return leads


def js_vuln_lib_to_osv(js_findings, deps_result):
    """Map js-vuln-lib static findings to the Stage 3 OSV result.

    The JS bundle miner (jsmine.js_findings) flags a shipped library
    version below its offline safe floor; this function cross-checks
    each such finding against an audit_js_deps() result — the
    authoritative version check — and records what OSV actually said
    about that library+version. It never claims more than the OSV
    result supports.

    Args:
        js_findings: static finding dicts of kind "js-vuln-lib"
            (title "Vulnerable JS library shipped: <name> <version>
            (<cve>)"; name/version keys are also accepted when
            present). Findings of other kinds are ignored.
        deps_result: dict from audit_js_deps() (libraries / vulns /
            error). None is treated as "OSV was not run".

    Returns a list with one dict per js-vuln-lib finding:
        {"finding": <title>, "library": <name>, "version": <version>,
         "cve": <cve from the finding, or "">,
         "osv_status": "confirmed-vulnerable" | "osv-clean" |
                       "not-in-osv-scope" | "osv-unchecked",
         "osv_vulns": [<vuln ids from the OSV result>],
         "note": <one-line explanation>}

    - "confirmed-vulnerable": OSV returned vulns for this lib+version.
    - "osv-clean": OSV was queried for this lib+version and returned
      no vulns. (That means "no known vuln in OSV", not "safe".)
    - "not-in-osv-scope": deps did not detect this library (unknown
      to deps KNOWN_LIBS, or no readable version), so OSV never
      checked it.
    - "osv-unchecked": the OSV query failed / was not run (the
      deps_result carries an error, or is missing).

    Never raises on malformed input — an unparsable finding is
    reported with empty library/version and status "osv-unchecked".
    """
    findings = js_findings or []
    result = deps_result or {}
    error = result.get("error")
    queried = bool(result.get("osv_queried"))
    libraries = result.get("libraries") or []
    vulns = result.get("vulns") or []
    out = []
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        if finding.get("kind") != "js-vuln-lib":
            continue
        title = str(finding.get("title") or "")
        name = (finding.get("library") or finding.get("name") or "")
        version = (finding.get("version") or "")
        cve = (finding.get("cve") or "")
        if not name or not version:
            match = re.search(
                r"Vulnerable JS library shipped:\s+(\S+)\s+(\S+)",
                title)
            if match:
                name = name or match.group(1)
                version = version or match.group(2).rstrip(")")
        if not cve:
            match = re.search(r"\((CVE-[\d-]+)\)", title)
            if match:
                cve = match.group(1)
        name = str(name).strip().lower()
        version = str(version).strip()
        if not name or not version:
            out.append({
                "finding": title, "library": name, "version": version,
                "cve": cve, "osv_status": "osv-unchecked",
                "osv_vulns": [],
                "note": ("could not parse the library name/version from "
                         "the finding — OSV check not possible"),
            })
            continue
        matched_vulns = [
            v for v in vulns
            if isinstance(v, dict)
            and str(v.get("library") or "").strip().lower() == name
            and str(v.get("version") or "").strip() == version]
        vuln_ids = [v.get("id") or "?" for v in matched_vulns]
        detected = any(
            isinstance(lib, dict)
            and str(lib.get("name") or "").strip().lower() == name
            and str(lib.get("version") or "").strip() == version
            for lib in libraries)
        if matched_vulns:
            status = "confirmed-vulnerable"
            note = ("OSV reports %d known vuln(s) for %s %s"
                    % (len(matched_vulns), name, version))
        elif error:
            status = "osv-unchecked"
            note = "OSV check failed: %s" % error
        elif not queried:
            status = "osv-unchecked"
            note = ("OSV was not queried for this audit (offline run "
                    "or query_osv=False) — no vulns recorded means "
                    "\"not checked\", not \"clean\"")
        elif detected:
            status = "osv-clean"
            note = ("OSV was queried for %s %s and returned no known "
                    "vulns (no known vuln in OSV, not proof of safe)"
                    % (name, version))
        else:
            status = "not-in-osv-scope"
            note = ("%s is not in the Stage 3 OSV scope (deps.py "
                    "KNOWN_LIBS) or its version could not be read, so "
                    "OSV never checked it" % name)
        out.append({
            "finding": title, "library": name, "version": version,
            "cve": cve, "osv_status": status, "osv_vulns": vuln_ids,
            "note": note,
        })
    return out


if __name__ == "__main__":
    import sys
    # Quick manual test: python3 -m wpaudit.deps <root_dir>
    root = sys.argv[1] if len(sys.argv) > 1 else "."
    result = audit_js_deps(root)
    print("library: %s" % result["libraries"])
    print("vuln: %d  error: %s" % (len(result["vulns"]),
                                    result.get("error")))
    for lead in deps_to_leads(result):
        print("  [deps-osv] %s" % lead["title"])
