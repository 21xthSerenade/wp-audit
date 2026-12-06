"""wp-audit — version bisection (spec #9, P0).

Finds the version where a static finding (or probe marker) was FIRST
introduced, by binary-searching the plugin's released versions on
wordpress.org.

How it works (simple English, so the user can learn from the code):
  1. Take a target: a finding id (e.g. S3) from an audit dir, a probe id
     from data/probe_library.json, or an explicit --pattern regex.
  2. Get the version list for the slug from wordpress.org. The
     plugin_information API returns a "versions" dict
     {version: download_url}; "trunk" is dropped, the rest are sorted
     oldest -> newest.
  3. Binary-search between the oldest version and the audited version:
     for each midpoint version, download the zip, extract it to a temp
     dir under /tmp, and check whether the static evidence pattern is
     present. Record present/absent per version tested.
  4. Report "introduced in X, still present in Y" (Y = audited version),
     and write bisect.json + bisect.md into the audit dir.

The search assumes the pattern is MONOTONIC: once introduced, it stays
present in later versions. If the endpoints break that assumption
(absent in the audited version, or present in the oldest version),
the bisection stops honestly and says so instead of guessing.

Dynamic mode (--dynamic): if the lab is reachable, the midpoint
version is also installed into the lab and the probe is run there
(probes.run_plan). If the lab is down, a clear warning is printed and
the bisection continues static-only — the lab never fails the whole
bisect. Dynamic mode only applies when the target resolves to a probe;
a plain finding id has no probe to run.
"""

import argparse
import json
import os
import re
import tempfile
from datetime import datetime, timezone

try:  # used as a package (wp-audit/wpaudit/...)
    from . import config
    from . import fetch as fetch_mod
    from . import static as static_mod
    from .utils import http_get
except ImportError:  # used as a loose module (python3 bisect.py)
    import config
    import fetch as fetch_mod
    import static as static_mod
    from utils import http_get

__all__ = ["get_versions", "resolve_audit_dir", "resolve_target",
           "check_version", "bisect", "build_bisect_parser", "cmd_bisect"]

# Files worth grepping for the pattern (skip binaries, images, fonts).
_SEARCH_EXTENSIONS = (".php", ".js", ".css", ".txt", ".md", ".json",
                      ".html", ".htm")
# How many matching files to list per version (keep bisect.json small).
_MAX_MATCHES = 5
# Where downloaded zips / extracted trees live (temp, never in the repo).
_TMP_ROOT = os.path.join(tempfile.gettempdir(), "wp-audit-bisect")


# ---------------------------------------------------------------------------
# Version list
# ---------------------------------------------------------------------------

def _version_key(version):
    """Sort key for version strings: numeric parts first, then the rest.

    "1.7.2" -> (1, 7, 2); "1.6" -> (1, 6); "1.7.2-beta1" -> (1, 7, 2, 0)
    with the suffix folded in as a trailing 0 so plain releases sort
    after their own pre-release with the same numbers. Non-numeric
    junk never crashes the sort — it just counts as 0.
    """
    parts = re.split(r"[.\-+_]", str(version))
    key = []
    for part in parts:
        digits = re.match(r"(\d+)", part)
        key.append(int(digits.group(1)) if digits else 0)
    return tuple(key)


def get_versions(slug, kind="plugin"):
    """Version list for a slug from wordpress.org, oldest -> newest.

    Uses fetch._wporg_info (the raw API call) because fetch_plugin /
    fetch_theme NORMALISE the response and drop the "versions" dict.
    Returns a list of version strings, WITHOUT "trunk".
    Raises ValueError if the API call fails or returns no versions.
    """
    api = (config.WPORG_PLUGIN_API if kind == "plugin"
           else config.WPORG_THEME_API)
    action = ("plugin_information" if kind == "plugin"
              else "theme_information")
    raw = fetch_mod._wporg_info(api, action, slug)
    if not isinstance(raw, dict) or raw.get("error"):
        raise ValueError("wordpress.org %s failed for %r: %s"
                         % (action, slug,
                            raw.get("error") if isinstance(raw, dict)
                            else "no response"))
    versions = raw.get("versions")
    if not isinstance(versions, dict) or not versions:
        raise ValueError("wordpress.org returned no versions for %r" % slug)
    out = [v for v in versions if str(v).lower() != "trunk"]
    out.sort(key=_version_key)
    if not out:
        raise ValueError("no releasable versions for %r "
                         "(only 'trunk' found)" % slug)
    return out


def download_url_for(slug, version, kind="plugin"):
    """Download URL for one version (the standard wordpress.org pattern)."""
    template = (config.WPORG_PLUGIN_DOWNLOAD if kind == "plugin"
                else config.WPORG_THEME_DOWNLOAD)
    return template.format(slug=slug, version=version)


# ---------------------------------------------------------------------------
# Target resolution (finding id / probe id / explicit pattern)
# ---------------------------------------------------------------------------

def _read_json(path):
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return None


def resolve_audit_dir(slug, audit_dir=None, audits_dir="audits"):
    """Pick the audit dir: explicit --audit-dir, else the LATEST
    audits/<slug>-*/ dir (by modification time). Raises ValueError if
    none exists."""
    if audit_dir:
        if not os.path.isdir(audit_dir):
            raise ValueError("audit dir not found: %s" % audit_dir)
        return os.path.abspath(audit_dir)
    try:
        names = os.listdir(audits_dir)
    except OSError:
        names = []
    candidates = []
    for name in names:
        if not name.startswith(slug + "-"):
            continue
        path = os.path.join(audits_dir, name)
        if os.path.isdir(path):
            candidates.append(path)
    if not candidates:
        raise ValueError("no audit dir found for %r in %s — run an audit "
                         "first, or pass --audit-dir" % (slug, audits_dir))
    candidates.sort(key=lambda p: os.path.getmtime(p))
    return os.path.abspath(candidates[-1])


def _audited_version(audit_dir):
    """Version that was audited, from fetch.json meta or audit.json."""
    fetch_data = _read_json(os.path.join(audit_dir, "fetch.json")) or {}
    meta = fetch_data.get("meta") or {}
    if meta.get("version"):
        return str(meta["version"])
    audit = _read_json(os.path.join(audit_dir, "audit.json")) or {}
    plugin = audit.get("plugin") or {}
    if isinstance(plugin, dict) and plugin.get("version"):
        return str(plugin["version"])
    return None


def _pattern_from_snippet(snippet):
    """Build a literal regex from a finding snippet: the longest
    non-empty line, escaped. Returns (pattern, description) or
    (None, None) if the snippet has no usable line."""
    if not snippet:
        return None, None
    lines = [ln.strip() for ln in str(snippet).splitlines() if ln.strip()]
    if not lines:
        return None, None
    best = max(lines, key=len)
    return re.escape(best), "snippet line: %s" % best[:120]


def resolve_target(slug, target, audit_dir):
    """Resolve the bisect target to (pattern, source_note, probe_or_None).

    - target looks like a finding id (S1, W1, H2, P1...): search
      static.json findings, then verdict.json decisions, for that id.
      Pattern = escaped snippet line; if the finding has a file but no
      snippet, fall back to "file exists in the extracted tree".
    - target is a probe id in data/probe_library.json: pattern = the
      probe's vulnerable_marker (or expected_marker) as a literal
      string, and the probe dict is returned for --dynamic runs.
    - otherwise: treat target as a literal pattern is NOT done — an
      unknown id is an error, so typos fail loudly instead of
      bisecting a pattern that never matches anything.
    """
    # 1. Finding id from the audit dir (static.json first).
    static_data = _read_json(os.path.join(audit_dir, "static.json")) or {}
    findings = static_data.get("findings") or []
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        if str(finding.get("id") or "") != target:
            continue
        pattern, note = _pattern_from_snippet(finding.get("snippet"))
        if pattern:
            return {"pattern": pattern, "kind": "finding",
                    "source": "finding %s (%s:%s) — %s"
                              % (target, finding.get("file"),
                                 finding.get("line"), note),
                    "probe": None, "finding": finding}
        if finding.get("file"):
            return {"pattern": None, "kind": "finding",
                    "source": "finding %s — file-exists check for %s"
                              % (target, finding.get("file")),
                    "probe": None, "finding": finding,
                    "file_exists": finding.get("file")}
    # 2. Probe id from the probe library.
    try:
        from . import probes as probes_mod
    except ImportError:
        import probes as probes_mod
    try:
        library = probes_mod.load_library()
    except (OSError, ValueError):
        library = {}
    probe = library.get(target)
    if isinstance(probe, dict):
        marker = probe.get("vulnerable_marker") or probe.get(
            "expected_marker")
        if not marker:
            raise ValueError("probe %r has no vulnerable_marker / "
                             "expected_marker to bisect on" % target)
        return {"pattern": re.escape(str(marker)), "kind": "probe",
                "source": "probe %s — marker %r" % (target, marker),
                "probe": probe, "finding": None}
    raise ValueError("target %r is not a finding id in %s/static.json "
                     "nor a probe id in data/probe_library.json — use "
                     "--pattern for a raw regex" % (target, audit_dir))


# ---------------------------------------------------------------------------
# One version check (download + extract + grep)
# ---------------------------------------------------------------------------

def check_version(slug, version, pattern=None, file_exists=None,
                  kind="plugin", work_root=None):
    """Test ONE version: download the zip, extract it, check the pattern.

    Returns {"version", "present", "matches": [rel paths, max 5],
    "files_checked"}. "present" is True if the regex matches anywhere
    (or the file-exists check hits). Network / zip errors raise
    OSError — the caller decides whether that aborts the bisect.
    """
    work_root = work_root or _TMP_ROOT
    dest = os.path.join(work_root, "%s-%s" % (slug, version))
    url = download_url_for(slug, version, kind=kind)
    root_dir = static_mod.download_and_extract(slug, url, dest)
    present = False
    matches = []
    files_checked = 0
    if file_exists:
        # File-exists mode: the finding had a file but no snippet.
        present = os.path.exists(os.path.join(root_dir, file_exists))
        matches = [file_exists] if present else []
        return {"version": version, "present": present,
                "matches": matches, "files_checked": 1}
    compiled = re.compile(pattern) if pattern else None
    for dirpath, _dirnames, filenames in os.walk(root_dir):
        if present and len(matches) >= _MAX_MATCHES:
            break
        for name in filenames:
            if not name.lower().endswith(_SEARCH_EXTENSIONS):
                continue
            path = os.path.join(dirpath, name)
            files_checked += 1
            try:
                with open(path, "r", encoding="utf-8",
                          errors="ignore") as handle:
                    text = handle.read()
            except OSError:
                continue
            if compiled and compiled.search(text):
                present = True
                matches.append(os.path.relpath(path, root_dir))
                if len(matches) >= _MAX_MATCHES:
                    break
    return {"version": version, "present": present, "matches": matches,
            "files_checked": files_checked}


# ---------------------------------------------------------------------------
# Dynamic check (lab) — best effort, never fails the bisect
# ---------------------------------------------------------------------------

def _lab_reachable(lab_url, timeout=3):
    """Quick HTTP GET to the lab root. True only on a real HTTP reply."""
    status, _body = http_get(lab_url, timeout=timeout)
    return status != 0


def _dynamic_check(slug, version, probe, lab_url, work_root=None):
    """Install one version into the lab and run the probe there.

    Logs in as the lab admin (dummy lab accounts from config) to get a
    cookie jar, uploads the version zip via lab.install_plugin, then
    runs the single probe via probes.run_plan into a TEMP audit dir
    (never the real audit dir — run_plan writes dynamic.json).
    Returns {"ran": True, "verdict": ..., "status_code": ...} or
    {"ran": False, "reason": ...} — failure is always a reason, never
    an exception, so the caller can continue static-only.
    """
    try:
        from . import lab as lab_mod
        from . import probes as probes_mod
    except ImportError:
        import lab as lab_mod
        import probes as probes_mod
    if not _lab_reachable(lab_url):
        return {"ran": False,
                "reason": "lab %s not reachable — static-only bisection"
                          % lab_url}
    work_root = work_root or _TMP_ROOT
    zip_path = os.path.join(work_root, "%s-%s" % (slug, version),
                            slug + ".zip")
    if not os.path.exists(zip_path):
        return {"ran": False,
                "reason": "zip for %s %s not downloaded yet" % (slug,
                                                                 version)}
    cookie_dir = tempfile.mkdtemp(prefix="wp-audit-bisect-cookies-")
    try:
        admin_user, admin_pass = "labadmin", config.DUMMY_USERS.get(
            "labadmin", ("administrator", "lab-admin-pass"))[1]
        admin_jar = lab_mod.wp_login(lab_url, admin_user, admin_pass,
                                     cookie_dir)
    except Exception as exc:  # noqa: BLE001 — lab login is best effort
        return {"ran": False,
                "reason": "lab admin login failed: %s" % exc}
    cookies = {"administrator": admin_jar, "admin": admin_jar}
    try:
        sub_user, sub_pass = "labsub", config.DUMMY_USERS.get(
            "labsub", ("subscriber", "lab-sub-pass"))[1]
        cookies["subscriber"] = lab_mod.wp_login(lab_url, sub_user,
                                                 sub_pass, cookie_dir)
    except Exception:
        pass  # subscriber login is optional — unauth probes still run
    try:
        if not lab_mod.install_plugin(lab_url, admin_jar, zip_path):
            return {"ran": False,
                    "reason": "install_plugin failed for %s %s — see "
                              "manual steps printed above" % (slug,
                                                             version)}
    except Exception as exc:  # noqa: BLE001 — best effort
        return {"ran": False, "reason": "install_plugin error: %s" % exc}
    tmp_audit = tempfile.mkdtemp(prefix="wp-audit-bisect-dynamic-")
    try:
        probes_mod.run_plan(lab_url, [dict(probe)], [], tmp_audit,
                            cookies=cookies)
        dynamic = _read_json(os.path.join(tmp_audit, "dynamic.json")) or {}
        results = dynamic.get("probes") or []
        if not results:
            return {"ran": False, "reason": "probe produced no result"}
        first = results[0]
        return {"ran": True, "verdict": first.get("verdict"),
                "status_code": first.get("status_code"),
                "evidence": (first.get("evidence") or "")[:300]}
    except Exception as exc:  # noqa: BLE001 — best effort
        return {"ran": False, "reason": "run_plan error: %s" % exc}


# ---------------------------------------------------------------------------
# Bisection
# ---------------------------------------------------------------------------

def bisect(slug, target, audit_dir=None, pattern=None, dynamic=False,
           lab_url=None, kind="plugin", audits_dir="audits",
           work_root=None, quiet=False):
    """Run the bisection. Returns (result_dict, exit_code).

    Writes bisect.json + bisect.md into the audit dir. Exit code 0 on
    a completed bisection (including "present in all versions" and
    "not present in audited version" — those are answers, not errors);
    1 on setup errors (no versions, unknown target, download failure).
    """
    lab_url = lab_url or config.LAB_URL
    work_root = work_root or _TMP_ROOT
    try:
        audit_dir = resolve_audit_dir(slug, audit_dir, audits_dir)
    except ValueError as exc:
        print("bisect: %s" % exc)
        return {"error": str(exc)}, 1
    audited_version = _audited_version(audit_dir)
    if pattern:
        resolved = {"pattern": pattern, "kind": "explicit-pattern",
                    "source": "--pattern %r" % pattern, "probe": None,
                    "finding": None}
        file_exists = None
    else:
        if not target:
            print("bisect: need a finding/probe id or --pattern.")
            return {"error": "no target"}, 1
        try:
            resolved = resolve_target(slug, target, audit_dir)
        except ValueError as exc:
            print("bisect: %s" % exc)
            return {"error": str(exc)}, 1
        file_exists = resolved.get("file_exists")
    pattern = resolved["pattern"]
    if not quiet:
        print("Bisecting %s — target %s (%s)"
              % (slug, target or "explicit pattern", resolved["source"]))
        print("Audit dir: %s (audited version: %s)"
              % (audit_dir, audited_version or "?"))
    try:
        versions = get_versions(slug, kind=kind)
    except ValueError as exc:
        print("bisect: %s" % exc)
        return {"error": str(exc)}, 1
    # Only versions up to (and including) the audited version are in
    # range — later releases cannot have introduced the audited bug.
    if audited_version:
        in_range = [v for v in versions
                    if _version_key(v) <= _version_key(audited_version)]
        if audited_version not in in_range:
            in_range.append(audited_version)
            in_range.sort(key=_version_key)
    else:
        in_range = versions
    if not in_range:
        print("bisect: no versions in range for %s" % slug)
        return {"error": "no versions in range"}, 1
    oldest, newest = in_range[0], in_range[-1]
    if not quiet:
        print("Version range: %s .. %s (%d versions)"
              % (oldest, newest, len(in_range)))

    tested = {}  # version -> check_version result (cache, no re-download)

    def _test(version):
        if version not in tested:
            try:
                tested[version] = check_version(
                    slug, version, pattern=pattern,
                    file_exists=file_exists, kind=kind,
                    work_root=work_root)
            except OSError as exc:
                print("bisect: download/extract failed for %s %s: %s"
                      % (slug, version, exc))
                raise
            dyn = None
            if dynamic and resolved.get("probe"):
                dyn = _dynamic_check(slug, version, resolved["probe"],
                                     lab_url, work_root=work_root)
                if not dyn.get("ran") and not quiet:
                    print("  [dynamic] %s %s: %s"
                          % (slug, version, dyn.get("reason")))
                elif dyn.get("ran") and not quiet:
                    print("  [dynamic] %s %s: probe verdict %s "
                          "(HTTP %s)" % (slug, version, dyn.get("verdict"),
                                         dyn.get("status_code")))
            tested[version]["dynamic"] = dyn
            if not quiet:
                print("  %s: %s" % (version, "PRESENT" if
                                    tested[version]["present"]
                                    else "absent"))
        return tested[version]

    try:
        newest_result = _test(newest)
    except OSError as exc:
        return {"error": str(exc)}, 1
    result = {
        "tool": "wp-audit bisect",
        "slug": slug,
        "kind": kind,
        "target": target,
        "target_kind": resolved["kind"],
        "target_source": resolved["source"],
        "pattern": pattern,
        "file_exists_check": file_exists,
        "audit_dir": audit_dir,
        "audited_version": audited_version,
        "versions_in_range": in_range,
        "versions_tested": [],
        "introduced_in": None,
        "still_present_in": None,
        "conclusion": "",
        "dynamic_requested": bool(dynamic),
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }
    if not newest_result["present"]:
        # Pattern is NOT in the audited version — nothing to bisect.
        # (The finding may have been fixed already, or the pattern was
        # built from a snippet that does not match the shipped code.)
        result["versions_tested"] = [newest_result]
        result["conclusion"] = (
            "Pattern NOT present in audited version %s — nothing to "
            "bisect. The finding may already be fixed in the audited "
            "version, or the pattern does not match the shipped code."
            % newest)
        _write_outputs(audit_dir, result)
        if not quiet:
            print(result["conclusion"])
        return result, 0
    result["still_present_in"] = newest
    if len(in_range) == 1:
        result["introduced_in"] = newest
        result["versions_tested"] = [newest_result]
        result["conclusion"] = (
            "Only one version in range (%s) — introduced in %s, still "
            "present in %s." % (newest, newest, newest))
        _write_outputs(audit_dir, result)
        if not quiet:
            print(result["conclusion"])
        return result, 0
    try:
        oldest_result = _test(oldest)
    except OSError as exc:
        return {"error": str(exc)}, 1
    if oldest_result["present"]:
        result["introduced_in"] = None
        result["versions_tested"] = [tested[v] for v in in_range
                                     if v in tested]
        result["conclusion"] = (
            "Pattern present in ALL tested versions (oldest tested %s "
            "already has it) — introduced at or before %s, still "
            "present in %s." % (oldest, oldest, newest))
        _write_outputs(audit_dir, result)
        if not quiet:
            print(result["conclusion"])
        return result, 0
    # Classic binary search for the FIRST present version.
    # Invariant: in_range[lo] is absent, in_range[hi] is present.
    lo, hi = 0, len(in_range) - 1
    while hi - lo > 1:
        mid = (lo + hi) // 2
        try:
            mid_result = _test(in_range[mid])
        except OSError as exc:
            return {"error": str(exc)}, 1
        if mid_result["present"]:
            hi = mid
        else:
            lo = mid
    introduced = in_range[hi]
    result["introduced_in"] = introduced
    result["versions_tested"] = [tested[v] for v in in_range
                                 if v in tested]
    result["conclusion"] = (
        "Introduced in %s, still present in %s." % (introduced, newest))
    _write_outputs(audit_dir, result)
    if not quiet:
        print(result["conclusion"])
    return result, 0


def _write_outputs(audit_dir, result):
    """Write bisect.json + bisect.md into the audit dir."""
    with open(os.path.join(audit_dir, "bisect.json"), "w",
              encoding="utf-8") as handle:
        json.dump(result, handle, indent=2, ensure_ascii=False)
        handle.write("\n")
    lines = [
        "# Version bisection — %s" % result["slug"],
        "",
        "- Target: `%s` (%s)" % (result["target"] or "explicit pattern",
                                 result["target_kind"]),
        "- Source: %s" % result["target_source"],
        "- Pattern: `%s`" % (result["pattern"] or
                             "file-exists: %s"
                             % result.get("file_exists_check")),
        "- Audited version: %s" % (result["audited_version"] or "?"),
        "- Generated: %s" % result["generated_at"],
        "",
        "## Conclusion",
        "",
        result["conclusion"],
        "",
    ]
    if result.get("introduced_in"):
        lines.append("- Introduced in: **%s**"
                     % result["introduced_in"])
    if result.get("still_present_in"):
        lines.append("- Still present in: **%s**"
                     % result["still_present_in"])
    lines.append("")
    lines.append("## Versions tested")
    lines.append("")
    lines.append("| Version | Present | Matches | Dynamic |")
    lines.append("| --- | --- | --- | --- |")
    for entry in result["versions_tested"]:
        dyn = entry.get("dynamic") or {}
        dyn_text = ("-" if not result.get("dynamic_requested") else
                    ("%s (HTTP %s)" % (dyn.get("verdict"),
                                       dyn.get("status_code"))
                     if dyn.get("ran") else
                     "not run: %s" % (dyn.get("reason") or "?")))
        lines.append("| %s | %s | %s | %s |"
                     % (entry["version"],
                        "yes" if entry["present"] else "no",
                        ", ".join("`%s`" % m for m in
                                  entry.get("matches") or []) or "-",
                        dyn_text))
    lines.append("")
    lines.append("## Notes")
    lines.append("")
    lines.append("- Versions in range: %s."
                 % ", ".join(result["versions_in_range"]))
    lines.append("- Binary search assumes the pattern is monotonic "
                 "(once introduced, it stays present). If a version "
                 "reverted the code, the result is the FIRST version "
                 "where the pattern appears in this range, not a full "
                 "history.")
    if result.get("dynamic_requested"):
        lines.append("- Dynamic checks run the probe in the lab per "
                     "tested version when the lab is reachable; when "
                     "the lab is down, static-only results still stand.")
    lines.append("")
    with open(os.path.join(audit_dir, "bisect.md"), "w",
              encoding="utf-8") as handle:
        handle.write("\n".join(lines))
    return (os.path.join(audit_dir, "bisect.json"),
            os.path.join(audit_dir, "bisect.md"))


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

def build_bisect_parser():
    """Argparse parser for `wp-audit bisect` (used by cli.py wiring)."""
    parser = argparse.ArgumentParser(
        prog="wp-audit bisect",
        description="Find the version where a finding/probe pattern was "
                    "first introduced (binary search over wordpress.org "
                    "releases).")
    parser.add_argument("slug", help="wordpress.org plugin/theme slug")
    parser.add_argument("target", nargs="?",
                        help="finding id (e.g. S3) from an audit dir, or "
                             "probe id from data/probe_library.json")
    parser.add_argument("--audit-dir", default=None,
                        help="audit dir (default: latest audits/<slug>-*/)")
    parser.add_argument("--audits-dir", default="audits",
                        help="audit history dir (default: audits)")
    parser.add_argument("--pattern", default=None,
                        help="explicit regex pattern (overrides finding/"
                             "probe lookup)")
    parser.add_argument("--dynamic", action="store_true",
                        help="also run the probe in the lab per tested "
                             "version when the lab is reachable (probe "
                             "targets only; lab down = static-only + "
                             "warning)")
    parser.add_argument("--lab-url", default=None,
                        help="lab URL (default: %s)" % config.LAB_URL)
    parser.add_argument("--kind", default="plugin",
                        choices=["plugin", "theme"],
                        help="target kind (default: plugin)")
    parser.add_argument("--quiet", action="store_true",
                        help="less stdout output")
    return parser


def cmd_bisect(args):
    """CLI entry: `wp-audit bisect <slug> <target> [options]`.

    Accepts either an argparse.Namespace (as cli.py passes after
    parsing with build_bisect_parser) or a raw argv list (parsed here
    with build_bisect_parser). Returns an exit code (0 = done).
    """
    if isinstance(args, (list, tuple)):
        args = build_bisect_parser().parse_args(list(args))
    _result, code = bisect(
        slug=args.slug,
        target=getattr(args, "target", None),
        audit_dir=getattr(args, "audit_dir", None),
        pattern=getattr(args, "pattern", None),
        dynamic=bool(getattr(args, "dynamic", False)),
        lab_url=getattr(args, "lab_url", None),
        kind=getattr(args, "kind", "plugin"),
        audits_dir=getattr(args, "audits_dir", "audits"),
        quiet=bool(getattr(args, "quiet", False)),
    )
    return code


if __name__ == "__main__":
    import sys
    sys.exit(cmd_bisect(sys.argv[1:]))
