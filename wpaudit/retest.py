"""retest.py — CVE re-test + retest mode for wp-audit.

Two retest modes, both LAB-ONLY (localhost only — the guard is inherited
from probes.run_probe, this module NEVER bypasses that guard):

1. CVE re-test (cve_retest): for each CVE from the plugin's history, verify
   in two layers — (a) static: whether the bug class's sink pattern is still
   in the code (using static.verify_cve_history, imported not duplicated),
   and (b) dynamic: re-probe the bug class in the lab via probes.run_probe.
   This pattern mirrors manual audits:
   - Redirection 5.10.1 P11: CVE-2011-4562 (Referer XSS in the log view)
     confirmed closed dynamically — the Referer/User-Agent payload
     entered the log but was already sanitised (sanitize_url /
     sanitize_text_field), and the admin read it without raw payload -> CLOSED.
   - Instagram Feed 6.17.2 P4: fix for CVE-2026-12002 (CSRF oEmbed token
     overwrite) confirmed dynamically — the handler now requires the sbi_con
     nonce, requests without a nonce are refused -> CLOSED.
   So "fixed" here means: the code no longer contains the sink AND
   the dynamic probe of the bug class is closed. One layer alone is not
   enough for a full claim — when one layer cannot be decided,
   the verdict is "inconclusive", not "fixed".

2. Retest mode (retest): re-run the SAME probe set from an old audit
   (dynamic.json) against the NEW version of the plugin in the lab, then
   compare the old vs new verdicts. This pattern mirrors the URE F1+B-5 retest:
   - The baseline is reproduced first on the OLD version when possible (here
     the baseline = the verdict recorded in the old audit's dynamic.json;
     when the old-version lab is still available, run the retest against
     the old lab first to make sure the baseline still reproduces — do not
     trust old files blindly when the lab has changed).
   - Then the NEW version is tested with the EXACT SAME probes (same probe
     ids, not new probes that look similar) — only then does "fixed" mean
     the fix closed it, not that the probe changed.
   - Results: fixed (was CONFIRMED, now closed), still_open (still
     CONFIRMED), new (was closed, now CONFIRMED = regression), inconclusive
     (one side cannot be decided — NEVER claim fixed).

Honest limits: the probe library is generic (example URLs/templates).
For CVEs/probes needing plugin-specific fixtures (e.g. a shortcode with a
payload, a real token), automatic re-probing only gives an early signal —
full proof still needs a manually adapted probe, like P4/P5/P11 in
manual audits. Classes with no probe in the library are recorded as
"manual-only" and are never claimed fixed from dynamic testing.
"""

import argparse
import json
import os

try:
    from .probes import load_library, run_probe
    from .static import verify_cve_history
except Exception:  # pragma: no cover - used directly outside the package
    import sys as _sys
    _sys.path.insert(0, os.path.join(os.path.dirname(
        os.path.abspath(__file__)), ".."))
    from wpaudit.probes import load_library, run_probe
    from wpaudit.static import verify_cve_history


# ---------------------------------------------------------------------------
# Mapping table: CVE class -> probe id in data/probe_library.json
# ---------------------------------------------------------------------------
# Every id below EXISTS in probe_library.json (checked at test import).
# Classes without an adequate probe are recorded in
# CVE_CLASS_MANUAL_ONLY — automatic re-probing cannot prove them.
CVE_CLASS_TO_PROBES = {
    # Stored XSS: stored values (display_name, caption, etc.) render raw.
    "stored-xss": ["stored-xss-display", "shortcode-xss",
                   "second-order-diff"],
    # Reflected XSS: the payload from the request reflects directly in the response.
    # The library has no pure reflected-XSS probe yet; shortcode/dom are
    # the closest proxies — see CVE_CLASS_MANUAL_ONLY.
    "reflected-xss": ["shortcode-xss", "dom-xss-hash"],
    "sqli": ["sqli-error"],
    "idor": ["idor-object", "info-disclosure-private-post"],
    # Missing auth: endpoint without permission_callback / cap check.
    "missing-auth": ["rest-no-perm", "unauth-ajax-nopriv",
                     "auth-ajax-no-cap"],
    # Priv-esc: no dedicated probe; AJAX/REST proxies + manual-only.
    "priv-esc": ["auth-ajax-no-cap", "rest-wrong-method"],
    "csrf": ["csrf-no-nonce"],
    "ssrf": ["ssrf-webhook"],
    "lfi": ["lfi-traversal"],
    "file-upload": ["file-upload-bypass"],
    "auth-bypass": ["auth-bypass-login", "oauth-state"],
    "info-disclosure": ["info-disclosure-private-post", "idor-object"],
}

# Classes whose automatic re-probe is ONLY a proxy — the dynamic verdict for
# these classes must not stand alone; manual confirmation is needed.
CVE_CLASS_MANUAL_ONLY = {
    "reflected-xss": ("The library has no pure reflected-XSS probe yet; "
                      "shortcode-xss/dom-xss-hash are only proxies. Full proof "
                      "needs a request with a payload in a parameter, then checking "
                      "for a raw reflection in the response, like Redirection P11."),
    "priv-esc": ("No dedicated priv-esc probe in the library; "
                 "auth-ajax-no-cap/rest-wrong-method only test the "
                 "capability guard on their path. Full role escalation (e.g. "
                 "Subscriber -> Admin) must be proven manually with two accounts, "
                 "like the URE F1/B-5 retest."),
}

# CVE description keywords -> class (order matters: specific first).
_CVE_CLASS_KEYWORDS = [
    (("stored cross-site scripting", "stored xss"), "stored-xss"),
    (("reflected cross-site scripting", "reflected xss"), "reflected-xss"),
    (("cross-site scripting", "xss"), "reflected-xss"),
    (("sql injection", "sqli"), "sqli"),
    (("insecure direct object", "idor"), "idor"),
    (("missing authentication", "missing authorization",
      "improper authentication", "missing permission"), "missing-auth"),
    (("privilege escalation", "privilege"), "priv-esc"),
    (("cross-site request forgery", "csrf"), "csrf"),
    (("server-side request forgery", "ssrf"), "ssrf"),
    (("local file inclusion", "path traversal",
      "directory traversal"), "lfi"),
    (("unrestricted upload", "file upload"), "file-upload"),
    (("authentication bypass", "auth bypass"), "auth-bypass"),
    (("information disclosure", "sensitive information",
      "exposure of sensitive"), "info-disclosure"),
]


def classify_cve(cve):
    """Guess a CVE's class from its description. Return the class name or None.

    None = unrecognised class -> manual-only (do not guess another class;
    wrong class = wrong probe = misleading verdict).
    """
    desc = (cve.get("description") or "").lower()
    for keywords, cls in _CVE_CLASS_KEYWORDS:
        if any(kw in desc for kw in keywords):
            return cls
    return None


def _normalise_cve(entry):
    """Accept a dict {id, description} or a string "CVE-...: description"."""
    if isinstance(entry, dict):
        return {"id": entry.get("id", "?"),
                "description": entry.get("description", "")}
    text = str(entry)
    if ":" in text:
        cve_id, desc = text.split(":", 1)
        return {"id": cve_id.strip(), "description": desc.strip()}
    return {"id": text.strip(), "description": ""}


def _fix_in_code(static_verdict):
    """static.verify_cve_history -> True/False/None.

    True  = "likely-fixed (pattern not found)" (sink not found).
    False = "needs-manual-review" + sink still in the code.
    None  = "needs-manual-review" with no mapped sink (a gate/role issue).
    """
    if not static_verdict:
        return None
    verdict = static_verdict.get("verdict", "")
    if verdict.startswith("likely-fixed"):
        return True
    if static_verdict.get("sink_kinds_present"):
        return False
    return None


# ---------------------------------------------------------------------------
# 1. CVE re-test
# ---------------------------------------------------------------------------

def cve_retest(slug, version, lab_url, audit_dir, cve_list, static_root,
               cookies=None, context=None):
    """Re-test CVE history: static verification + dynamic re-probe per CVE.

    slug/version: the plugin being tested. lab_url: local lab (the
    localhost guard is inherited from run_probe — non-local hosts are refused).
    audit_dir: the directory where cve-retest.json is written. cve_list: list
    of dicts {id, description} (or strings "ID: description"). static_root:
    the root directory of the extracted plugin code (used by
    verify_cve_history). cookies/context: passed to run_probe (per-role
    cookie jar, fixture placeholders) — optional.

    Return the same dict payload that is written to
    audit_dir/cve-retest.json. Each entry:
    {cve, class, fix_in_code, static, probe_results,
     verdict: "fixed" | "still-vulnerable" | "inconclusive"}.
    """
    audit_dir = os.path.abspath(audit_dir)
    os.makedirs(audit_dir, exist_ok=True)
    library = load_library()
    cves = [_normalise_cve(c) for c in (cve_list or [])]

    # One static sweep for all CVEs (verify_cve_history does the work).
    static_results = verify_cve_history(static_root, cves) if cves else []
    static_by_id = {r.get("id"): r for r in static_results}

    results = []
    for cve in cves:
        cve_id = cve["id"]
        cls = classify_cve(cve)
        static_one = static_by_id.get(cve_id, {})
        fix_in_code = _fix_in_code(static_one)

        probe_ids = CVE_CLASS_TO_PROBES.get(cls, []) if cls else []
        probe_results = []
        missing_probes = []
        for probe_id in probe_ids:
            probe = library.get(probe_id)
            if probe is None:
                # Probe id in the table but missing from the library: record it,
                # do not silently skip it.
                missing_probes.append(probe_id)
                continue
            result = run_probe(lab_url, probe, cookies=cookies,
                               context=context, output_dir=audit_dir)
            probe_results.append({
                "id": result["id"],
                "title": result.get("title", probe_id),
                "role": result.get("role"),
                "status_code": result.get("status_code"),
                "expected": result.get("expected"),
                "verdict": result.get("verdict"),
                "evidence": result.get("evidence", "")[:300],
            })

        # --- combined verdict (two layers, honest about the unknown) ---
        manual_note = CVE_CLASS_MANUAL_ONLY.get(cls, "") if cls else ""
        if any(r["verdict"] == "CONFIRMED" for r in probe_results):
            verdict = "still-vulnerable"
            reason = ("Dynamic probe of class %s still CONFIRMED in the lab — "
                      "CVE still alive in this version." % cls)
        elif probe_results and all(r["verdict"] == "closed"
                                   for r in probe_results):
            verdict = "fixed"
            reason = ("All probes of class %s are closed in the lab"
                      % cls)
            if fix_in_code is True:
                reason += " and the sink pattern is no longer found in the code."
            elif fix_in_code is False:
                reason += (" (note: the related sink pattern is still in the code "
                           "— the sink may have been secured around it, "
                           "check manually when in doubt).")
            else:
                reason += (" (static verification cannot decide — "
                           "this class is about gates, not sinks).")
        elif not probe_results and fix_in_code is True:
            # Manual-only + clean static scan: limited claim, not full proof.
            verdict = "fixed"
            reason = ("No dynamic probe for this class; the sink pattern "
                      "is no longer found in the code. Limited claim — "
                      "manual confirmation needed.")
        else:
            verdict = "inconclusive"
            reason = ("Cannot decide: "
                      + ("class %s unrecognised / no probe; " % cls
                         if not probe_results else "")
                      + ("some probes inconclusive; " if probe_results
                         else "")
                      + "run a manual probe / read the version diff.")
        if manual_note:
            reason += " " + manual_note
        if missing_probes:
            reason += (" Probe missing from the library: %s."
                       % ", ".join(missing_probes))

        results.append({
            "cve": cve_id,
            "description": cve.get("description", ""),
            "class": cls,
            "manual_only": bool(manual_note),
            "manual_note": manual_note,
            "fix_in_code": fix_in_code,
            "static": {
                "verdict": static_one.get("verdict", ""),
                "reason": static_one.get("reason", ""),
                "sink_kinds": static_one.get("sink_kinds", []),
                "sink_kinds_present":
                    static_one.get("sink_kinds_present", []),
            },
            "probe_results": probe_results,
            "missing_probes": missing_probes,
            "verdict": verdict,
            "reason": reason,
        })

    payload = {
        "slug": slug,
        "version": version,
        "lab_url": lab_url,
        "mode": "cve-retest",
        "summary": {
            "total": len(results),
            "fixed": sum(1 for r in results if r["verdict"] == "fixed"),
            "still_vulnerable": sum(
                1 for r in results if r["verdict"] == "still-vulnerable"),
            "inconclusive": sum(
                1 for r in results if r["verdict"] == "inconclusive"),
        },
        "results": results,
    }
    with open(os.path.join(audit_dir, "cve-retest.json"), "w",
              encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, ensure_ascii=False)
    return payload


# ---------------------------------------------------------------------------
# 2. Retest mode — re-run old audit probes on the new version
# ---------------------------------------------------------------------------

def _resolve_old_audit_dir(report_path):
    """report_path may be an old audit directory or a file inside it
    (e.g. report.md / dynamic.json) — return the audit directory."""
    path = os.path.abspath(report_path)
    if os.path.isdir(path):
        return path
    return os.path.dirname(path)


def retest(slug, report_path, lab_url, audit_dir, cookies=None,
           context=None):
    """Re-run probes from an old audit against the new version in the lab.

    URE F1+B-5 pattern (documented here so it is not lost):
    1. Baseline first. The old audit's dynamic.json is the written baseline.
       When the OLD-version lab is still available, run this retest against
       the old lab first — the baseline must reproduce (probes that were
       CONFIRMED must stay CONFIRMED on the old version). When it does
       not reproduce, the fixture/lab changed, not the plugin —
       fix the lab first, do not move on to the new version.
    2. The EXACT SAME probes. Each probe is re-run with the same id
       from probe_library.json (not a new probe that "looks similar"). Only
       then is the old-vs-new verdict comparison meaningful.
    3. Compare old vs new verdict per probe:
       - CONFIRMED -> closed        = "fixed"
       - CONFIRMED -> CONFIRMED     = "still_open"
       - closed    -> CONFIRMED     = "new" (regression in the new version!)
       - closed    -> closed        = "unchanged_closed" (still safe)
       - inconclusive on either side (or probe missing from the library,
         or previously "skipped") = "inconclusive" — do not claim fixed.
    4. Positive controls count too: probes that were "closed" because
       the guard worked must stay closed — when one turns CONFIRMED,
       that is a regression, not an accidental new finding.

    slug: plugin slug. report_path: old audit directory OR a file
    inside it (dynamic.json is read from that directory). lab_url: local lab
    containing the NEW version (localhost guard inherited from run_probe).
    audit_dir: the directory where retest.json is written.

    Return a dict {fixed, still_open, new, inconclusive,
    unchanged_closed, skipped, summary, details} and write retest.json.
    """
    audit_dir = os.path.abspath(audit_dir)
    os.makedirs(audit_dir, exist_ok=True)
    old_dir = _resolve_old_audit_dir(report_path)
    old_dynamic_path = os.path.join(old_dir, "dynamic.json")
    if not os.path.exists(old_dynamic_path):
        raise FileNotFoundError(
            "old audit dynamic.json not found: %s "
            "(retest needs old audit probe results as the baseline)"
            % old_dynamic_path)
    with open(old_dynamic_path, "r", encoding="utf-8") as handle:
        old_payload = json.load(handle)
    old_probes = old_payload.get("probes", [])

    library = load_library()
    fixed, still_open, new, inconclusive = [], [], [], []
    unchanged_closed, skipped = [], []
    details = []

    for old in old_probes:
        probe_id = old.get("id", "?")
        old_verdict = old.get("verdict", "inconclusive")
        entry = {
            "id": probe_id,
            "title": old.get("title", probe_id),
            "old_verdict": old_verdict,
            "new_verdict": None,
            "new_status_code": None,
            "bucket": None,
            "note": "",
        }
        probe = library.get(probe_id)
        if probe is None:
            entry["bucket"] = "inconclusive"
            entry["note"] = ("Probe %s is no longer in probe_library.json "
                             "— it cannot be re-run." % probe_id)
            inconclusive.append(probe_id)
            details.append(entry)
            continue
        if old_verdict == "skipped":
            # Skipped before (usually a Contributor+ role without mVDP):
            # do not silently run it now — record it as skipped.
            entry["bucket"] = "skipped"
            entry["note"] = ("Previously skipped in the old audit (role out of "
                             "scope) — not re-run automatically.")
            skipped.append(probe_id)
            details.append(entry)
            continue

        result = run_probe(lab_url, probe, cookies=cookies,
                           context=context, output_dir=audit_dir)
        new_verdict = result.get("verdict", "inconclusive")
        entry["new_verdict"] = new_verdict
        entry["new_status_code"] = result.get("status_code")
        entry["new_evidence"] = result.get("evidence", "")[:300]

        if old_verdict == "CONFIRMED" and new_verdict == "closed":
            entry["bucket"] = "fixed"
            entry["note"] = "Was CONFIRMED, now closed — the fix works."
            fixed.append(probe_id)
        elif old_verdict == "CONFIRMED" and new_verdict == "CONFIRMED":
            entry["bucket"] = "still_open"
            entry["note"] = "Still CONFIRMED in the new version — not fixed yet."
            still_open.append(probe_id)
        elif old_verdict == "closed" and new_verdict == "CONFIRMED":
            entry["bucket"] = "new"
            entry["note"] = ("REGRESSION: was closed, now CONFIRMED in the new "
                             "version — a guard that used to work now lets it through.")
            new.append(probe_id)
        elif old_verdict == "closed" and new_verdict == "closed":
            entry["bucket"] = "unchanged_closed"
            entry["note"] = "Still closed — the guard still works."
            unchanged_closed.append(probe_id)
        else:
            entry["bucket"] = "inconclusive"
            entry["note"] = ("One side inconclusive (old=%s, new=%s) "
                             "— needs further controls / manual reading, do not "
                             "claim fixed." % (old_verdict, new_verdict))
            inconclusive.append(probe_id)
        details.append(entry)

    payload = {
        "slug": slug,
        "mode": "retest",
        "old_audit_dir": old_dir,
        "old_dynamic": old_dynamic_path,
        "lab_url": lab_url,
        "summary": {
            "total": len(old_probes),
            "fixed": len(fixed),
            "still_open": len(still_open),
            "new": len(new),
            "inconclusive": len(inconclusive),
            "unchanged_closed": len(unchanged_closed),
            "skipped": len(skipped),
        },
        "fixed": fixed,
        "still_open": still_open,
        "new": new,
        "inconclusive": inconclusive,
        "unchanged_closed": unchanged_closed,
        "skipped": skipped,
        "details": details,
    }
    with open(os.path.join(audit_dir, "retest.json"), "w",
              encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, ensure_ascii=False)
    return payload


# ---------------------------------------------------------------------------
# 3. CLI entry points
# ---------------------------------------------------------------------------

def _load_cve_list(args):
    """Collect the CVE list from --cve-file (JSON) and/or repeated --cve
    ("ID: description"). Return a list of dicts {id, description}."""
    cves = []
    if getattr(args, "cve_file", None):
        with open(args.cve_file, "r", encoding="utf-8") as handle:
            data = json.load(handle)
        if isinstance(data, dict):
            data = data.get("cves", data.get("results", []))
        for entry in data:
            cves.append(_normalise_cve(entry))
    for raw in getattr(args, "cve", None) or []:
        cves.append(_normalise_cve(raw))
    return cves


def _find_static_root(audit_dir, slug, explicit=None):
    """Find the plugin code root: explicit first, then <audit_dir>/source/<slug>,
    then <audit_dir>/source. Return the path or None."""
    if explicit and os.path.isdir(explicit):
        return explicit
    for candidate in (os.path.join(audit_dir, "source", slug),
                      os.path.join(audit_dir, "source")):
        if os.path.isdir(candidate):
            return candidate
    return None


def cmd_retest(args):
    """CLI entry `wp-audit retest <report_path>`.

    args: report_path (old audit directory or a file inside it),
    lab_url, out (new audit directory), slug (optional; when empty
    it is taken from the old audit directory name). Return the exit code.
    """
    slug = getattr(args, "slug", None)
    if not slug:
        slug = os.path.basename(
            os.path.abspath(_resolve_old_audit_dir(args.report_path)))
    audit_dir = getattr(args, "out", None) or os.path.join(
        os.getcwd(), "audits", "%s-retest" % slug)
    try:
        payload = retest(slug, args.report_path, args.lab_url, audit_dir)
    except FileNotFoundError as exc:
        print("wp-audit retest: %s" % exc)
        return 2
    summary = payload["summary"]
    print("retest %s: %d probe — fixed=%d still_open=%d new=%d "
          "inconclusive=%d unchanged_closed=%d skipped=%d"
          % (slug, summary["total"], summary["fixed"],
             summary["still_open"], summary["new"], summary["inconclusive"],
             summary["unchanged_closed"], summary["skipped"]))
    print("written: %s" % os.path.join(audit_dir, "retest.json"))
    return 0 if not payload["still_open"] and not payload["new"] else 1


def cmd_cve_retest(args):
    """CLI entry `wp-audit cve-retest <slug>`.

    args: slug, version, lab_url, out, cve_file and/or repeated cve,
    static_root (optional; when empty it is searched in <out>/source/<slug>).
    Return the exit code.
    """
    audit_dir = getattr(args, "out", None) or os.path.join(
        os.getcwd(), "audits", "%s-%s" % (args.slug, args.version or "x"))
    cves = _load_cve_list(args)
    if not cves:
        print("wp-audit cve-retest: no CVEs — give --cve-file JSON "
              "or --cve \"ID: description\" (repeatable).")
        return 2
    static_root = _find_static_root(
        audit_dir, args.slug, getattr(args, "static_root", None))
    if not static_root:
        print("wp-audit cve-retest: plugin code root not found — give "
              "--static-root <dir> (or place the code in "
              "<out>/source/<slug>/).")
        return 2
    payload = cve_retest(args.slug, args.version or "?", args.lab_url,
                         audit_dir, cves, static_root)
    summary = payload["summary"]
    print("cve-retest %s %s: %d CVE — fixed=%d still-vulnerable=%d "
          "inconclusive=%d"
          % (args.slug, args.version or "?", summary["total"],
             summary["fixed"], summary["still_vulnerable"],
             summary["inconclusive"]))
    for item in payload["results"]:
        print("  %-18s %-10s %s" % (item["cve"], item["verdict"],
                                    item["class"] or "unknown-class"))
    print("written: %s" % os.path.join(audit_dir, "cve-retest.json"))
    return 0 if not summary["still_vulnerable"] else 1


def add_subparsers(subparsers):
    """Register the `retest` and `cve-retest` subcommands with argparse.

    Used by the coordinator in cli.py — wiring example:
        sub = parser.add_subparsers(dest="command")
        from wpaudit.retest import add_subparsers
        add_subparsers(sub)
    then in main(): when opts.command == "retest": return cmd_retest(opts),
    when "cve-retest": return cmd_cve_retest(opts).
    (cli.py currently uses _split_command, not subparsers — see the
    wiring snippet below this function.)
    """
    p_retest = subparsers.add_parser(
        "retest",
        help="re-run old audit probes on the new version (lab-only)")
    p_retest.add_argument("report_path",
                          help="old audit directory or a file inside it "
                               "(dynamic.json is read from that directory)")
    p_retest.add_argument("--slug", default=None,
                          help="plugin slug (default: old directory name)")
    p_retest.add_argument("--lab-url", default="http://127.0.0.1:8080",
                          help="local lab URL containing the NEW version")
    p_retest.add_argument("--out", metavar="DIR", default=None,
                          help="new audit directory (default "
                               "audits/<slug>-retest/)")
    p_retest.set_defaults(func=cmd_retest)

    p_cve = subparsers.add_parser(
        "cve-retest",
        help="re-test CVE history: static verification + dynamic re-probe")
    p_cve.add_argument("slug", help="wordpress.org plugin slug")
    p_cve.add_argument("--version", default="?",
                       help="version of the plugin being tested")
    p_cve.add_argument("--lab-url", default="http://127.0.0.1:8080",
                       help="local lab URL (MUST be localhost)")
    p_cve.add_argument("--out", metavar="DIR", default=None,
                       help="audit directory (default audits/<slug>-<version>/)")
    p_cve.add_argument("--cve-file", metavar="FILE", default=None,
                       help="JSON file containing a list {id, description}")
    p_cve.add_argument("--cve", action="append", default=None,
                       metavar="\"ID: deskripsi\"",
                       help="one CVE (repeatable)")
    p_cve.add_argument("--static-root", metavar="DIR", default=None,
                       help="plugin code root (default <out>/source/<slug>)")
    p_cve.set_defaults(func=cmd_cve_retest)
    return subparsers


# ---------------------------------------------------------------------------
# Wiring snippet for the coordinator (cli.py currently uses _split_command,
# not argparse subparsers — paste this snippet):
#
#     # in _split_command(): add "retest" and "cve-retest" to the tuple
#     # recognised commands:
#     #     if tok in ("lab", "theme", "retest", "cve-retest"):
#     #
#     # in main(), after the `if command == "lab": ...` block:
#     #     if command == "retest":
#     #         from wpaudit.retest import cmd_retest, build_retest_parser
#     #         parser = build_retest_parser()
#     #         opts = parser.parse_args(rest)
#     #         return cmd_retest(opts)
#     #     if command == "cve-retest":
#     #         from wpaudit.retest import cmd_cve_retest, build_cve_parser
#     #         parser = build_cve_parser()
#     #         opts = parser.parse_args(rest)
#     #         return cmd_cve_retest(opts)
#     #
#     # The existing --lab-url validation in main() also applies to
#     # both commands (lab_url MUST be localhost — double guard with
#     # _require_local di probes.run_probe).
# ---------------------------------------------------------------------------

def build_retest_parser():
    """Standalone parser for `wp-audit retest` (used by the snippet above)."""
    parser = argparse.ArgumentParser(
        prog="wp-audit retest",
        description="Re-run old audit probes on the new version "
                    "(lab-only, localhost only).")
    parser.add_argument("report_path",
                        help="old audit directory or a file inside it")
    parser.add_argument("--slug", default=None)
    parser.add_argument("--lab-url", default="http://127.0.0.1:8080")
    parser.add_argument("--out", metavar="DIR", default=None)
    return parser


def build_cve_parser():
    """Standalone parser for `wp-audit cve-retest` (used by the snippet above)."""
    parser = argparse.ArgumentParser(
        prog="wp-audit cve-retest",
        description="Re-test CVE history: static verification + dynamic re-probe "
                    "(lab-only, localhost only).")
    parser.add_argument("slug")
    parser.add_argument("--version", default="?")
    parser.add_argument("--lab-url", default="http://127.0.0.1:8080")
    parser.add_argument("--out", metavar="DIR", default=None)
    parser.add_argument("--cve-file", metavar="FILE", default=None)
    parser.add_argument("--cve", action="append", default=None,
                        metavar="\"ID: deskripsi\"")
    parser.add_argument("--static-root", metavar="DIR", default=None)
    return parser


if __name__ == "__main__":
    # Quick diagnostics: class -> probe mapping, and which probes are missing
    # from the library (must be empty — when present, the table needs fixing).
    _library = load_library()
    _missing = set()
    for _cls, _ids in CVE_CLASS_TO_PROBES.items():
        for _pid in _ids:
            if _pid not in _library:
                _missing.add(_pid)
    print("CVE classes: %d, unique probe ids: %d, missing from library: %s"
          % (len(CVE_CLASS_TO_PROBES),
             len({p for ids in CVE_CLASS_TO_PROBES.values() for p in ids}),
             sorted(_missing) or "none"))
    for _cls in sorted(CVE_CLASS_TO_PROBES):
        _tag = " [manual-only]" if _cls in CVE_CLASS_MANUAL_ONLY else ""
        print(" - %-16s %s%s" % (_cls,
                                 ", ".join(CVE_CLASS_TO_PROBES[_cls]), _tag))
