"""h1ready.py — HackerOne readiness checker (spec #11, P1).

`wp-audit h1-ready <finding-folder>` or
`wp-audit h1-ready <slug> <finding-id> [--program automattic]`

Checklist BEFORE drafting a HackerOne report — it never drafts or
submits anything, it only says whether the finding is ready:

(a) program scope gate — fires FIRST, before the trial budget:
    HackerOne mode covers WordPress plugins that run in the local lab
    only (example: Automattic). Airbnb, PayPal, Shopify, GitLab and
    any unknown non-WordPress-plugin program are auto-rejected;
(b) trial-report budget — reads the trial tracker state via
    wpaudit/hackerone.py when importable (allowance remaining; warns
    when 0 are left / a 90-day pause is active);
(c) scope match — the finding's target vs the chosen program's scope
    (program data from hackerone.py when available; a small built-in
    scope table otherwise). For Automattic, only Automattic-maintained
    plugins/themes are in scope — a generic Patchstack plugin is NOT
    in scope there, and the checker says so honestly instead of
    waving it through;
(d) duplicate check — CVE history + Patchstack counts for the slug
    from the audit's fetch.json (no network);
(e) evidence completeness — poc.md, documentation.md, manual-test.md,
    technique.md exist in the finding folder; lab-confirmed status;
    CVSS present.

Output: a PASS / FAIL / WARN checklist + overall verdict READY /
NOT READY + what is missing. Exit code 0 when READY, 1 when NOT
READY, 2 on usage errors.
"""

import glob
import json
import os

__all__ = ["check_readiness", "render_checklist", "cmd_h1ready",
           "build_h1ready_parser"]

# Finding-folder files that must exist for a complete report.
REQUIRED_FILES = ("poc.md", "documentation.md", "manual-test.md",
                  "technique.md")

# WordPress plugins/themes maintained by Automattic (snapshot
# 2026-12-04, hackerone.py PROGRAMS + shortlist-starter.md). Only
# these slugs are in scope for the Automattic program; any other WP
# plugin slug is out of scope there. This list is deliberately short
# — when in doubt the checker says "verify manually", never "in scope".
AUTOMATTIC_SLUGS = {
    "jetpack", "woocommerce", "akismet", "crowdsignal",
    "vaultpress", "wp-super-cache", "sensei-lms",
}

# Non-WordPress programs: a WordPress plugin finding is out of scope
# for them (their scope is their own web/API). The checker reports
# that directly instead of guessing.
NON_WP_PROGRAMS = ("airbnb", "paypal", "shopify", "gitlab")

# WordPress-plugin programs allowed in HackerOne mode (mirrors
# hackerone.py WP_PLUGIN_PROGRAMS; used when that module cannot be
# imported). Unknown programs are rejected unless explicitly added
# here AND in hackerone.py PROGRAMS as a WP-plugin program.
WP_PLUGIN_PROGRAMS = ("automattic",)


def _out_of_scope_message(program):
    """Clear rejection message for a non-WordPress-plugin program."""
    return ("HackerOne mode in wp-audit covers WordPress plugins that "
            "run in the local lab only (e.g. Automattic). %r is out of "
            "scope for this tool." % program)


def _check_program_gate(program):
    """(status, detail) for the WP-plugin-only program gate.

    Fires BEFORE the trial-budget check: non-WordPress-plugin
    programs (Airbnb, PayPal, Shopify, GitLab) and unknown programs
    are rejected outright. Uses hackerone.py's gate when importable,
    otherwise the local WP_PLUGIN_PROGRAMS list.
    """
    prog = str(program or "automattic").strip().lower()
    try:
        from . import hackerone as _h1_mod
    except Exception:
        if prog in WP_PLUGIN_PROGRAMS:
            return ("pass", "%s is a WordPress-plugin program — in "
                            "scope for HackerOne mode." % prog)
        return ("fail", _out_of_scope_message(prog))
    try:
        _h1_mod.check_program_scope(prog)
    except Exception as exc:
        return ("fail", str(exc))
    return ("pass", "%s is a WordPress-plugin program — in scope for "
                    "HackerOne mode." % prog)


def _load_json(path):
    """Load a JSON file; return None when missing or broken."""
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return None


def _finding_meta(folder):
    """finding.json in a finding folder, or {} when absent."""
    data = _load_json(os.path.join(folder, "finding.json"))
    return data if isinstance(data, dict) else {}


def _find_audit_dir(slug, audits_dir="audits"):
    """Newest audits/<slug>-*/ dir, or None."""
    candidates = sorted(
        d for d in glob.glob(os.path.join(audits_dir or "audits",
                                          "%s-*" % slug))
        if os.path.isdir(d))
    return candidates[-1] if candidates else None


def resolve_finding_folder(targets, audits_dir="audits"):
    """Resolve the finding folder from CLI targets.

    One target that is an existing dir -> that folder. Two targets
    (<slug> <finding-id>) -> search results-<slug>/*/finding-id under
    the cwd and next to audits/. Returns (folder, error-or-None).
    """
    if len(targets) == 1 and os.path.isdir(targets[0]):
        return os.path.abspath(targets[0]), None
    if len(targets) == 2:
        slug, finding_id = targets
        search_roots = [os.path.join(os.getcwd(), "results-%s" % slug),
                        os.path.join(audits_dir or "audits",
                                     "results-%s" % slug)]
        # Also: results-<slug> next to the audits dir.
        parent = os.path.dirname(os.path.abspath(audits_dir or "audits"))
        search_roots.append(os.path.join(parent, "results-%s" % slug))
        for root in search_roots:
            for level in ("low", "medium", "high", "critical",
                          "zero-day"):
                candidate = os.path.join(root, level, finding_id)
                if os.path.isdir(candidate):
                    return os.path.abspath(candidate), None
        return None, ("finding folder not found: results-%s/*/%s "
                      "(looked in %s)"
                      % (slug, finding_id, ", ".join(search_roots)))
    return None, ("need <finding-folder> or <slug> <finding-id>")


def _check_trial_budget(trials_path):
    """(status, detail) for the trial-report budget check."""
    try:
        from . import hackerone as _h1_mod
        info = _h1_mod.allowance(state_path=trials_path)
    except Exception as exc:
        return ("warn", "trial tracker unreadable (%s) — verify the "
                        "remaining trial reports in the HackerOne "
                        "submission banner manually." % exc)
    if info.get("paused"):
        return ("fail", "90-day pause ACTIVE until %s — do NOT submit "
                        "any trial report." % info.get("pause_until"))
    remaining = info.get("remaining", 0)
    if remaining <= 0:
        return ("fail", "trial-report budget is 0 of %s — submitting "
                        "would start the 90-day pause." % info.get(
                            "allowance_max", 3))
    if remaining == 1:
        return ("warn", "only 1 trial report left of %s — spend it "
                        "only on a high-confidence report."
                        % info.get("allowance_max", 3))
    return ("pass", "%d of %d trial reports remaining."
            % (remaining, info.get("allowance_max", 3)))


def _check_scope(slug, program):
    """(status, detail) for the scope-match check."""
    prog = str(program or "automattic").strip().lower()
    if prog == "automattic":
        if slug and slug.lower() in AUTOMATTIC_SLUGS:
            return ("pass", "%s is Automattic-maintained — in scope "
                            "for Automattic." % slug)
        return ("fail", "%s is not a known Automattic-maintained "
                        "plugin/theme — a generic Patchstack plugin is "
                        "OUT of scope for Automattic. Re-read the "
                        "program scope tab before drafting."
                        % (slug or "?"))
    if prog in NON_WP_PROGRAMS:
        return ("fail", _out_of_scope_message(prog))
    # Unknown program: rejected unless explicitly added as a
    # WordPress-plugin program (gate in hackerone.py switch_scope).
    try:
        from . import hackerone as _h1_mod
    except Exception:
        return ("fail", _out_of_scope_message(prog))
    try:
        rules = _h1_mod.switch_scope(prog)
    except Exception as exc:
        return ("fail", str(exc))
    return ("warn", "program %s known (%s) — verify the target "
                    "against its scope tab manually; the checker "
                    "has no slug-level scope data for it."
                    % (rules["name"], rules["url"]))


def _check_duplicate(audit_dir, slug):
    """(status, detail) for the duplicate check (fetch.json, offline)."""
    if not audit_dir:
        return ("warn", "no audit dir found for %s — duplicate check "
                        "skipped; run it from the audit data before "
                        "drafting." % (slug or "?"))
    fetch = _load_json(os.path.join(audit_dir, "fetch.json"))
    if not isinstance(fetch, dict):
        return ("warn", "fetch.json missing in %s — CVE/Patchstack "
                        "counts unknown; check duplicates manually."
                        % audit_dir)
    ps = fetch.get("patchstack") or {}
    cves = fetch.get("cves") or fetch.get("cve_history") or []
    present = ps.get("present")
    patched = ps.get("patched")
    detail = ("Patchstack: %s present / %s patched; %d CVE history "
              "entries in fetch.json."
              % (present if present is not None else "?",
                 patched if patched is not None else "?",
                 len(cves) if isinstance(cves, list) else 0))
    if isinstance(present, int) and present > 0:
        return ("warn", detail + " There are existing Patchstack "
                        "entries for this slug — compare class + "
                        "version range manually before drafting.")
    return ("pass", detail + " No Patchstack entries recorded.")


def _check_evidence(folder, meta):
    """(status, detail, missing) for evidence completeness."""
    missing = [name for name in REQUIRED_FILES
               if not os.path.isfile(os.path.join(folder, name))]
    if missing:
        return ("fail", "missing evidence files: %s"
                % ", ".join(missing), missing)
    return ("pass", "all 4 evidence files present "
                    "(poc.md, documentation.md, manual-test.md, "
                    "technique.md).", [])


def _check_lab_confirmed(folder, meta, audit_dir):
    """(status, detail) for lab-confirmed + CVSS presence."""
    cvss = meta.get("cvss_score")
    if cvss is None:
        # CVSS may live in documentation.md instead of finding.json.
        doc = os.path.join(folder, "documentation.md")
        try:
            with open(doc, "r", encoding="utf-8",
                      errors="replace") as handle:
                text = handle.read()
            if "CVSS" in text and any(ch.isdigit() for ch in text):
                cvss = "in documentation.md"
        except OSError:
            pass
    confirmed = None
    if isinstance(meta.get("lab_confirmed"), bool):
        confirmed = meta.get("lab_confirmed")
    elif meta.get("decision"):
        # PARK is static-only (parked, not lab-confirmed) — only
        # SUBMIT-CANDIDATE and DISCLOSE-TO-VENDOR prove a lab
        # confirmation (see verdict.py decision values).
        confirmed = str(meta.get("decision")).upper() in (
            "SUBMIT-CANDIDATE", "DISCLOSE-TO-VENDOR")
    if audit_dir and confirmed is None:
        verdict = _load_json(os.path.join(audit_dir, "verdict.json"))
        if isinstance(verdict, dict):
            decisions = verdict.get("decisions")
            if isinstance(decisions, list):
                confirmed = any(
                    isinstance(d, dict)
                    and str(d.get("decision")).upper() in (
                        "SUBMIT-CANDIDATE", "DISCLOSE-TO-VENDOR")
                    and d.get("lab_confirmed") is not False
                    for d in decisions)
            elif verdict.get("decision"):
                confirmed = str(verdict.get("decision")).upper() in (
                    "SUBMIT-CANDIDATE", "DISCLOSE-TO-VENDOR")
    problems = []
    if confirmed is not True:
        problems.append("lab-confirmed status not established")
    if cvss is None:
        problems.append("no CVSS score found")
    if problems:
        return ("fail", "; ".join(problems) + ".")
    return ("pass", "lab-confirmed, CVSS %s." % cvss)


def check_readiness(targets, program="automattic", audits_dir="audits",
                    trials_path=None):
    """Run the full checklist. Returns a dict with checks + verdict.

    ``targets``: [<finding-folder>] or [<slug>, <finding-id>].
    Each check is {"name": ..., "status": pass|fail|warn,
    "detail": ...}. Verdict is READY only when no check fails.
    """
    folder, error = resolve_finding_folder(targets, audits_dir)
    if error:
        return {"verdict": "NOT READY", "error": error, "checks": [],
                "folder": None, "program": program}
    meta = _finding_meta(folder)
    # Slug: from finding.json, else from the folder path
    # (results-<slug>/<level>/<id>).
    slug = meta.get("slug") or meta.get("plugin_slug")
    if not slug:
        parts = os.path.abspath(folder).split(os.sep)
        for i, part in enumerate(parts):
            if part.startswith("results-"):
                slug = part[len("results-"):]
                break
    audit_dir = _find_audit_dir(slug, audits_dir) if slug else None
    checks = []
    # Program scope gate FIRST — before the trial-budget check.
    status, detail = _check_program_gate(program)
    checks.append({"name": "program scope gate (%s)" % program,
                   "status": status, "detail": detail})
    status, detail = _check_trial_budget(trials_path)
    checks.append({"name": "trial-report budget", "status": status,
                   "detail": detail})
    status, detail = _check_scope(slug, program)
    checks.append({"name": "scope match (%s)" % program, "status": status,
                   "detail": detail})
    status, detail = _check_duplicate(audit_dir, slug)
    checks.append({"name": "duplicate check (offline, fetch.json)",
                   "status": status, "detail": detail})
    status, detail, _missing = _check_evidence(folder, meta)
    checks.append({"name": "evidence completeness", "status": status,
                   "detail": detail})
    status, detail = _check_lab_confirmed(folder, meta, audit_dir)
    checks.append({"name": "lab-confirmed + CVSS", "status": status,
                   "detail": detail})
    failed = [c for c in checks if c["status"] == "fail"]
    warned = [c for c in checks if c["status"] == "warn"]
    verdict = "NOT READY" if failed else "READY"
    return {"verdict": verdict, "error": None, "checks": checks,
            "folder": folder, "slug": slug, "program": program,
            "audit_dir": audit_dir,
            "failed": [c["name"] for c in failed],
            "warned": [c["name"] for c in warned]}


def render_checklist(result):
    """Render the checklist as plain text."""
    lines = ["== HackerOne readiness — %s ==" % result.get("program",
                                                           "automattic")]
    if result.get("folder"):
        lines.append("Finding folder: %s" % result["folder"])
    if result.get("error"):
        lines.append("ERROR: %s" % result["error"])
        lines.append("Verdict: NOT READY")
        return "\n".join(lines)
    for check in result["checks"]:
        mark = {"pass": "[PASS]", "fail": "[FAIL]",
                "warn": "[WARN]"}.get(check["status"], "[?]")
        lines.append("%s %-32s %s" % (mark, check["name"],
                                      check["detail"]))
    lines.append("")
    lines.append("Verdict: %s" % result["verdict"])
    if result["verdict"] == "READY":
        if result.get("warned"):
            lines.append("Warnings to clear before drafting: %s"
                         % ", ".join(result["warned"]))
        lines.append("Ready to draft a HackerOne report (drafting and "
                     "submitting are still manual — this tool never "
                     "submits).")
    else:
        lines.append("Missing / blocking: %s"
                     % ", ".join(result["failed"]))
    return "\n".join(lines)


def build_h1ready_parser():
    """Argparse parser for `wp-audit h1-ready ...`."""
    import argparse
    parser = argparse.ArgumentParser(prog="wp-audit h1-ready")
    parser.add_argument("target", nargs="+",
                        help="<finding-folder> or <slug> <finding-id>")
    parser.add_argument("--program", default="automattic")
    parser.add_argument("--audits-dir", default="audits")
    parser.add_argument("--trials", default=None,
                        help="trial tracker state file "
                             "(default: data/hackerone_trials.json)")
    return parser


def cmd_h1ready(args):
    """Handler CLI `wp-audit h1-ready` (return exit code)."""
    if isinstance(args, (list, tuple)):
        args = build_h1ready_parser().parse_args(list(args))
    targets = getattr(args, "target", None) or []
    if not (1 <= len(targets) <= 2):
        print("h1-ready: need <finding-folder> or <slug> <finding-id>.")
        print("  wp-audit h1-ready results-<slug>/medium/<id> "
              "[--program automattic]")
        return 2
    result = check_readiness(
        list(targets),
        program=getattr(args, "program", None) or "automattic",
        audits_dir=getattr(args, "audits_dir", None) or "audits",
        trials_path=getattr(args, "trials", None))
    print(render_checklist(result))
    return 0 if result["verdict"] == "READY" else 1


# ---------------------------------------------------------------------------
# cli.py wiring snippet — h1-ready command (for the coordinator;
# do NOT paste this module into cli.py, only the snippet):
#
#   def _cmd_h1ready(rest, cfg):
#       try:
#           from . import h1ready as h1ready_mod
#       except ImportError:
#           print("h1-ready: h1ready module not available.")
#           return 2
#       parser = h1ready_mod.build_h1ready_parser()
#       return h1ready_mod.cmd_h1ready(parser.parse_args(rest))
#
# And in _COMMAND_HANDLERS add:  "h1-ready": _cmd_h1ready,
# ---------------------------------------------------------------------------


if __name__ == "__main__":
    raise SystemExit(cmd_h1ready(build_h1ready_parser().parse_args()))
