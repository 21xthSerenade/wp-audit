"""autopilot.py — `wp-audit autopilot` (spec #9, P1, real in v1).

Non-interactive end-to-end chain, driven by settings:

  1. hunt   — build a shortlist for one category + count
              (hunt.build_category_shortlist).
  2. queue  — audit the shortlisted slugs one by one
              (queue.run_queue, one-plugin-per-run, never parallel).
  3. retest — for each audit that produced findings, re-run its probes
              via the retest module IF importable and IF a lab is
              reachable. Best effort only: any failure is logged and
              autopilot continues. Retest is skipped entirely on a
              static-only run (no lab phase, so nothing to re-run).
  4. notify — end summary via telegram.notify_transient (a NON-finding
              notification, so it auto-deletes). Never a permanent
              finding notification: findings found here are reported
              by the audit itself (notify_finding), not by autopilot.

No input() anywhere — autopilot never waits for a human. Exit codes:
0 = all targets audited (even if some produced findings — findings
are a result, not a failure), 1 = at least one target failed,
2 = usage error (bad category / count / hunt or queue blew up
before any audit ran).

Static-only resolution: --static-only on the command line wins;
otherwise the tool config value queue.static_only is used
(toolconfig, default False).

Python 3.8+ stdlib only. Comments in simple English.
"""

import argparse
import datetime
import glob
import json
import os

__all__ = ["run_autopilot", "cmd_autopilot", "build_autopilot_parser",
           "render_autopilot_summary"]

# Severity order, heaviest first (for the summary table).
_SEVERITY_ORDER = ("critical", "zero-day", "high", "medium", "low")


def _level_of(finding):
    """Severity level of one finding dict (best effort)."""
    if not isinstance(finding, dict):
        return "low"
    for key in ("severity", "level"):
        value = str(finding.get(key) or "").lower()
        if value in _SEVERITY_ORDER:
            return value
    score = finding.get("cvss_score")
    try:
        score = float(score) if score is not None else None
    except (TypeError, ValueError):
        score = None
    if score is None:
        return "low"
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "low"


def _load_json_file(path):
    """Load JSON; None when missing or broken (never raises)."""
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return None


def _latest_audit_dir(slug, audits_dir):
    """Newest audits/<slug>-*/ dir (by name, newest version last)."""
    try:
        names = sorted(
            d for d in os.listdir(audits_dir)
            if d.startswith(slug + "-")
            and os.path.isdir(os.path.join(audits_dir, d)))
    except OSError:
        return None
    if not names:
        return None
    return os.path.join(audits_dir, names[-1])


def _findings_by_level(slug, audits_dir):
    """Count findings per severity level from the latest audit.json.

    Falls back to verdict.json decisions when audit.json has no
    findings list. Returns {} when nothing readable exists.
    """
    audit_dir = _latest_audit_dir(slug, audits_dir)
    if not audit_dir:
        return {}
    audit = _load_json_file(os.path.join(audit_dir, "audit.json"))
    levels = {}
    if isinstance(audit, dict):
        findings = audit.get("findings")
        if isinstance(findings, list):
            for finding in findings:
                level = _level_of(finding)
                levels[level] = levels.get(level, 0) + 1
            return levels
    verdict = _load_json_file(os.path.join(audit_dir, "verdict.json"))
    decisions = []
    if isinstance(verdict, dict):
        raw = verdict.get("decisions")
        if isinstance(raw, list):
            decisions = raw
        elif verdict.get("decision"):
            decisions = [verdict]
    elif isinstance(verdict, list):
        decisions = verdict
    for item in decisions:
        if isinstance(item, dict):
            finding = item.get("finding")
            level = _level_of(finding if isinstance(finding, dict)
                              else item)
            levels[level] = levels.get(level, 0) + 1
    return levels


def _config_static_only():
    """queue.static_only from the tool config (default False)."""
    try:
        from . import toolconfig as _toolconfig
        config = _toolconfig.load_tool_config()
        queue_cfg = config.get("queue") or {}
        return bool(queue_cfg.get("static_only", False))
    except Exception:
        return False


def _lab_url():
    """Lab URL from the tool config (default localhost:8080)."""
    try:
        from . import toolconfig as _toolconfig
        config = _toolconfig.load_tool_config()
        return config.get("lab_url") or "http://127.0.0.1:8080"
    except Exception:
        return "http://127.0.0.1:8080"


def _notify_transient(text):
    """Send a transient (auto-deleting) Telegram message.

    Uses telegram.notify_transient when the coordinator's version is
    present. Falls back to telegram.send_message, then to plain
    printing (telegram not configured). Never raises.
    Returns True when a message was sent, False otherwise.
    """
    try:
        from . import telegram as _tg
        notify = getattr(_tg, "notify_transient", None)
        if callable(notify):
            return bool(notify(text))
        # Older telegram.py: no notify_transient yet — plain send.
        if _tg.telegram_available():
            return bool(_tg.send_message(text))
    except Exception:
        pass
    print(text)
    return False


def render_autopilot_summary(summary):
    """Render the neat end-of-run summary table (plain text)."""
    lines = []
    lines.append("== wp-audit autopilot — summary ==")
    lines.append("")
    lines.append("Category: %s | targets requested: %d | mode: %s"
                 % (summary["category"], summary["count_requested"],
                    "static-only" if summary["static_only"]
                    else "full (static + dynamic)"))
    if summary.get("shortlist_file"):
        lines.append("Shortlist: %s" % summary["shortlist_file"])
    lines.append("")
    lines.append("%-24s %-10s %-16s %s"
                 % ("Slug", "Version", "Verdict", "Findings"))
    lines.append("-" * 64)
    for row in summary["results"]:
        lines.append("%-24s %-10s %-16s %s"
                     % (row.get("slug") or "?",
                        row.get("version") or "?",
                        row.get("verdict") or "?",
                        row.get("findings", "?")))
    lines.append("")
    totals = summary["findings_by_level"]
    total_findings = sum(totals.values())
    lines.append("Audited: %d | clean: %d | failed: %d | findings: %d"
                 % (summary["audited"], summary["clean"],
                    summary["failed"], total_findings))
    if totals:
        lines.append("Findings by level: %s"
                     % ", ".join("%s: %d" % (level, totals[level])
                                 for level in _SEVERITY_ORDER
                                 if totals.get(level)))
    if summary.get("retest_notes"):
        lines.append("")
        lines.append("Retest:")
        for note in summary["retest_notes"]:
            lines.append("  - %s" % note)
    if summary.get("hunt_flags"):
        flags = summary["hunt_flags"]
        notes = []
        if flags.get("used_fallback"):
            notes.append("fallback pool was used")
        if flags.get("used_reaudit"):
            notes.append("re-audit picks (pool exhausted)")
        if notes:
            lines.append("")
            lines.append("Hunt notes: %s" % "; ".join(notes))
    return "\n".join(lines)


def run_autopilot(category="high", count=5, static_only=None,
                  no_telegram=False, hunt_dir="hunt",
                  audits_dir="audits"):
    """Run the full autopilot chain. Returns (exit_code, summary dict).

    - static_only None -> read queue.static_only from tool config.
    - Any step that fails before auditing starts raises ValueError
      (caller turns it into exit code 2); a failing single target
      only marks that target "failed" and the chain continues.
    """
    if static_only is None:
        static_only = _config_static_only()
    summary = {
        "category": category,
        "count_requested": count,
        "static_only": bool(static_only),
        "shortlist_file": None,
        "hunt_flags": {},
        "results": [],
        "audited": 0,
        "clean": 0,
        "failed": 0,
        "findings_by_level": {},
        "retest_notes": [],
    }

    # Step 1 — hunt: build the shortlist.
    from . import hunt as hunt_mod
    print("autopilot: hunt — category %s, %d target(s) ..."
            % (category, count))
    hunt_result = hunt_mod.build_category_shortlist(
        category, count, hunt_dir=hunt_dir)
    summary["shortlist_file"] = hunt_result.get("file")
    summary["hunt_flags"] = hunt_result.get("flags") or {}
    slugs = [pick["slug"] for pick in hunt_result.get("picks", [])]
    if not slugs:
        print("autopilot: hunt returned no targets — nothing to audit.")
        return 2, summary
    print("autopilot: shortlist %s — %s"
          % (hunt_result.get("file"), ", ".join(slugs)))

    # Step 2 — queue: audit one by one (never in parallel).
    from . import queue as queue_mod
    print("autopilot: queue — auditing %d target(s), one by one ..."
          % len(slugs))
    results = queue_mod.run_queue(
        slugs, static_only=bool(static_only), audits_dir=audits_dir)
    summary["results"] = results

    # Step 3 — retest (best effort, never fatal to autopilot).
    if static_only:
        summary["retest_notes"].append(
            "skipped — static-only run, no lab phase to re-run")
    else:
        for row in results:
            slug = row.get("slug")
            findings = row.get("findings")
            try:
                findings_n = int(findings)
            except (TypeError, ValueError):
                findings_n = 0
            if row.get("status") != "done" or findings_n <= 0:
                continue
            audit_dir = _latest_audit_dir(slug, audits_dir)
            if not audit_dir:
                summary["retest_notes"].append(
                    "%s: no audit dir found, retest skipped" % slug)
                continue
            try:
                from . import retest as retest_mod
                report_path = os.path.join(audit_dir, "report.md")
                outcome = retest_mod.retest(
                    slug, report_path, _lab_url(), audit_dir)
                summary["retest_notes"].append(
                    "%s: retest ran (%s)" % (slug, outcome))
            except Exception as exc:
                summary["retest_notes"].append(
                    "%s: retest skipped/failed (%s) — continuing"
                    % (slug, exc))

    # Step 4 — totals + notify.
    totals = {}
    for row in results:
        status = str(row.get("status") or "").lower()
        if status == "failed":
            summary["failed"] += 1
            continue
        summary["audited"] += 1
        verdict = str(row.get("verdict") or "").lower()
        if verdict in ("clean", "no finding", "no-finding", "?") \
                and not _findings_by_level(row.get("slug"), audits_dir):
            summary["clean"] += 1
        levels = _findings_by_level(row.get("slug"), audits_dir)
        for level, n in levels.items():
            totals[level] = totals.get(level, 0) + n
    summary["findings_by_level"] = totals

    text = render_autopilot_summary(summary)
    print("")
    print(text)
    if not no_telegram:
        _notify_transient(
            "wp-audit autopilot: %s (%d target(s)) — audited %d, "
            "clean %d, failed %d, findings %d"
            % (category, len(results), summary["audited"],
               summary["clean"], summary["failed"],
               sum(totals.values())))
    return (1 if summary["failed"] else 0), summary


def build_autopilot_parser():
    """Argparse parser for `wp-audit autopilot`."""
    parser = argparse.ArgumentParser(prog="wp-audit autopilot")
    parser.add_argument("--category", default="high",
                        choices=["low", "medium", "high", "critical"],
                        help="hunt category (default: high)")
    parser.add_argument("--count", type=int, default=5,
                        help="targets in the shortlist (default: 5)")
    parser.add_argument("--static-only", action="store_true",
                        help="skip the dynamic/lab phase (overrides "
                             "queue.static_only from config)")
    parser.add_argument("--no-telegram", action="store_true",
                        help="do not send the end summary to Telegram")
    parser.add_argument("--hunt-dir", default="hunt")
    parser.add_argument("--audits-dir", default="audits")
    return parser


def cmd_autopilot(args):
    """Handler CLI `wp-audit autopilot` (return exit code).

    `args` is either an argparse namespace (as cli.py passes it) or
    a list of argv strings (parsed here). Never calls input().
    """
    if isinstance(args, (list, tuple)):
        args = build_autopilot_parser().parse_args(list(args))
    category = getattr(args, "category", None) or "high"
    # NOTE: do NOT use `getattr(...) or 5` here — count 0 is falsy and
    # would silently become 5, bypassing the >= 1 check below and
    # running a real autopilot chain (this exact bug once launched a
    # real hunt+queue run on the VM from a `--count 0` test).
    raw_count = getattr(args, "count", 5)
    if raw_count is None:
        raw_count = 5
    try:
        count = int(raw_count)
    except (TypeError, ValueError):
        print("autopilot: count must be a number >= 1.")
        return 2
    if count < 1:
        print("autopilot: count must be >= 1.")
        return 2
    if category not in ("low", "medium", "high", "critical"):
        print("autopilot: unknown category: %s "
              "(low/medium/high/critical)" % category)
        return 2
    # --static-only is a flag: only True overrides the config value;
    # False means "read queue.static_only from config".
    static_only = True if getattr(args, "static_only", False) else None
    try:
        code, _summary = run_autopilot(
            category=category,
            count=count,
            static_only=static_only,
            no_telegram=bool(getattr(args, "no_telegram", False)),
            hunt_dir=getattr(args, "hunt_dir", None) or "hunt",
            audits_dir=getattr(args, "audits_dir", None) or "audits")
    except ValueError as exc:
        print("autopilot: %s" % exc)
        return 2
    except Exception as exc:
        print("autopilot failed: %s" % exc)
        return 1
    return code


if __name__ == "__main__":
    # Manual run: python3 -m wpaudit.autopilot [--category high]
    #   [--count 5] [--static-only] [--no-telegram]
    import sys
    raise SystemExit(cmd_autopilot(sys.argv[1:]))
