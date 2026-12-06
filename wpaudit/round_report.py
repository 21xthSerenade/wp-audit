"""round_report.py — `wp-audit round-report` (v1.1).

Aggregates all audits in one directory (one round) into a single
summary markdown: per-target rows (slug, version, verdict, confirmed
findings with severity, parked in ledger, clean) plus totals/stats.
The hunter used to write round summaries by hand; this command builds
the same summary from the audit records.

Reads only — it never writes to an audit directory or the ledger:
  - ``<audits-dir>/<slug>-<version>/audit.json`` (identity, verdict,
    finding titles) and ``verdict.json`` (per-finding decisions).
  - ``<audits-dir>/results-<slug>/<severity>/<finding-id>/`` folders:
    the physical proof of a CONFIRMED finding (created only when a
    finding exists — no results folder means no confirmed finding).
  - The ledger (default ``~/workspace/patchstack/ledger.md``, or
    ``--ledger PATH``): entries are matched to a target by plugin name
    + version in the entry title, so a parked finding can show its
    ledger entry number.

Never invents a verdict: an audit directory that is unreadable or has
no verdict is reported as "unknown", never as clean.

Python 3.8+ stdlib only. Comments in simple English.
"""

import argparse
import datetime
import json
import os
import re
import sys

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


__all__ = ["collect_round", "render_round_report",
           "build_round_report_parser", "cmd_round_report"]

# Severity levels in display order (folders use the same names,
# plus "zero-day" for findings flagged as zero-day).
SEVERITY_ORDER = ("critical", "high", "medium", "low", "zero-day")

# Decisions that mean a finding is lab-CONFIRMED with real impact
# (see verdict.py: SUBMIT-CANDIDATE = all gates passed,
# DISCLOSE-TO-VENDOR = confirmed, Patchstack path closed).
CONFIRMED_DECISIONS = ("SUBMIT-CANDIDATE", "DISCLOSE-TO-VENDOR")

# Overall verdicts that mean "nothing to act on".
CLEAN_VERDICTS = ("NO-FINDING", "SKIP")


def _load_json(path):
    """Load a JSON file; None when missing or broken (never raises)."""
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def _slug_from_dirname(name):
    """Take the slug from an audit directory name ``<slug>-<version>``.

    Same rule as report.py: drop trailing segments that start with a
    digit (the version, e.g. 5.10.1).
    """
    parts = name.split("-")
    while len(parts) > 1 and parts[-1] and parts[-1][0].isdigit():
        parts.pop()
    return "-".join(parts) or name


def _severity_label(score):
    """CVSS score (number or None) -> severity label, or "unknown".

    Same bands as the CVSS 3.1 rating scale: 0.0 None, 0.1-3.9 Low,
    4.0-6.9 Medium, 7.0-8.9 High, 9.0-10.0 Critical.
    """
    if score is None:
        return "unknown"
    try:
        value = float(score)
    except (TypeError, ValueError):
        return "unknown"
    if value <= 0.0:
        return "None"
    if value < 4.0:
        return "Low"
    if value < 7.0:
        return "Medium"
    if value < 9.0:
        return "High"
    return "Critical"


def _display_severity(raw):
    """Normalize a severity string for display ("low" -> "Low")."""
    text = str(raw or "").strip().lower()
    if text in ("zero-day", "zero_day", "zeroday"):
        return "Zero Day"
    if text in ("none", "low", "medium", "high", "critical"):
        return text.capitalize()
    return "unknown"


def _audit_date(audit_dir, audit_data):
    """Audit date (YYYY-MM-DD): audit.json field, else dir mtime."""
    if isinstance(audit_data, dict):
        generated = audit_data.get("generated_at")
        if generated:
            return str(generated)[:10]
        for key in ("date", "audit_date"):
            if audit_data.get(key):
                return str(audit_data[key])[:10]
    try:
        mtime = os.path.getmtime(audit_dir)
        return datetime.datetime.fromtimestamp(mtime).strftime("%Y-%m-%d")
    except OSError:
        return "?"


def _words(text):
    """Lowercase words of a string (numbers kept as separate words)."""
    return re.sub(r"[^a-z0-9]+", " ", str(text or "").lower()).split()


def _contains_sequence(words, seq):
    """True when `seq` appears as a contiguous run inside `words`."""
    if not seq:
        return True
    for start in range(len(words) - len(seq) + 1):
        if words[start:start + len(seq)] == seq:
            return True
    return False


def _ledger_matches(entries, slug, version):
    """Ledger entry ids whose title names this target (name + version).

    Ledger titles use the plugin display name ("Duplicate Post 4.7"),
    not the slug, so the match is by words: the slug words
    ("duplicate", "post") and the version words ("4", "7") must both
    appear in order in the title. Returns a list of entry ids (may be
    empty — a parked finding is not always in the ledger yet).
    """
    slug_words = _words(slug.replace("-", " "))
    version_words = _words(version)
    matched = []
    for entry in entries or []:
        title_words = _words(entry.get("title") or "")
        if (_contains_sequence(title_words, slug_words)
                and _contains_sequence(title_words, version_words)):
            matched.append(entry.get("id"))
    return matched


def _confirmed_from_results(audits_dir, slug, title_by_id):
    """Confirmed findings from the ``results-<slug>/`` folders.

    Returns (findings, results_dir_exists). Each finding:
    {"id", "severity", "title"}. Severity comes from the folder name.
    """
    results_dir = os.path.join(audits_dir, "results-" + slug)
    if not os.path.isdir(results_dir):
        return [], False
    findings = []
    try:
        levels = sorted(os.listdir(results_dir))
    except OSError:
        return [], True
    for level in levels:
        level_path = os.path.join(results_dir, level)
        if not os.path.isdir(level_path):
            continue
        severity = _display_severity(level)
        try:
            finding_ids = sorted(os.listdir(level_path))
        except OSError:
            continue
        for finding_id in finding_ids:
            if not os.path.isdir(os.path.join(level_path, finding_id)):
                continue
            findings.append({
                "id": finding_id,
                "severity": severity,
                "title": title_by_id.get(finding_id) or "?",
            })
    return findings, True


def _collect_target(audit_dir, audits_dir, ledger_entries):
    """One per-target row from an audit directory.

    Row keys: slug, version, dir, date, verdict, confirmed (list),
    confirmed_by_severity (dict), parked (list), skipped (int),
    clean ("yes" / "no" / "unknown"), notes (list of strings).
    """
    name = os.path.basename(os.path.abspath(audit_dir))
    audit_data = _load_json(os.path.join(audit_dir, "audit.json"))
    verdict_data = _load_json(os.path.join(audit_dir, "verdict.json"))
    notes = []

    # Identity: audit.json plugin block first, directory name fallback.
    slug = None
    version = "?"
    if isinstance(audit_data, dict):
        plugin = audit_data.get("plugin") or {}
        if isinstance(plugin, dict):
            slug = plugin.get("slug") or None
            version = str(plugin.get("version") or "?")
        if not slug:
            slug = audit_data.get("slug") or None
        if version == "?":
            version = str(audit_data.get("version") or "?")
    if not slug:
        slug = _slug_from_dirname(name)
        notes.append("identity taken from the directory name "
                     "(audit.json missing or unreadable)")

    # Finding titles by id (for confirmed/parked lists).
    title_by_id = {}
    if isinstance(audit_data, dict):
        for finding in audit_data.get("findings") or []:
            if isinstance(finding, dict) and finding.get("id"):
                title_by_id[finding["id"]] = (
                    finding.get("title") or "?")

    # Verdict: verdict.json first, audit.json verdict block second.
    verdict = "unknown"
    decisions = []
    if isinstance(verdict_data, dict):
        verdict = str(verdict_data.get("decision") or "unknown")
        decisions = verdict_data.get("decisions") or []
    if verdict == "unknown" and isinstance(audit_data, dict):
        verdict_block = audit_data.get("verdict") or {}
        if isinstance(verdict_block, dict):
            verdict = str(verdict_block.get("decision") or "unknown")
        elif isinstance(verdict_block, str):
            verdict = verdict_block
    if verdict == "unknown":
        notes.append("no verdict recorded (verdict.json / audit.json "
                     "missing or unreadable)")

    # Confirmed findings: results folders are the proof. When there is
    # no results folder at all, fall back to the verdict decisions
    # (SUBMIT-CANDIDATE / DISCLOSE-TO-VENDOR) and say so.
    confirmed, results_exists = _confirmed_from_results(
        audits_dir, slug, title_by_id)
    if not results_exists:
        for decision in decisions:
            if not isinstance(decision, dict):
                continue
            if decision.get("decision") in CONFIRMED_DECISIONS:
                finding_id = decision.get("finding_id") or "?"
                confirmed.append({
                    "id": finding_id,
                    "severity": _display_severity(
                        decision.get("severity")
                        or _severity_label(decision.get("cvss_score"))),
                    "title": title_by_id.get(finding_id) or "?",
                })
        if confirmed:
            notes.append("no results-%s/ folder — confirmed count "
                         "taken from verdict.json" % slug)

    # Parked findings: verdict decisions with decision PARK. A ledger
    # entry is attached when the ledger names this target.
    parked = []
    skipped = 0
    for decision in decisions:
        if not isinstance(decision, dict):
            continue
        choice = decision.get("decision")
        if choice == "SKIP":
            skipped += 1
        if choice != "PARK":
            continue
        finding_id = decision.get("finding_id") or "?"
        ledger_ids = _ledger_matches(ledger_entries, slug, version)
        parked.append({
            "id": finding_id,
            "severity": _display_severity(
                decision.get("severity")
                or _severity_label(decision.get("cvss_score"))),
            "title": title_by_id.get(finding_id) or "?",
            "ledger_entry": ledger_ids[0] if ledger_ids else None,
        })
    # No verdict file at all: parked findings can still be found in
    # the ledger by target name + version.
    if not decisions:
        for entry_id in _ledger_matches(ledger_entries, slug, version):
            parked.append({
                "id": "?",
                "severity": "unknown",
                "title": "?",
                "ledger_entry": entry_id,
            })
        if parked:
            notes.append("parked findings matched from the ledger only "
                         "(no verdict.json)")

    # Clean: nothing confirmed, nothing parked, and the verdict says
    # there is nothing to act on. A known verdict that is neither
    # NO-FINDING nor SKIP with zero findings recorded is inconsistent
    # data — not clean, not unknown: flag it for review.
    if verdict == "unknown":
        clean = "unknown"
    elif not confirmed and not parked and verdict in CLEAN_VERDICTS:
        clean = "yes"
    elif not confirmed and not parked:
        clean = "no"
        notes.append("verdict %s but no findings recorded — needs "
                     "review" % verdict)
    else:
        clean = "no"

    by_severity = {}
    for finding in confirmed:
        key = str(finding["severity"]).lower().replace(" ", "-")
        by_severity[key] = by_severity.get(key, 0) + 1

    return {
        "slug": slug,
        "version": version,
        "dir": name,
        "date": _audit_date(audit_dir, audit_data),
        "verdict": verdict,
        "confirmed": confirmed,
        "confirmed_by_severity": by_severity,
        "parked": parked,
        "skipped": skipped,
        "clean": clean,
        "notes": notes,
    }


def _load_ledger_entries(ledger_path):
    """Ledger entries via wpaudit.ledger (read-only); [] when unavailable."""
    if not ledger_path or not os.path.isfile(ledger_path):
        return [], False
    try:
        from . import ledger as ledger_mod
        return ledger_mod.list_entries(ledger_path), True
    except Exception:
        return [], False


def _resolve_audits_dir(path):
    """Resolve the audits directory: a path, or a round name.

    ``wp-audit round-report <dir>`` takes a directory. A bare name
    that is not a directory is also tried as ``audits/<name>`` (a round
    folder inside the audits directory). Returns the directory path,
    or None when neither exists.
    """
    if path and os.path.isdir(path):
        return path
    candidate = os.path.join("audits", path) if path else None
    if candidate and os.path.isdir(candidate):
        return candidate
    return None


def collect_round(audits_dir, ledger_path=None):
    """Aggregate every audit in `audits_dir` into one round summary.

    Returns {"source_dir", "ledger_path", "ledger_found",
    "generated_at", "targets": [row, ...], "totals": {...}}.
    Rows are sorted by slug, then version. Directories starting with
    "results-" are finding folders, not audits, and are skipped.
    """
    if ledger_path is None:
        try:
            from . import ledger as ledger_mod
            ledger_path = ledger_mod.default_ledger_path()
        except Exception:
            ledger_path = None
    ledger_entries, ledger_found = _load_ledger_entries(ledger_path)

    targets = []
    try:
        names = sorted(os.listdir(audits_dir))
    except OSError:
        names = []
    for name in names:
        path = os.path.join(audits_dir, name)
        if not os.path.isdir(path):
            continue
        if name.startswith("results-"):
            continue
        targets.append(_collect_target(path, audits_dir, ledger_entries))
    targets.sort(key=lambda row: (row["slug"], row["version"]))

    totals = {
        "targets": len(targets),
        "confirmed": 0,
        "confirmed_by_severity": {},
        "parked": 0,
        "clean": 0,
        "unknown": 0,
        "with_findings": 0,
        "with_parked": 0,
    }
    for row in targets:
        total_confirmed = len(row["confirmed"])
        totals["confirmed"] += total_confirmed
        if total_confirmed:
            totals["with_findings"] += 1
        for level, count in row["confirmed_by_severity"].items():
            bucket = totals["confirmed_by_severity"]
            bucket[level] = bucket.get(level, 0) + count
        if row["parked"]:
            totals["parked"] += len(row["parked"])
            totals["with_parked"] += 1
        if row["clean"] == "yes":
            totals["clean"] += 1
        elif row["clean"] == "unknown":
            totals["unknown"] += 1
    return {
        "source_dir": audits_dir,
        "ledger_path": ledger_path,
        "ledger_found": ledger_found,
        "generated_at": datetime.datetime.now().isoformat(
            timespec="seconds"),
        "targets": targets,
        "totals": totals,
    }


def _severity_summary(by_severity):
    """One-line severity breakdown, e.g. "Critical 1, High 2, Low 1"."""
    parts = []
    for level in SEVERITY_ORDER:
        count = by_severity.get(level, 0)
        if count:
            parts.append("%s %d" % (_display_severity(level), count))
    for level in sorted(by_severity):
        if level not in SEVERITY_ORDER and by_severity[level]:
            parts.append("%s %d" % (_display_severity(level),
                                    by_severity[level]))
    return ", ".join(parts) if parts else "none"


def _confirmed_cell(row):
    """Table cell for confirmed findings, e.g. "2 (High 1, Low 1)"."""
    total = len(row["confirmed"])
    if not total:
        return "-"
    detail = _severity_summary(row["confirmed_by_severity"])
    return "%d (%s)" % (total, detail)


def _parked_cell(row):
    """Table cell for parked findings, e.g. "1 (ledger #7)"."""
    total = len(row["parked"])
    if not total:
        return "-"
    entries = sorted({f["ledger_entry"] for f in row["parked"]
                      if f.get("ledger_entry") is not None})
    if entries:
        return "%d (ledger #%s)" % (
            total, ", #".join(str(e) for e in entries))
    return str(total)


def render_round_report(data, title=None):
    """Render the collected round data as one summary markdown."""
    totals = data["totals"]
    title_text = title or ("Round report — %s"
                           % datetime.date.today().isoformat())
    lines = ["# %s" % title_text, ""]
    lines.append("Generated: %s" % data["generated_at"])
    lines.append("Source: `%s`" % data["source_dir"])
    if data["ledger_found"]:
        lines.append("Ledger: `%s`" % data["ledger_path"])
    else:
        lines.append("Ledger: not found%s — parked findings matched "
                     "from verdicts only"
                     % (" (`%s`)" % data["ledger_path"]
                        if data["ledger_path"] else ""))
    lines.append("")

    lines.append("## Summary")
    lines.append("")
    lines.append("- Targets audited: %d" % totals["targets"])
    lines.append("- Confirmed findings: %d%s"
                 % (totals["confirmed"],
                    (" (%s)" % _severity_summary(
                        totals["confirmed_by_severity"]))
                    if totals["confirmed"] else ""))
    lines.append("- Targets with confirmed findings: %d"
                 % totals["with_findings"])
    lines.append("- Parked in ledger: %d finding(s) across %d target(s)"
                 % (totals["parked"], totals["with_parked"]))
    lines.append("- Clean targets: %d" % totals["clean"])
    lines.append("- Unknown (no verdict): %d" % totals["unknown"])
    lines.append("")

    lines.append("## Targets")
    lines.append("")
    if not data["targets"]:
        lines.append("(no audits in `%s` yet)" % data["source_dir"])
        lines.append("")
    else:
        lines.append("| Target | Version | Verdict | Confirmed | "
                     "Parked | Clean |")
        lines.append("|--------|---------|---------|-----------|--------|"
                     "-------|")
        for row in data["targets"]:
            lines.append("| %s | %s | %s | %s | %s | %s |"
                         % (row["slug"], row["version"], row["verdict"],
                            _confirmed_cell(row), _parked_cell(row),
                            row["clean"]))
        lines.append("")

    lines.append("## Confirmed findings")
    lines.append("")
    any_confirmed = False
    for row in data["targets"]:
        for finding in row["confirmed"]:
            any_confirmed = True
            lines.append("- **%s %s** — %s (%s): %s"
                         % (row["slug"], row["version"], finding["id"],
                            finding["severity"], finding["title"]))
    if not any_confirmed:
        lines.append("(none)")
    lines.append("")

    lines.append("## Parked in ledger")
    lines.append("")
    any_parked = False
    for row in data["targets"]:
        for finding in row["parked"]:
            any_parked = True
            ledger_note = ("ledger #%s" % finding["ledger_entry"]
                           if finding.get("ledger_entry") is not None
                           else "not in ledger yet")
            lines.append("- **%s %s** — %s (%s): %s (%s)"
                         % (row["slug"], row["version"], finding["id"],
                            finding["severity"], finding["title"],
                            ledger_note))
    if not any_parked:
        lines.append("(none)")
    lines.append("")

    lines.append("## Clean targets")
    lines.append("")
    clean_rows = [r for r in data["targets"] if r["clean"] == "yes"]
    if not clean_rows:
        lines.append("(none)")
    else:
        for row in clean_rows:
            lines.append("- %s %s (%s)"
                         % (row["slug"], row["version"], row["date"]))
    lines.append("")

    lines.append("## Unknown / needs review")
    lines.append("")
    flagged = [r for r in data["targets"]
               if r["clean"] == "unknown" or r["notes"]]
    if not flagged:
        lines.append("(none)")
    else:
        for row in flagged:
            lines.append("- %s %s — %s"
                         % (row["slug"], row["version"],
                            "; ".join(row["notes"]) or "no verdict"))
    lines.append("")
    return "\n".join(lines)


def build_round_report_parser():
    """Argparse parser for `wp-audit round-report`."""
    parser = argparse.ArgumentParser(prog="wp-audit round-report")
    parser.add_argument("path", nargs="?", default="audits",
                        help=_t("audits_directory_default_audits_or_a_rou", "audits directory (default: audits), or a "
                             "round name (looked up as audits/<name>)"))
    parser.add_argument("--out", default=None, metavar="FILE",
                        help=_t("write_the_markdown_to_file_instead_of_pr", "write the markdown to FILE instead of "
                             "printing it"))
    parser.add_argument("--ledger", default=None, metavar="PATH",
                        help=_t("ledger_file_for_parked_entry_matching_de", "ledger file for parked-entry matching "
                             "(default: ~/workspace/patchstack/ledger.md "
                             "when it exists)"))
    parser.add_argument("--title", default=None,
                        help=_t("report_title_default_round_report_today", "report title (default: 'Round report — "
                             "<today>')"))
    return parser


def cmd_round_report(args):
    """Handler CLI `wp-audit round-report` (return exit code).

    `args` is either an argparse namespace (as cli.py passes it) or a
    list of argv strings (parsed here). Prints the markdown to stdout,
    or writes it to --out. Exit 2 when the audits directory does not
    exist; 0 otherwise (an empty round still renders a report).
    """
    if isinstance(args, (list, tuple)):
        args = build_round_report_parser().parse_args(list(args))
    path = getattr(args, "path", None) or "audits"
    audits_dir = _resolve_audits_dir(path)
    if not audits_dir:
        print(_t("round_report_audits_directory_not_found", "round-report: audits directory not found: %s "
              "(also tried audits/%s)") % (path, path))
        return 2
    data = collect_round(audits_dir,
                         ledger_path=getattr(args, "ledger", None))
    text = render_round_report(data, title=getattr(args, "title", None))
    out = getattr(args, "out", None)
    if out:
        try:
            with open(out, "w", encoding="utf-8") as handle:
                handle.write(text)
        except OSError as exc:
            print(_t("round_report_cannot_write", "round-report: cannot write %s: %s") % (out, exc))
            return 1
        print(_t("round_report_written_to", "Round report written to %s") % out)
        return 0
    print(text, end="")
    return 0


if __name__ == "__main__":
    # Manual run: python3 -m wpaudit.round_report [audits-dir]
    #   [--out file] [--ledger path] [--title text]
    raise SystemExit(cmd_round_report(sys.argv[1:]))
