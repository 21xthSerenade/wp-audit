"""portfolio.py — `wp-audit portfolio`: findings summary + credits.

- `build_portfolio(audits_dir="audits", out=None, credits_file=None)`
  -> path of the PORTFOLIO.md file written.
- `cmd_portfolio(args)` -> call build_portfolio, print path +
  summary, return 0.

Sources of LAB-CONFIRMED findings (either one is enough):
  1. verdict.json contains a SUBMIT-CANDIDATE / DISCLOSE-TO-VENDOR
     decision (both require lab confirmation), OR PARK with
     lab_confirmed True explicitly (lab-confirmed but parked
     for another reason, e.g. CVSS below the gate).
  2. the results folder `results-<slug>/` next to the audit directory —
     BUT only for the same finding (by id, e.g. S1) that is
     lab-confirmed according to that audit's verdict.json. The results
     folder alone does NOT prove lab confirmation: the folder is created
     for ALL findings, including static-only PARK.

Changelog credits are read from `credits_file` (JSON list {project,
version, credit, date} or a text file with one credit per line).

Changelog credits are read from `credits_file` (JSON list {project,
version, credit, date} or a text file with one credit per line).

Default output: audits/PORTFOLIO.md — NOT in the repo root (personal data).
"""

import datetime
import glob
import json
import os

# Verdict decisions that require lab confirmation (PARK NOT
# included — PARK means static-only / below the gate, unless
# lab_confirmed is True explicitly; see _is_lab_confirmed).
CONFIRMED_DECISIONS = ("SUBMIT-CANDIDATE", "DISCLOSE-TO-VENDOR")


def _is_lab_confirmed(decision, lab_confirmed):
    """True only when this finding is proven in the lab.

    - SUBMIT-CANDIDATE / DISCLOSE-TO-VENDOR: both require
      lab confirmation — lab_confirmed not False is enough.
    - PARK: only when lab_confirmed is True explicitly
      (lab-confirmed but parked for another reason).
    - Other decisions (SKIP, ...) are never counted.
    """
    decision = str(decision or "").upper()
    if lab_confirmed is True:
        return decision in CONFIRMED_DECISIONS or decision == "PARK"
    if lab_confirmed is False:
        return False
    return decision in CONFIRMED_DECISIONS

# Severity levels recognised as results-<slug>/ subfolder names.
SEVERITY_FOLDERS = ("low", "medium", "high", "critical", "zero-day")

# Level order for tables/summary (from most severe).
SEVERITY_ORDER = ("critical", "zero-day", "high", "medium", "low")


def _load_json_file(path):
    """Load JSON; None when missing / broken (not an exception)."""
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return None


def _slug_and_version(audit_dir):
    """(slug, version) from fetch.json, falling back to the directory name."""
    slug = None
    version = None
    fetch = _load_json_file(os.path.join(audit_dir, "fetch.json"))
    if isinstance(fetch, dict):
        meta = fetch.get("meta") or fetch
        if isinstance(meta, dict):
            slug = meta.get("slug")
            version = meta.get("version")
    if not slug:
        base = os.path.basename(audit_dir)
        parts = base.split("-")
        while len(parts) > 1 and parts[-1] and parts[-1][0].isdigit():
            parts.pop()
        slug = "-".join(parts) or base
    return slug, version or "?"


def _audit_date(audit_dir):
    """Audit date: from audit.json/fetch.json when present, else mtime."""
    for name in ("audit.json", "fetch.json", "verdict.json"):
        data = _load_json_file(os.path.join(audit_dir, name))
        if isinstance(data, dict):
            for key in ("date", "audited_at", "created_at", "timestamp"):
                if data.get(key):
                    return str(data[key])[:10]
    try:
        mtime = os.path.getmtime(audit_dir)
        return datetime.datetime.fromtimestamp(mtime).strftime("%Y-%m-%d")
    except OSError:
        return "?"


def _severity_of(finding):
    """Severity level from cvss_score / severity / level (best-effort)."""
    for key in ("severity", "level"):
        value = str(finding.get(key) or "").lower()
        if value in SEVERITY_FOLDERS:
            return value
    score = finding.get("cvss_score")
    if isinstance(score, (int, float)):
        if score >= 9.0:
            return "critical"
        if score >= 7.0:
            return "high"
        if score >= 4.0:
            return "medium"
        if score > 0:
            return "low"
    return "low"


def _finding_record(slug, version, date, title, severity, decision,
                    source, cvss=None, finding_id=None):
    """One finding row for the portfolio (uniform dict)."""
    return {
        "slug": slug,
        "version": version,
        "date": date,
        "title": title,
        "severity": severity,
        "decision": decision,
        "source": source,
        "cvss": cvss,
        "finding_id": finding_id,
    }


def _find_results_dir(audit_dir, slug):
    """Find the results-<slug> folder next to the audit directory.

    Searched in: (a) the audit's parent directory (audits/results-<slug>/),
    (b) one level above audits_dir (results-<slug>/ next to audits/).
    """
    candidates = [
        os.path.join(os.path.dirname(audit_dir), "results-%s" % slug),
        os.path.join(os.path.dirname(os.path.dirname(audit_dir)),
                     "results-%s" % slug),
    ]
    for path in candidates:
        if os.path.isdir(path):
            return path
    return None


def _title_from_finding_dir(finding_dir):
    """Finding title from the results folder: finding.json / poc.md / folder name."""
    meta = _load_json_file(os.path.join(finding_dir, "finding.json"))
    if isinstance(meta, dict):
        for key in ("title", "name"):
            if meta.get(key):
                return str(meta[key])
    poc = os.path.join(finding_dir, "poc.md")
    try:
        with open(poc, "r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                line = line.strip()
                if line.startswith("# "):
                    return line[2:].strip()
                if line:
                    return line[:100]
    except OSError:
        pass
    # Fallback: folder name (turn '-'/'_' into spaces, capitalise the start).
    base = os.path.basename(finding_dir).replace("-", " ").replace("_", " ")
    return base[:1].upper() + base[1:] if base else "finding"


def _collect_from_results(audit_dir, slug, version, date,
                          confirmed_ids=None):
    """Collect findings from the results-<slug>/ folder (when present).

    Only findings that are lab-confirmed according to this audit's
    verdict.json (confirmed_ids = set of ids, e.g. {"S1"}) are included.
    The results folder alone does not prove lab confirmation — the folder
    is created for all findings, including static-only PARK. Without
    confirmed_ids (no verdict / nothing confirmed), return [].
    """
    findings = []
    if not confirmed_ids:
        return findings
    results_dir = _find_results_dir(audit_dir, slug)
    if not results_dir:
        return findings
    for level in SEVERITY_FOLDERS:
        level_dir = os.path.join(results_dir, level)
        if not os.path.isdir(level_dir):
            continue
        for finding_dir in sorted(glob.glob(os.path.join(level_dir, "*"))):
            if not os.path.isdir(finding_dir):
                continue
            finding_id = os.path.basename(finding_dir)
            if finding_id not in confirmed_ids:
                continue
            meta = _load_json_file(os.path.join(finding_dir, "finding.json"))
            title = _title_from_finding_dir(finding_dir)
            decision = "PARK"
            cvss = None
            if isinstance(meta, dict):
                if meta.get("decision"):
                    decision = str(meta["decision"])
                if isinstance(meta.get("cvss_score"), (int, float)):
                    cvss = meta["cvss_score"]
            findings.append(_finding_record(
                slug, version, date, title, level, decision,
                "results-%s/%s" % (slug, level), cvss=cvss,
                finding_id=finding_id))
    return findings


def _collect_from_verdict(audit_dir, slug, version, date):
    """Collect lab-confirmed findings from verdict.json (when present)."""
    findings = []
    verdict = _load_json_file(os.path.join(audit_dir, "verdict.json"))
    if verdict is None:
        return findings
    # cli.py shape: {"decisions": [...]}; other shapes: a single verdict
    # dict or a list of decisions.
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
        if not isinstance(item, dict):
            continue
        decision = str(item.get("decision") or "").upper()
        if not _is_lab_confirmed(decision, item.get("lab_confirmed")):
            continue
        finding = item.get("finding")
        if not isinstance(finding, dict):
            finding = item
        title = (finding.get("title") or item.get("title")
                 or finding.get("id") or "finding")
        cvss = finding.get("cvss_score")
        if not isinstance(cvss, (int, float)):
            cvss = None
        findings.append(_finding_record(
            slug, version, date, str(title), _severity_of(finding),
            decision, "verdict.json", cvss=cvss,
            finding_id=item.get("finding_id") or finding.get("id")))
    return findings


def _collect_audit(audit_dir):
    """One audit directory -> (audit info, list of lab-confirmed findings)."""
    slug, version = _slug_and_version(audit_dir)
    date = _audit_date(audit_dir)
    info = {"slug": slug, "version": version, "date": date,
            "dir": os.path.basename(audit_dir)}
    findings = []
    # Verdict first: its decision + CVSS are more complete. Then the
    # results folder only adds findings that are lab-confirmed per the
    # verdict and not already present (dedup by finding_id — S1 etc.;
    # verdict titles and poc.md headings can differ, so dedup by title
    # once doubled the count).
    findings.extend(_collect_from_verdict(audit_dir, slug, version, date))
    confirmed_ids = set(
        f.get("finding_id") for f in findings if f.get("finding_id"))
    seen_ids = set(confirmed_ids)
    for finding in _collect_from_results(audit_dir, slug, version, date,
                                         confirmed_ids=confirmed_ids):
        fid = finding.get("finding_id")
        if fid and fid in seen_ids:
            continue
        if fid:
            seen_ids.add(fid)
        findings.append(finding)
    return info, findings


def _load_credits(credits_file):
    """Load changelog credits.

    JSON: list [{project, version, credit, date}] or {"credits": [...]}.
    New schema (spec #9): [{plugin, version, date, note, type}] with
    type "vendor-disclosure" or "changelog-credit" — normalised
    to the old keys (project/plugin, credit/note) so the old render
    keeps working, plus "type" is kept.
    Text: one credit per line ("Project version — credit (date)").
    Return (list of dicts, note string when there is no file).
    """
    if not credits_file or not os.path.isfile(credits_file):
        return [], ("no credits file yet (create a JSON file when there is "
                    "a new credit)")
    try:
        with open(credits_file, "r", encoding="utf-8") as handle:
            raw_text = handle.read()
    except OSError as exc:
        return [], "credits file cannot be read: %s" % exc
    try:
        data = json.loads(raw_text)
        if isinstance(data, dict):
            data = data.get("credits") or []
        if isinstance(data, list):
            credits = []
            for item in data:
                if isinstance(item, dict):
                    credits.append({
                        "project": str(item.get("project")
                                       or item.get("plugin") or "?"),
                        "version": str(item.get("version") or "?"),
                        "credit": str(item.get("credit")
                                      or item.get("note") or "?"),
                        "date": str(item.get("date") or "?"),
                        "type": str(item.get("type")
                                    or "changelog-credit"),
                    })
            return credits, ""
    except ValueError:
        pass  # not JSON -> try as one-credit-per-line text
    credits = []
    for line in raw_text.splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            credits.append({"project": line, "version": "?",
                            "credit": line, "date": "?",
                            "type": "changelog-credit"})
    return credits, ""


def build_portfolio(audits_dir="audits", out=None, credits_file=None):
    """Build PORTFOLIO.md from all audits in `audits_dir`.

    Default out: audits/PORTFOLIO.md (NEVER in the repo root — personal data).
    Default credits_file: audits/credits.json when that file exists
    (spec #9 — changelog-credit tracker); when it does not exist, the
    credits section shows a "none yet" note.
    Return the path of the file written.
    """
    audits_dir = audits_dir or "audits"
    out = out or os.path.join(audits_dir, "PORTFOLIO.md")
    if credits_file is None:
        candidate = os.path.join(audits_dir, "credits.json")
        if os.path.isfile(candidate):
            credits_file = candidate
    audit_dirs = sorted(
        d for d in glob.glob(os.path.join(audits_dir, "*"))
        if os.path.isdir(d)
        and not os.path.basename(d).startswith("results-"))
    audits = []
    findings = []
    for audit_dir in audit_dirs:
        info, found = _collect_audit(audit_dir)
        audits.append(info)
        findings.extend(found)
    credits, credits_note = _load_credits(credits_file)
    # Stats numbers (best-effort, do not crash when a module is missing).
    stats_data = None
    try:
        from . import stats as stats_mod
        stats_data = stats_mod.scoreboard(audits_dir,
                                          credits_file=credits_file)
    except Exception:
        stats_data = None
    # Summary per level.
    by_level = {level: 0 for level in SEVERITY_ORDER}
    for finding in findings:
        level = finding["severity"] if finding["severity"] in by_level \
            else "low"
        by_level[level] += 1
    today = datetime.date.today().isoformat()
    lines = []
    lines.append("# Portfolio wp-audit — 21xthSerenade")
    lines.append("")
    lines.append("Created: %s" % today)
    lines.append("")
    lines.append("## Summary")
    lines.append("")
    lines.append("- Total audit: %d" % len(audits))
    lines.append("- Total lab-confirmed findings: %d" % len(findings))
    for level in SEVERITY_ORDER:
        lines.append("  - %s: %d" % (level.capitalize(), by_level[level]))
    lines.append("- Total changelog credits: %d" % len(credits))
    lines.append("")
    lines.append("## Lab-confirmed findings")
    lines.append("")
    if not findings:
        lines.append("No lab-confirmed findings yet. Static-only findings "
                     "parked in the ledger do NOT appear here — only "
                     "findings proven in the lab (results-<slug>/ folder "
                     "or lab-confirmed verdict).")
    else:
        lines.append("| Plugin/Theme | Version | Finding | Level | CVSS | "
                     "Decision | Date |")
        lines.append("|---|---|---|---|---|---|---|")
        order = {level: i for i, level in enumerate(SEVERITY_ORDER)}
        for finding in sorted(
                findings,
                key=lambda f: (order.get(f["severity"], 9), f["date"])):
            lines.append("| %s | %s | %s | %s | %s | %s | %s |" % (
                finding["slug"], finding["version"], finding["title"],
                finding["severity"],
                finding["cvss"] if finding.get("cvss") is not None else "-",
                finding["decision"], finding["date"]))
    lines.append("")
    lines.append("## Changelog credits")
    lines.append("")
    if credits:
        for credit in credits:
            lines.append("- %s %s — %s (%s) [%s]" % (
                credit["project"], credit["version"], credit["credit"],
                credit["date"], credit.get("type") or "changelog-credit"))
    else:
        lines.append("Changelog credits: %s" % credits_note)
    lines.append("")
    lines.append("## Audits run")
    lines.append("")
    if not audits:
        lines.append("No audit directories in %s." % audits_dir)
    else:
        for info in audits:
            lines.append("- %s %s (%s)" % (info["slug"], info["version"],
                                           info["date"]))
    lines.append("")
    parent = os.path.dirname(out)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(out, "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines))
    return out


def cmd_portfolio(args):
    """Handler CLI `wp-audit portfolio`.

    `args` has `audits_dir`, `out`, `credits_file`. Print path +
    summary, return 0.
    """
    audits_dir = getattr(args, "audits_dir", None) or "audits"
    out = getattr(args, "out", None)
    credits_file = getattr(args, "credits_file", None)
    path = build_portfolio(audits_dir=audits_dir, out=out,
                           credits_file=credits_file)
    print("Portfolio written: %s" % path)
    # Short summary from the file just written.
    try:
        with open(path, "r", encoding="utf-8") as handle:
            content = handle.read()
        total = content.count("\n- Total lab-confirmed findings: ")
        print(content.split("## Summary")[1].split("##")[0].strip()
              if "## Summary" in content else "")
    except OSError:
        pass
    return 0


# ---------------------------------------------------------------------------
# Spec #9, P1 — changelog-credit tracker.
# ---------------------------------------------------------------------------
# Credits live in audits/credits.json (personal data, never in repo
# root): a JSON list of {plugin, version, date, note, type} where
# type is "vendor-disclosure" (vendor fixed + credited the researcher
# after a direct report — the Zephyr / URE pattern) or
# "changelog-credit" (credited in a public changelog). build_portfolio
# reads the same file, so `wp-audit credit add` + `wp-audit portfolio`
# together keep PORTFOLIO.md honest.

CREDIT_TYPES = ("changelog-credit", "vendor-disclosure")

DEFAULT_CREDITS_FILE = os.path.join("audits", "credits.json")


def _credits_path(credits_file=None):
    """Resolve the credits file path (default audits/credits.json)."""
    return credits_file or DEFAULT_CREDITS_FILE


def _save_credits(credits, credits_file):
    """Write the credits list atomically (.tmp + os.replace)."""
    path = _credits_path(credits_file)
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as handle:
        json.dump(credits, handle, indent=2, ensure_ascii=False)
    os.replace(tmp, path)
    return path


def add_credit(plugin, version, note, type="changelog-credit",
               credits_file=None, date=None):
    """Add one credit entry. Returns the stored entry dict.

    - plugin: plugin/theme slug or name, e.g. "zephyr-project-manager".
    - version: version that carries the fix/credit, e.g. "3.3.302".
    - note: what was credited, e.g. "Fixed vulnerability error
      thanks to 21xthSerenade".
    - type: "changelog-credit" (default) or "vendor-disclosure".
    - date: YYYY-MM-DD, default today (UTC).
    Raises ValueError on an unknown type.
    """
    if type not in CREDIT_TYPES:
        raise ValueError(
            "unknown credit type: %s (choose: %s)"
            % (type, ", ".join(CREDIT_TYPES)))
    path = _credits_path(credits_file)
    credits, _note = _load_credits(path)
    # _load_credits normalises to the old keys; convert back to the
    # canonical spec #9 schema for storage.
    canonical = [{
        "plugin": c["project"],
        "version": c["version"],
        "date": c["date"],
        "note": c["credit"],
        "type": c.get("type") or "changelog-credit",
    } for c in credits]
    entry = {
        "plugin": str(plugin),
        "version": str(version),
        "date": date or datetime.date.today().isoformat(),
        "note": str(note),
        "type": type,
    }
    canonical.append(entry)
    _save_credits(canonical, path)
    return entry


def list_credits(credits_file=None):
    """Return the credits list (canonical spec #9 schema, may be [])."""
    credits, _note = _load_credits(_credits_path(credits_file))
    return [{
        "plugin": c["project"],
        "version": c["version"],
        "date": c["date"],
        "note": c["credit"],
        "type": c.get("type") or "changelog-credit",
    } for c in credits]


def remove_credit(plugin, version=None, credits_file=None):
    """Remove credit(s) for a plugin (optionally one version).

    Returns how many entries were removed. Used by tests to clean up
    test credits — and by hand when a credit turns out to be wrong.
    """
    path = _credits_path(credits_file)
    credits, _note = _load_credits(path)
    kept = [c for c in credits
            if not (c["project"] == plugin
                    and (version is None or c["version"] == version))]
    removed = len(credits) - len(kept)
    if removed:
        canonical = [{
            "plugin": c["project"],
            "version": c["version"],
            "date": c["date"],
            "note": c["credit"],
            "type": c.get("type") or "changelog-credit",
        } for c in kept]
        _save_credits(canonical, path)
    return removed


def build_credit_parser():
    """Argparse parser for `wp-audit credit ...`."""
    import argparse
    parser = argparse.ArgumentParser(prog="wp-audit credit")
    sub = parser.add_subparsers(dest="credit_action")
    add = sub.add_parser("add", help="record a changelog credit")
    add.add_argument("plugin")
    add.add_argument("version")
    add.add_argument("note")
    add.add_argument("--type", default="changelog-credit",
                     choices=list(CREDIT_TYPES))
    add.add_argument("--credits-file", default=None)
    listing = sub.add_parser("list", help="list recorded credits")
    listing.add_argument("--credits-file", default=None)
    return parser


def cmd_credit(args):
    """Handler CLI `wp-audit credit` (return exit code).

    `wp-audit credit add <plugin> <version> <note> [--type ...]`
    `wp-audit credit list`
    `args` is an argparse namespace or a list of argv strings.
    """
    if isinstance(args, (list, tuple)):
        args = build_credit_parser().parse_args(list(args))
    action = getattr(args, "credit_action", None)
    credits_file = getattr(args, "credits_file", None)
    if action == "list":
        credits = list_credits(credits_file)
        if not credits:
            print("credit: no credits recorded yet.")
            print("Add one: wp-audit credit add <plugin> <version> "
                  "<note>")
            return 0
        print("Changelog credits (%d):" % len(credits))
        for credit in credits:
            print("  - %s %s — %s (%s) [%s]"
                  % (credit["plugin"], credit["version"],
                     credit["note"], credit["date"], credit["type"]))
        return 0
    if action == "add":
        plugin = getattr(args, "plugin", None)
        version = getattr(args, "version", None)
        note = getattr(args, "note", None)
        if not plugin or not version or not note:
            print("credit add: need <plugin> <version> <note>.")
            return 2
        try:
            entry = add_credit(
                plugin, version, note,
                type=getattr(args, "type", None) or "changelog-credit",
                credits_file=credits_file)
        except ValueError as exc:
            print("credit add: %s" % exc)
            return 2
        print("credit recorded: %s %s — %s (%s) [%s]"
              % (entry["plugin"], entry["version"], entry["note"],
                 entry["date"], entry["type"]))
        print("Rebuild the portfolio to show it: wp-audit portfolio")
        return 0
    print("credit: sub-command needed (add/list).")
    print("  wp-audit credit add <plugin> <version> <note> "
          "[--type vendor-disclosure|changelog-credit]")
    print("  wp-audit credit list")
    return 2


# ---------------------------------------------------------------------------
# cli.py wiring snippet — credit command (for the coordinator;
# do NOT paste this module into cli.py, only the snippet):
#
#   def _cmd_credit(rest, cfg):
#       try:
#           from . import portfolio as portfolio_mod
#       except ImportError:
#           print("credit: portfolio module not available yet.")
#           return 2
#       parser = portfolio_mod.build_credit_parser()
#       return portfolio_mod.cmd_credit(parser.parse_args(rest))
#
# And in _COMMAND_HANDLERS add:  "credit": _cmd_credit,
# ---------------------------------------------------------------------------


if __name__ == "__main__":
    # Pemakaian manual: python3 -m wpaudit.portfolio [--audits-dir DIR]
    #   [--out FILE] [--credits-file FILE]
    import argparse

    parser = argparse.ArgumentParser(prog="wp-audit portfolio")
    parser.add_argument("--audits-dir", default="audits")
    parser.add_argument("--out", default=None)
    parser.add_argument("--credits-file", default=None)
    parsed = parser.parse_args()
    raise SystemExit(cmd_portfolio(parsed))
