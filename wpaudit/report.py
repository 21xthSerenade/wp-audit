"""Render the audit report (report.md) and ledger entries from audit data.

The report style follows three example reports in ~/workspace/patchstack/:
google-site-kit/audit-report-1.193.0.md, redirection/audit-report-5.10.1.md,
duplicate-post/audit-report-4.7.md — title + verdict table, freshness,
static summary with counts, dynamic probe table P1..Pn with
Expected/Got/Verdict, weak candidates, coverage (what was NOT tested,
with a reason each — a NO FINDING verdict never means "100% safe"),
cleanup, compliance.

``render_report(audit_dir, data)`` writes ``<audit_dir>/report.md`` and
returns its path (per ARCHITECTURE.md). When ``audit_dir`` is empty
(None/""), return just the markdown string (useful for testing).
``render_ledger_entry(finding, meta)`` only returns the entry string —
adding it to ledger.md stays manual / with the user's approval.
"""

import os
import re
from datetime import datetime, timezone

try:  # used as a package (wp-audit/wpaudit/...)
    from .cvss import score as cvss_score, severity as cvss_severity
    from .verdict import draft_patchstack_report as _draft_patchstack_report
    from .verdict import bug_type_for as _bug_type_for
    from . import __version__ as _TOOL_VERSION
except ImportError:  # used as a standalone module (python3 report.py)
    try:
        from cvss import score as cvss_score, severity as cvss_severity
    except ImportError:
        cvss_score = None
        cvss_severity = None
    try:
        from verdict import draft_patchstack_report as _draft_patchstack_report
    except ImportError:
        _draft_patchstack_report = None
    try:
        from verdict import bug_type_for as _bug_type_for
    except ImportError:
        _bug_type_for = None
    _TOOL_VERSION = "1.2.0"

__all__ = ["render_report", "render_ledger_entry",
           "render_patchstack_draft", "render_finding_folders",
           "build_audit_json", "write_audit_json"]


def _get(data, *keys, default=None):
    """Get a nested value safely: _get(d, 'a', 'b')."""
    cur = data
    for key in keys:
        if isinstance(cur, dict):
            cur = cur.get(key)
        else:
            return default
        if cur is None:
            return default
    return cur


def _table(rows, headers):
    """Build a Markdown table from a list of rows (list of list of str)."""
    lines = ["| " + " | ".join(headers) + " |",
             "| " + " | ".join("---" for _ in headers) + " |"]
    for row in rows:
        cells = [str(c).replace("\n", "<br>") if c is not None else ""
                 for c in row]
        lines.append("| " + " | ".join(cells) + " |")
    return "\n".join(lines)


def _verdict_line(verdict):
    """One verdict line for the top table, e.g. NO FINDING / Finding 1."""
    if not isinstance(verdict, dict):
        return "NO FINDING"
    decision = verdict.get("decision") or ""
    if decision == "SUBMIT-CANDIDATE":
        return ("**Finding 1 — SUBMIT-CANDIDATE (DRAFT — waiting for "
                "manual approval).**")
    if decision == "DISCLOSE-TO-VENDOR":
        return ("**Finding 1 — lab-CONFIRMED, vendor disclosure path. "
                "Not a Patchstack candidate.**")
    if decision == "PARK":
        return "**NO FINDING for the strict gate — finding parked in ledger.**"
    if decision == "SKIP":
        return "**NO FINDING — finding discarded (duplicate / dead).**"
    return ("**NO FINDING** — no finding passed the strict gate in the "
            "areas tested. This is NOT a claim that the plugin is safe; "
            "see Coverage (section 5) for what was not tested.")


def _render_freshness(fetch, ps):
    """Bagian 1: freshness / duplicate check."""
    lines = ["## 1. Freshness / duplicate check (strict mode, done first)", ""]
    meta = fetch if isinstance(fetch, dict) else {}
    name = meta.get("name") or meta.get("slug") or "plugin"
    version = meta.get("version") or "?"
    lines.append("- %s %s — version %s."
                 % (name, "still the latest version" if meta.get("is_latest")
                    else "NOT the latest version", version))
    installs = meta.get("active_installs")
    if installs is not None:
        lines.append("- Active installs: %s." % installs)
    if isinstance(ps, dict):
        lines.append("- Patchstack: %s present / %s patched."
                     % (ps.get("present", "?"), ps.get("patched", "?")))
        vdp = ps.get("vdp")
        if vdp:
            lines.append("- VDP: %s." % vdp)
        entries = ps.get("entries") or []
        for entry in entries[:5]:
            if isinstance(entry, dict):
                lines.append("- %s" % (entry.get("title") or entry))
            else:
                lines.append("- %s" % entry)
    warnings = []
    for src in (ps, fetch):
        if isinstance(src, dict):
            warnings.extend(src.get("freshness_warnings") or [])
    for warning in warnings:
        lines.append("- **Freshness warning:** %s" % warning)
    lines.append("")
    return "\n".join(lines)


def _render_static(static):
    """Section 2: static summary with counts."""
    lines = ["## 2. Static audit", ""]
    if not isinstance(static, dict) or not static:
        lines.append("Static audit not run / no data.")
        lines.append("")
        return "\n".join(lines)
    files = static.get("files")
    php_lines = static.get("lines")
    if files is not None or php_lines is not None:
        lines.append("**Codebase:** %s PHP files / %s lines."
                     % (files if files is not None else "?",
                        php_lines if php_lines is not None else "?"))
        lines.append("")
    entry_points = static.get("entry_points") or []
    if entry_points:
        rows = []
        for ep in entry_points:
            if isinstance(ep, dict):
                rows.append([ep.get("surface", ""), ep.get("count", ""),
                             ep.get("guard", "")])
        if rows:
            lines.append("### Entry-point inventory")
            lines.append("")
            lines.append(_table(rows, ["Surface", "Count", "Guard"]))
            lines.append("")
    findings = static.get("findings") or []
    if findings:
        lines.append("### Static findings")
        lines.append("")
        for f in findings:
            if isinstance(f, dict):
                lines.append("- **%s** — %s (`%s:%s`, role %s, status %s)"
                             % (f.get("id", "?"), f.get("title", "?"),
                                f.get("file", "?"), f.get("line", "?"),
                                f.get("role", "?"), f.get("status", "?")))
        lines.append("")
    cves = static.get("historical_cves") or []
    if cves:
        lines.append("### Historical CVE — verified fixed")
        lines.append("")
        rows = []
        for cve in cves:
            if isinstance(cve, dict):
                rows.append([cve.get("id", ""), cve.get("class", ""),
                             cve.get("verdict", "")])
        if rows:
            lines.append(_table(rows, ["CVE / entry", "Class",
                                       "Fix verified"]))
            lines.append("")
    return "\n".join(lines)


def _render_dynamic(dynamic):
    """Section 3: dynamic probe table P1..Pn with Expected/Got/Verdict."""
    lines = ["## 3. Dynamic probes (local lab, single curl, one at a time)",
             ""]
    if not isinstance(dynamic, dict) or not dynamic:
        lines.append("Dynamic probes not run (static-only).")
        lines.append("")
        return "\n".join(lines)
    lab_url = dynamic.get("lab_url")
    if lab_url:
        lines.append("Lab: %s" % lab_url)
        lines.append("")
    probes = dynamic.get("probes") or []
    if not probes:
        lines.append("No probes run.")
        lines.append("")
        return "\n".join(lines)
    rows = []
    closed = 0
    total = 0
    for probe in probes:
        if not isinstance(probe, dict):
            continue
        total += 1
        verdict = str(probe.get("verdict", "")).strip().upper()
        if verdict in ("CLOSED", "PASS"):
            closed += 1
        rows.append([probe.get("id", "P%d" % total),
                     probe.get("probe", probe.get("title", "")),
                     probe.get("expected", ""),
                     probe.get("got", ""),
                     verdict])
    lines.append(_table(rows, ["#", "Probe", "Expected", "Got", "Verdict"]))
    lines.append("")
    lines.append("**%d/%d probes closed.**" % (closed, total))
    lines.append("")
    notes = dynamic.get("notes") or []
    for note in notes:
        lines.append("- %s" % note)
    if notes:
        lines.append("")
    return "\n".join(lines)


def _render_weak(verdict, static, dynamic):
    """Section 4: weak candidates (not findings — do not report them)."""
    weak = []
    for src in (static, dynamic, verdict):
        if isinstance(src, dict):
            weak.extend(src.get("weak_candidates") or [])
    lines = ["## 4. Weak candidates (NOT findings — do not report, "
             "do not park)", ""]
    if not weak:
        lines.append("No weak candidates recorded.")
        lines.append("")
        return "\n".join(lines)
    for w in weak:
        if isinstance(w, dict):
            lines.append("- **%s** — %s (CVSS ~%s). Reason: %s"
                         % (w.get("id", "?"), w.get("title", "?"),
                            w.get("cvss_score", "?"),
                            w.get("reason", "")))
        else:
            lines.append("- %s" % w)
    lines.append("")
    return "\n".join(lines)


def _collect_coverage_items(data, static, dynamic, verdict):
    """Collect what this audit did NOT test, with a reason each.

    Fed only by the audit run's own records — nothing is guessed:
    an explicit ``data["coverage"]`` list ({"item", "reason"} dicts or
    plain strings), the dynamic phase status/reason, skipped probe
    counts, binder skipped/deferred/unbound entries, factory fixtures
    that need manual setup, and static findings skipped by the guard
    database. Returns a list of {"item": ..., "reason": ...} dicts.
    """
    items = []

    def _add(item, reason):
        item = (item or "").strip()
        reason = (reason or "").strip()
        if item and not any(entry["item"] == item for entry in items):
            items.append({"item": item, "reason": reason or "no reason "
                         "recorded"})

    data = data or {}
    static = static or {}
    dynamic = dynamic or {}
    # Explicit coverage records supplied by the audit run.
    for entry in (data.get("coverage") or []):
        if isinstance(entry, dict):
            _add(entry.get("item") or entry.get("what"),
                 entry.get("reason") or entry.get("why"))
        elif entry:
            _add(str(entry), "")
    # Compat pre-check (v1.1): gaps it found, what it auto-installed,
    # and what it could NOT install — recorded in data["compat"]
    # by the audit flow (cli.py) so the coverage statement notes it.
    compat = data.get("compat") or {}
    for entry in (compat.get("coverage") or []):
        if isinstance(entry, dict):
            _add(entry.get("item") or entry.get("what"),
                 entry.get("reason") or entry.get("why"))
        elif entry:
            _add(str(entry), "")
    # Dynamic phase skipped as a whole (static-only, lab down, no login).
    if dynamic.get("status") == "skipped" or dynamic.get("reason"):
        _add("Dynamic probes",
             dynamic.get("reason") or "dynamic phase skipped")
    summary = dynamic.get("summary") or {}
    skipped = summary.get("skipped")
    if isinstance(skipped, int) and skipped > 0:
        _add("%d dynamic probe(s) skipped" % skipped,
             "skipped during the dynamic phase (see dynamic.json)")
    for probe in (dynamic.get("probes") or []):
        if not isinstance(probe, dict):
            continue
        verdict_text = str(probe.get("verdict", "")).strip().upper()
        if verdict_text in ("SKIPPED", "ERROR", "INCONCLUSIVE"):
            _add("Probe %s (%s)" % (probe.get("id", "?"),
                                    probe.get("probe")
                                    or probe.get("title", "")),
                 probe.get("reason") or probe.get("got")
                 or ("probe ended %s" % verdict_text.lower()))
    # Binder: sinks and entries the tactic binder could not cover.
    # skipped_entries is a LIST of entry dicts in current runs; older
    # runs (and resumed dynamic.json files) store only the COUNT, so
    # handle both shapes instead of crashing on the int.
    binder = dynamic.get("binder") or {}
    skipped = binder.get("skipped_entries")
    if isinstance(skipped, int):
        if skipped > 0:
            _add("%d skipped entry point(s)" % skipped,
                 "recorded by the tactic binder (see dynamic.json)")
    else:
        for entry in (skipped or []):
            if isinstance(entry, dict):
                _add("Binder entry: %s" % (entry.get("tactic")
                                           or entry.get("sink")
                                           or entry.get("name")
                                           or entry.get("type") or "?"),
                     entry.get("reason") or "skipped by the tactic binder")
            elif entry:
                _add("Binder entry: %s" % entry,
                     "skipped by the tactic binder")
    for key, label in (("deferred_bindings", "deferred binding"),
                       ("unbound_sinks", "unbound sink"),
                       ("uncovered_sinks", "uncovered sink")):
        entries = binder.get(key) or []
        if isinstance(entries, int):
            if entries > 0:
                _add("%d %s(s)" % (entries, label),
                     "recorded by the tactic binder (see dynamic.json)")
        else:
            for entry in entries:
                if isinstance(entry, dict):
                    _add("%s: %s" % (label, entry.get("sink")
                                     or entry.get("tactic") or "?"),
                         entry.get("reason") or
                         "not covered by the tactic binder")
                elif entry:
                    _add("%s: %s" % (label, entry),
                         "not covered by the tactic binder")
    # Factory: objects automation could not create, inapplicable classes, errors.
    factory = dynamic.get("factory") or {}
    for entry in (factory.get("manual") or []):
        if isinstance(entry, dict):
            _add("Fixture: %s" % (entry.get("object")
                                  or entry.get("type") or "?"),
                 entry.get("reason") or entry.get("note") or
                 "could not be created automatically; probes needing it were skipped (coverage gap)")
        elif entry:
            _add("Fixture: %s" % entry,
                 "could not be created automatically; probes needing it were skipped (coverage gap)")
    for entry in (factory.get("not_applicable") or []):
        if isinstance(entry, dict):
            _add("Not applicable: %s" % (entry.get("object")
                                         or entry.get("type") or "?"),
                 entry.get("reason") or "vector class not applicable "
                 "to this plugin type")
        elif entry:
            _add("Not applicable: %s" % entry,
                 "vector class not applicable to this plugin type")
    for entry in (factory.get("errors") or []):
        if isinstance(entry, dict):
            _add("Factory error: %s" % (entry.get("object")
                                        or entry.get("type") or "?"),
                 entry.get("reason") or entry.get("error") or
                 "fixture could not be created")
        elif entry:
            _add("Factory error: %s" % entry,
                 "fixture could not be created")
    # Static findings skipped by the guard database (known false positive).
    for entry in (static.get("guard_skipped") or []):
        if isinstance(entry, dict):
            _add("Static finding skipped by guard: %s"
                 % (entry.get("id") or entry.get("title") or "?"),
                 entry.get("reason") or "known false positive / guard")
        elif entry:
            _add("Static finding skipped by guard: %s" % entry,
                 "known false positive / guard")
    return items


def _render_coverage(data, static, dynamic, verdict):
    """Section 5: coverage — what was NOT tested, and why.

    A NO FINDING verdict must never read as "100% safe": it only means
    no finding passed the strict gate in the areas actually tested.
    This section states the gaps honestly, from the run's own records.
    """
    items = _collect_coverage_items(data, static, dynamic, verdict)
    lines = ["## 5. Coverage — what was NOT tested", ""]
    lines.append("A NO FINDING verdict means no finding passed the strict "
                 "gate in the areas actually tested. It is NOT a claim "
                 "that the plugin is safe or 100% free of vulnerabilities.")
    lines.append("")
    if not items:
        lines.append("No skipped items were recorded by this run. That "
                     "only means the run recorded no gaps — coverage is "
                     "still limited to the static review (section 2) and "
                     "the dynamic probes (section 3) above; anything "
                     "outside those was not tested.")
        lines.append("")
        return "\n".join(lines)
    for entry in items:
        lines.append("- **%s** — %s" % (entry["item"], entry["reason"]))
    lines.append("")
    return "\n".join(lines)


def render_patchstack_draft(finding, meta):
    """Patchstack report draft per finding (in English), DRAFT only.

    Follows references/report-templates.md (title, summary, affected,
    preconditions, steps, PoC, impact + CVSS, remediation). This is ONLY
    a draft — the user's manual approval is required, and the tool NEVER submits.
    Used for ``patchstack-draft.md`` in each finding folder.
    """
    finding = finding or {}
    meta = meta or {}
    ps = meta.get("patchstack") or finding.get("ps") or {}
    cvss = finding.get("cvss_score")
    vector = finding.get("cvss_vector")
    evidence = finding.get("dynamic_evidence") or finding.get("evidence")
    if _draft_patchstack_report is not None:
        return _draft_patchstack_report(finding, meta, ps, cvss, vector,
                                        evidence)
    # Fallback when verdict.py cannot be imported: a minimal standalone draft.
    name = meta.get("name") or meta.get("slug") or "Plugin"
    version = meta.get("version") or "?"
    bug_type = _bug_type(finding)
    affected_lines = [
        "- Plugin: %s (slug: `%s`), version %s"
        % (name, meta.get("slug") or "?", version),
        "- File/line: `%s:%s`" % (finding.get("file") or "?",
                                  finding.get("line") or "?"),
    ]
    if bug_type:
        affected_lines.append("- Bug type: %s" % bug_type)
    affected_lines.append(
        "- CVSS v3.1: %s (`%s`)"
        % (cvss if cvss is not None else "not assessed yet", vector or ""))
    lines = [
        "> **DRAFT — DO NOT SUBMIT.** This draft was created by wp-audit and "
        "MUST be approved manually by the user before sending to "
        "Patchstack. This tool never submits by itself.",
        "",
        "# [%s %s] %s" % (name, version,
                          finding.get("title") or "Vulnerability"),
        "",
        "## Summary",
        "",
        finding.get("impact") or finding.get("description") or "",
        "",
        "## Affected",
        "",
        *affected_lines,
        "",
        "## Preconditions",
        "",
        "- Attacker role: %s." % (finding.get("role") or "?"),
        "",
        "## Steps to reproduce",
        "",
        "[FILL IN REPRODUCTION STEPS FROM THE LAB POC]",
        "",
        "## Impact",
        "",
        finding.get("impact") or "",
        "",
        "## Remediation",
        "",
        finding.get("suggested_fix") or "",
        "",
    ]
    return "\n".join(lines)


def build_audit_json(data):
    """Build the full audit summary as a dict (for audit.json).

    Used by the CLI to write ``audit.json`` next to ``report.md``;
    ``render_report()`` also calls it automatically. Structure: tool +
    plugin identity, static/dynamic summaries, verdict (including gate,
    warnings, duplicate check), coverage (what was NOT tested),
    findings list, and compliance.
    """
    data = data or {}
    fetch = data.get("fetch") or data.get("meta") or {}
    static = data.get("static") or {}
    dynamic = data.get("dynamic") or {}
    verdict = data.get("verdict") or {}
    ps = _get(fetch, "patchstack", default={}) or data.get("ps") or {}
    findings = (data.get("findings") or static.get("findings")
                or verdict.get("findings") or [])
    probes = dynamic.get("probes") or []
    closed = sum(1 for p in probes
                 if isinstance(p, dict)
                 and str(p.get("verdict", "")).strip().upper()
                 in ("CLOSED", "PASS"))
    return {
        "tool": "wp-audit",
        "version": _TOOL_VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "canary_suffix": data.get("canary_suffix"),
        "plugin": {
            "name": fetch.get("name"),
            "slug": fetch.get("slug"),
            "version": fetch.get("version"),
            "active_installs": fetch.get("active_installs"),
            "is_latest": fetch.get("is_latest"),
        },
        "patchstack": {
            "present": ps.get("present"),
            "patched": ps.get("patched"),
            "vdp": ps.get("vdp"),
            "mvdp": ps.get("mvdp"),
        },
        "static_summary": {
            "files": static.get("files"),
            "lines": static.get("lines"),
            "entry_points": len(static.get("entry_points") or []),
            "findings": len(static.get("findings") or []),
        },
        "dynamic_summary": {
            "lab_url": dynamic.get("lab_url"),
            "probes_total": len(probes),
            "probes_closed": closed,
        },
        "verdict": {
            "decision": verdict.get("decision"),
            "rationale": verdict.get("rationale"),
            "cvss_score": verdict.get("cvss_score"),
            "severity": verdict.get("severity"),
            "checks_passed": verdict.get("checks_passed"),
            "checks_failed": verdict.get("checks_failed"),
            "gate": verdict.get("gate"),
            "warnings": verdict.get("warnings"),
            "duplicate_check": verdict.get("duplicate_check"),
        },
        "coverage": _collect_coverage_items(data, static, dynamic, verdict),
        "findings": findings,
        "compliance": {
            "submitted_to_patchstack": False,
            "vendor_contacted": False,
            "lab_only": True,
        },
    }


def write_audit_json(audit_dir, data):
    """Write audit.json (from build_audit_json) next to report.md.

    Return the file path, or None when audit_dir is empty.
    """
    if not audit_dir:
        return None
    import json
    os.makedirs(audit_dir, exist_ok=True)
    path = os.path.join(audit_dir, "audit.json")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(build_audit_json(data), fh, indent=2,
                  ensure_ascii=False)
        fh.write("\n")
    return path


def _severity_folder(finding):
    """Severity-level folder name for one finding.

    Zero-day = flag ``zero_day=True`` (not from the score). Otherwise from
    the CVSS score via cvss.severity(): None/Low -> low, Medium -> medium,
    High -> high, Critical -> critical.
    """
    if finding.get("zero_day") is True:
        return "zero-day"
    score = finding.get("cvss_score")
    if score is None and finding.get("cvss_vector") and cvss_score:
        try:
            score = cvss_score(finding["cvss_vector"])
        except ValueError:
            score = None
    if score is None or cvss_severity is None:
        return "low"
    sev = cvss_severity(float(score))
    return {"None": "low", "Low": "low", "Medium": "medium",
            "High": "high", "Critical": "critical"}.get(sev, "low")


def _slug_from_audit_dir(audit_dir):
    """Take the slug from the audit directory name ``<slug>-<version>``."""
    base = os.path.basename(os.path.abspath(audit_dir))
    parts = base.split("-")
    # Drop the trailing version segment (a segment starting with a digit: 5.10.1).
    while len(parts) > 1 and parts[-1] and parts[-1][0].isdigit():
        parts.pop()
    return "-".join(parts) or base


def _safe_folder_name(text):
    """Safe folder name: only letters/digits/'-'/'_', the rest '_'."""
    cleaned = re.sub(r"[^A-Za-z0-9_-]+", "_", str(text or "finding"))
    return cleaned.strip("_") or "finding"


def _write_text(path, content):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(content)
    return path


def _finding_steps(finding):
    """PoC steps (list of strings) from whichever keys may be present."""
    steps = (finding.get("steps") or finding.get("poc_steps")
             or (finding.get("dynamic_evidence") or {}).get("steps")
             or (finding.get("evidence") or {}).get("steps")
             or finding.get("reproduce_steps") or [])
    if isinstance(steps, str):
        steps = [steps]
    cleaned = []
    for step in steps or []:
        if isinstance(step, (list, tuple)):
            # argv list, or a character list from older runs:
            # join single characters back into the command.
            if step and all(isinstance(c, str) and len(c) == 1
                            for c in step):
                cleaned.append("".join(step))
            else:
                cleaned.append(" ".join(str(c) for c in step))
        elif isinstance(step, dict):
            cleaned.append(str(step.get("command")
                               or step.get("step") or step))
        else:
            cleaned.append(str(step))
    return cleaned


# --- Finding-folder enrichment (workstream F) ---------------------------
# Shared helpers for the Standard Information block, per-step PoC
# explanations, the "How to reproduce" narrative and the "Additional
# information" section. Every value comes from the finding / meta
# objects; anything genuinely missing is rendered as an explicit
# "[FILL IN — ...]" placeholder, never invented.

_FILL_IN = "[FILL IN — %s]"


def _bug_type(finding):
    """Explicit vulnerability class: the finding's own field, else
    derived from its kind/title via verdict.bug_type_for()."""
    finding = finding or {}
    bug_type = (finding.get("bug_type") or "").strip() \
        if isinstance(finding.get("bug_type"), str) else finding.get("bug_type")
    if bug_type:
        return str(bug_type)
    if _bug_type_for is not None:
        try:
            return _bug_type_for(finding.get("kind"),
                                 finding.get("title"))
        except Exception:
            return None
    return None


def _severity_label(finding):
    """Severity label: the finding's own field, else derived from its
    CVSS score. None when no score has been assessed yet."""
    finding = finding or {}
    severity = finding.get("severity")
    if severity:
        return str(severity)
    score = finding.get("cvss_score")
    if score is None and finding.get("cvss_vector") and cvss_score:
        try:
            score = cvss_score(finding["cvss_vector"])
        except (ValueError, TypeError):
            score = None
    if score is not None and cvss_severity is not None:
        try:
            return cvss_severity(float(score))
        except (ValueError, TypeError):
            return None
    return None


def _cvss_text(finding):
    """CVSS as "score (Severity) (`vector`)", or None when unassessed."""
    finding = finding or {}
    score = finding.get("cvss_score")
    vector = finding.get("cvss_vector") or ""
    if score is None and vector and cvss_score:
        try:
            score = cvss_score(vector)
        except (ValueError, TypeError):
            score = None
    if score is None:
        return None
    try:
        score_text = "%.1f" % float(score)
    except (ValueError, TypeError):
        return None
    severity = _severity_label(finding)
    text = score_text
    if severity:
        text += " (%s)" % severity
    if vector:
        text += " (`%s`)" % vector
    return text


def _vdp_status(finding, meta):
    """(vdp, mvdp) as recorded in meta/finding, else (None, None).

    Patchstack records the VDP status under meta["patchstack"]["vdp"]
    (or meta["vdp"]); mVDP under the matching "mvdp" key. A value of
    False/None means "not recorded", not "no VDP" — the literal
    strings ("No VDP", "not indicated") are passed through as recorded.
    """
    meta = meta or {}
    finding = finding or {}
    ps = meta.get("patchstack") if isinstance(meta.get("patchstack"),
                                              dict) else {}
    vdp = (meta.get("vdp") or ps.get("vdp") or finding.get("vdp")
           or (finding.get("ps") or {}).get("vdp"))
    mvdp = (meta.get("mvdp") if meta.get("mvdp") is not None else
            ps.get("mvdp") if ps.get("mvdp") is not None else
            finding.get("mvdp") if finding.get("mvdp") is not None else
            (finding.get("ps") or {}).get("mvdp"))
    if isinstance(mvdp, bool):
        mvdp = "yes" if mvdp else "no"
    return (str(vdp) if vdp not in (None, "") else None,
            str(mvdp) if mvdp not in (None, "") else None)


def _affected_range(finding, meta):
    """Affected version range, or None when it cannot be stated.

    A recorded fixed version bounds the range ("< fixed"); otherwise
    the tested version is the honest upper bound ("<= tested, no fixed
    version recorded"). Never invents a fixed version.
    """
    finding = finding or {}
    meta = meta or {}
    version = meta.get("version") or finding.get("version")
    fixed = str(finding.get("fixed_version") or "").strip()
    if fixed:
        if version:
            return "< %s (fixed in %s; tested version %s)" % (
                fixed, fixed, version)
        return "< %s (fixed in %s)" % (fixed, fixed)
    if version:
        return ("<= %s (tested version; no fixed version recorded)"
                % version)
    return None


def _render_information_block(finding, meta):
    """Standard Information header block for poc.md, documentation.md
    and technique.md (and, in both languages, manual-test.md).

    Returns a list of markdown lines: "## Information" + a Field/Value
    table. Every row is filled from the finding/meta objects; a row
    whose source does not exist anywhere in the pipeline carries an
    explicit "[FILL IN — ...]" placeholder.
    """
    meta = meta or {}
    finding = finding or {}
    name = meta.get("name") or meta.get("slug") or "Plugin"
    slug = meta.get("slug") or finding.get("slug") or "?"
    version = meta.get("version") or finding.get("version")
    bug_type = _bug_type(finding)
    severity = _severity_label(finding)
    cvss_text = _cvss_text(finding)
    role = finding.get("role")
    vdp, mvdp = _vdp_status(finding, meta)
    if vdp is None and mvdp is None:
        vdp_text = _FILL_IN % "VDP/mVDP status"
    else:
        vdp_text = "VDP: %s; mVDP: %s" % (
            vdp if vdp is not None else "not recorded",
            mvdp if mvdp is not None else "not recorded")
    affected = _affected_range(finding, meta)
    rows = [
        ["Plugin", "%s (slug: `%s`)" % (name, slug)],
        ["Version tested", str(version) if version else
         _FILL_IN % "tested version"],
        ["Bug type", bug_type if bug_type else
         _FILL_IN % "vulnerability class"],
        ["Severity", severity if severity else
         _FILL_IN % "severity (CVSS not assessed yet)"],
        ["CVSS", cvss_text if cvss_text else
         _FILL_IN % "CVSS not assessed yet"],
        ["Attacker role", str(role) if role else
         _FILL_IN % "attacker role"],
        ["VDP / mVDP", vdp_text],
        ["Affected versions", affected if affected else
         _FILL_IN % "affected version range"],
    ]
    return ["## Information", "",
            _table(rows, ["Field", "Value"]), ""]


def _render_information_block_id(finding, meta):
    """Indonesian-labelled Standard Information block for the
    manual-test.md id variant (same values as the English block)."""
    meta = meta or {}
    finding = finding or {}
    name = meta.get("name") or meta.get("slug") or "Plugin"
    slug = meta.get("slug") or finding.get("slug") or "?"
    version = meta.get("version") or finding.get("version")
    bug_type = _bug_type(finding)
    severity = _severity_label(finding)
    cvss_text = _cvss_text(finding)
    role = finding.get("role")
    vdp, mvdp = _vdp_status(finding, meta)
    if vdp is None and mvdp is None:
        vdp_text = "[ISI — status VDP/mVDP]"
    else:
        vdp_text = "VDP: %s; mVDP: %s" % (
            vdp if vdp is not None else "tidak tercatat",
            mvdp if mvdp is not None else "tidak tercatat")
    affected = _affected_range(finding, meta)
    rows = [
        ["Plugin", "%s (slug: `%s`)" % (name, slug)],
        ["Versi yang diuji", str(version) if version else
         "[ISI — versi yang diuji]"],
        ["Jenis bug", bug_type if bug_type else
         "[ISI — kelas kerentanan]"],
        ["Tingkat keparahan", severity if severity else
         "[ISI — tingkat keparahan (CVSS belum dinilai)]"],
        ["CVSS", cvss_text if cvss_text else
         "[ISI — CVSS belum dinilai]"],
        ["Role penyerang", str(role) if role else
         "[ISI — role penyerang]"],
        ["VDP / mVDP", vdp_text],
        ["Versi terdampak", affected if affected else
         "[ISI — rentang versi terdampak]"],
    ]
    return ["## Informasi", "",
            _table(rows, ["Field", "Value"]), ""]


def _parse_curl_step(step):
    """(method, target-path) parsed from one curl command string.

    Method: the -X/--request value, else POST when a --data/-d flag is
    present, else GET. Target: the path+query of the first http(s) URL
    (lab host stripped), else the first quoted path-like token, else
    None. Returns (None, None) for a step that is not a curl command.
    """
    text = str(step or "")
    if "curl" not in text:
        return None, None
    method_match = re.search(r"(?:-X|--request)[\s=]+([A-Za-z]+)", text)
    if method_match:
        method = method_match.group(1).upper()
    elif re.search(r"(?:--data(?:-binary|-urlencode)?|--data-ascii|-d)"
                   r"(?:\s|=)", text):
        method = "POST"
    else:
        method = "GET"
    url_match = re.search(r"https?://[^\s'\"`]+", text)
    if url_match:
        url = url_match.group(0).rstrip("'`\"")
        target = re.sub(r"^https?://[^/]+", "", url) or "/"
        return method, target
    path_match = re.search(r"['\"](/?[\w\-./?=&%]+)['\"]", text)
    if path_match:
        return method, path_match.group(1)
    return method, None


def _step_explanation(step, index, total, finding):
    """One "what this does / what to observe" line for a PoC step.

    Derived only from the step's own text (method + target parsed out
    of the curl command), the finding's attacker role, and its recorded
    expected result — no intent is invented. A step that carries no
    usable metadata gets the plain factual fallback line.
    """
    finding = finding or {}
    role = finding.get("role") or "?"
    method, target = _parse_curl_step(step)
    is_last = (index + 1 >= total)
    expected = (finding.get("expected_result") or "").strip()
    if method is None:
        return ("Carry out this step as %s; observe the response "
                "before continuing." % role)
    uses_cookie = ("-b " in str(step) or "--cookie" in str(step)
                   or "-c " in str(step))
    cookie_note = (" using the %s session cookie" % role
                   if uses_cookie else "")
    what = "Sends %s %s as %s%s" % (
        method, target if target else "a request", role, cookie_note)
    if is_last and expected:
        return "%s; observe: %s" % (what, expected)
    if is_last:
        return ("%s; observe the response for the impact marker "
                "before concluding." % what)
    return "%s; observe the response before continuing." % what


def _render_reproduce(finding, meta):
    """"How to reproduce" — a narrative end-to-end reproduction for
    documentation.md, distinct from the curl steps in poc.md.

    Written from the finding's own steps/evidence: log in as the
    attacker role, send each request in order, observe the impact.
    Steps that the finding does not record (e.g. how the attacker
    session/nonce is obtained when no step shows a login) are marked
    "[FILL IN — ...]", never invented.
    """
    finding = finding or {}
    meta = meta or {}
    role = finding.get("role") or "?"
    name = meta.get("name") or meta.get("slug") or "Plugin"
    version = meta.get("version") or finding.get("version") or "?"
    lab_url = finding.get("lab_url") or meta.get("lab_url") or ""
    steps = _finding_steps(finding)
    expected = (finding.get("expected_result") or "").strip()
    lines = ["## How to reproduce", "",
             "In the lab, act as %s against %s %s%s."
             % (role, name, version,
                " (%s)" % lab_url if lab_url else ""),
             ""]
    if not steps:
        lines.append(_FILL_IN % "end-to-end reproduction steps from "
                     "the lab PoC: log in as %s, send the request that "
                     "triggers the impact, and observe the result"
                     % role)
        if expected:
            lines.append("")
            lines.append("Expected result: %s" % expected)
        lines.append("")
        return lines
    has_login = any("wp-login" in s for s in steps)
    has_session = any("cookie" in s.lower() or "-b " in s
                      or "nonce" in s.lower() for s in steps)
    if role not in ("unauthenticated", "anonymous") and not has_login \
            and not has_session:
        lines.append(_FILL_IN % "how the %s session (login command / "
                     "cookie file) and nonce for the requests below are "
                     "obtained in the lab" % role)
        lines.append("")
    for n, step in enumerate(steps, 1):
        method, target = _parse_curl_step(step)
        if method is None:
            lines.append("%d. %s" % (n, str(step).strip()))
            continue
        if "wp-login" in str(step):
            lines.append("%d. Log in as %s by sending %s %s (a 302 "
                         "redirect from wp-login.php means the login "
                         "succeeded)." % (n, role, method, target or ""))
            continue
        lines.append("%d. Send %s %s as %s."
                     % (n, method, target or "a request", role))
    lines.append("")
    if expected:
        lines.append("Observe: %s" % expected)
    else:
        lines.append(_FILL_IN % "what to observe that proves the "
                     "impact (response / marker / changed state)")
    lines.append("")
    return lines


def _duplicate_matches(finding, meta):
    """Matched known entries for the References section.

    Sources, in order: the same-day duplicate check recorded on the
    finding (finding["duplicate_check"], or the verdict dict's
    "duplicate_check" — evaluate() stores the full duplicate_check()
    result there), then Patchstack entries recorded in meta. Each
    match is (label, url, source); a match without a URL still counts
    (label only). Deduplicated by URL, then by label.
    """
    finding = finding or {}
    meta = meta or {}
    dup = finding.get("duplicate_check")
    if not isinstance(dup, dict):
        verdict = finding.get("verdict")
        if isinstance(verdict, dict):
            dup = verdict.get("duplicate_check")
    if not isinstance(dup, dict):
        dup = meta.get("duplicate_check")
    refs = []
    seen = set()

    def _add(label, url, source):
        label = (label or "").strip()
        url = (url or "").strip()
        key = url or label
        if not key or key in seen:
            return
        seen.add(key)
        refs.append((label, url, source or ""))

    if isinstance(dup, dict):
        for match in dup.get("matches") or []:
            if isinstance(match, dict):
                _add(match.get("cve_id") or match.get("title")
                     or match.get("entry") or "matched entry",
                     match.get("url"), match.get("source"))
                for record in match.get("corpus") or []:
                    if isinstance(record, dict):
                        _add(record.get("cve_id") or record.get("id")
                             or record.get("title") or "corpus entry",
                             record.get("url"), "cve-corpus")
    ps = meta.get("patchstack") if isinstance(meta.get("patchstack"),
                                              dict) else {}
    for entry in ps.get("entries") or []:
        if isinstance(entry, dict) and entry.get("url"):
            _add(entry.get("title") or entry.get("class")
                 or "Patchstack entry", entry.get("url"), "patchstack")
    return refs


def _related_findings(finding):
    """IDs of findings related to this one (dedup/merged refs).

    From the finding's merged/related ids when the model carries them;
    [] when it carries none.
    """
    finding = finding or {}
    related = []
    for key in ("related_findings", "related", "merged_from"):
        value = finding.get(key)
        if isinstance(value, str):
            related.append(value)
        elif isinstance(value, (list, tuple)):
            related.extend(str(v) for v in value if v)
    vectors = finding.get("vectors")
    if isinstance(vectors, (list, tuple)):
        related.extend(str(v) for v in vectors if v)
    deduped = []
    for item in related:
        if item not in deduped:
            deduped.append(item)
    return deduped


def _lab_environment(finding, meta):
    """Lab environment values as recorded in finding/meta, else None.

    The CLI threads the sources into the render meta: the compat
    pre-check records the lab's WP/PHP versions (compat.json "lab")
    and Stage 1 records the applied profiles (static.json
    "lab_profiles"). When a caller renders without that meta, the
    values read as None and the renderer shows an explicit
    "[FILL IN — ...]" placeholder instead of inventing a version.
    """
    finding = finding or {}
    meta = meta or {}
    lab = meta.get("lab") if isinstance(meta.get("lab"), dict) else {}
    profile = (finding.get("lab_profile") or meta.get("lab_profile")
               or lab.get("profile"))
    profiles = meta.get("lab_profiles") or lab.get("profiles")
    if isinstance(profiles, dict):
        confirmed = profiles.get("confirmed")
        if isinstance(confirmed, (list, tuple)) and confirmed:
            profile = ", ".join(str(p) for p in confirmed)
        elif isinstance(confirmed, str) and confirmed:
            profile = confirmed
    elif isinstance(profiles, (list, tuple)) and profiles:
        profile = ", ".join(str(p) for p in profiles)
    return {
        "wordpress_version": (finding.get("wordpress_version")
                              or meta.get("wordpress_version")
                              or finding.get("wp_version")
                              or meta.get("wp_version")
                              or lab.get("wordpress_version")
                              or lab.get("wp_version")),
        "php_version": (finding.get("php_version")
                        or meta.get("php_version")
                        or lab.get("php_version")),
        "lab_profile": profile,
        "lab_url": finding.get("lab_url") or meta.get("lab_url"),
    }


def _render_additional_info(finding, meta):
    """Additional information for documentation.md: lab environment,
    references, and related findings in the same audit.

    References come from the duplicate check / Patchstack entries
    (see _duplicate_matches); when the finding matches no known
    entry the section says the literal line "none". Related findings
    likewise read "none" when the model carries no merged/related ids.
    """
    finding = finding or {}
    env = _lab_environment(finding, meta)
    lines = ["## Additional information", "",
             "### Lab environment", ""]
    lines.append("- WordPress version: %s"
                 % (env["wordpress_version"] or
                    _FILL_IN % "WordPress version in the lab"))
    lines.append("- PHP version: %s"
                 % (env["php_version"] or
                    _FILL_IN % "PHP version in the lab"))
    lines.append("- Lab profile: %s"
                 % (env["lab_profile"] or
                    _FILL_IN % "lab profile used (if any)"))
    lines.append("- Lab URL: %s"
                 % (env["lab_url"] or "not recorded"))
    lines.append("")
    lines.append("### References")
    lines.append("")
    refs = _duplicate_matches(finding, meta)
    if not refs:
        lines.append("none")
    else:
        for label, url, source in refs:
            if url:
                lines.append("- %s (%s): %s" % (label, source, url)
                             if source else "- %s: %s" % (label, url))
            else:
                lines.append("- %s" % label)
    lines.append("")
    lines.append("### Related findings in this audit")
    lines.append("")
    related = _related_findings(finding)
    if not related:
        lines.append("none")
    else:
        for item in related:
            lines.append("- %s" % item)
    lines.append("")
    return lines


def _render_poc_md(finding, meta):
    """poc.md — executable PoC, single-curl steps one at a time."""
    name = meta.get("name") or meta.get("slug") or "Plugin"
    version = meta.get("version") or finding.get("version") or "?"
    steps = _finding_steps(finding)
    lines = [
        "# PoC — %s" % (finding.get("title") or "Finding"),
        "",
        "- Plugin: %s %s (slug: `%s`)" % (name, version,
                                          meta.get("slug") or "?"),
        "- Attacker role: %s" % (finding.get("role") or "?"),
        "- CVSS: %s (`%s`)" % (finding.get("cvss_score") or "?",
                               finding.get("cvss_vector") or ""),
        "- Lab: %s (lab-only — NEVER run against a live site)"
        % (finding.get("lab_url") or "http://127.0.0.1:8080"),
        "",
    ]
    lines.extend(_render_information_block(finding, meta))
    lines.extend([
        "## Prerequisites",
        "",
        "- Lab WordPress running (`wp-audit lab up`).",
        "- Dummy account for the attacker role created "
        "(`lab.py ensure_user`).",
        "- Needed fixtures created (`ensure_fixtures`).",
        "",
        "## Steps (one curl per command, one at a time)",
        "",
    ])
    if steps:
        for n, step in enumerate(steps, 1):
            lines.append("%d. `%s`" % (n, step))
            lines.append("   %s"
                         % _step_explanation(step, n - 1, len(steps),
                                             finding))
    else:
        lines.append("1. [FILL IN STEP 1 FROM THE LAB POC — one curl "
                     "command, with the cookie/nonce used]")
        lines.append("2. [FILL IN STEP 2 — etc.]")
    lines.append("")
    lines.append("## Expected result")
    lines.append("")
    lines.append(finding.get("expected_result")
                 or "[FILL IN — the response/evidence showing impact, "
                    "with a unique marker visible]")
    lines.append("")
    lines.append("## Negative controls (must run)")
    lines.append("")
    lines.append("- Clean control: the same request with clean input "
                 "does not trigger impact.")
    lines.append("- Role control: a lower role / logged-out user gets "
                 "401/403.")
    lines.append("- Positive control: admin can do the same action via "
                 "the official path (proves the fixtures are not broken).")
    lines.append("")
    lines.append("## Cleanup")
    lines.append("")
    lines.append("Restore all fixtures to their original state (delete "
                 "test data, restore display_name/content, delete dummy "
                 "accounts if needed).")
    lines.append("")
    return "\n".join(lines)


def _render_documentation_md(finding, meta):
    """documentation.md — description, root cause, impact, affected code."""
    lines = [
        "# Documentation — %s" % (finding.get("title") or "Finding"),
        "",
    ]
    lines.extend(_render_information_block(finding, meta))
    lines.extend([
        "## Description",
        "",
        finding.get("description") or finding.get("impact") or "",
        "",
        "## Root cause",
        "",
        "- Hypothesis: %s" % (finding.get("hypothesis") or "-"),
        "- Existing guard: %s" % (finding.get("guard") or "-"),
        "- Missing condition: %s"
        % (finding.get("missing_condition") or "-"),
        "",
        "## Affected code",
        "",
        "- File: `%s:%s`" % (finding.get("file") or "?",
                             finding.get("line") or "?"),
    ])
    snippet = finding.get("snippet")
    if snippet:
        lines.append("")
        lines.append("```php")
        lines.append(snippet)
        lines.append("```")
    lines.append("")
    lines.append("## Impact")
    lines.append("")
    lines.append(finding.get("impact") or "-")
    lines.append("")
    lines.extend(_render_reproduce(finding, meta))
    # Attack narrative (spec #10): the chain as a story — tactic ->
    # probe -> exploit -> impact — built by wpaudit/narrative.py from
    # the finding's provenance (only when present).
    narrative = finding.get("narrative")
    if narrative:
        lines.append("## Attack narrative")
        lines.append("")
        lines.append(str(narrative).strip())
        lines.append("")
    lines.append("## CVSS")
    lines.append("")
    lines.append("- Score: %s" % (finding.get("cvss_score") or "?"))
    lines.append("- Vector: `%s`" % (finding.get("cvss_vector") or ""))
    lines.append("- Zero Day: %s"
                 % ("yes" if finding.get("zero_day") else "no"))
    if finding.get("confidence"):
        lines.append("- Confidence: %s" % finding.get("confidence"))
    lines.append("")
    lines.append("## Scope")
    lines.append("")
    lines.append("- Attacker role: %s" % (finding.get("role") or "?"))
    lines.append("- Nonce: %s" % (finding.get("nonce") or "n/a"))
    lines.append("- VDP/mVDP: %s"
                 % (meta.get("vdp") or meta.get("patchstack", {}).get("vdp")
                    or "?"))
    lines.append("")
    lines.append("## Suggested fix")
    lines.append("")
    lines.append(finding.get("suggested_fix")
                 or "Add a capability check (current_user_can) + nonce "
                    "check to the affected handler, and escape output "
                    "when rendering.")
    lines.append("")
    lines.extend(_render_additional_info(finding, meta))
    # Verbose log excerpt (spec update #3): contextual evidence so
    # this level folder is self-contained — log quotes relevant to
    # this finding, filled in by the coordinator from progress.log at render.
    excerpt = finding.get("log_excerpt")
    if excerpt:
        lines.append("## Verbose log (excerpt)")
        lines.append("")
        lines.append("```")
        lines.append(str(excerpt)[:3000])
        lines.append("```")
        lines.append("")
    return "\n".join(lines)


def _render_manual_test_md(finding, meta, lang="en"):
    """manual-test.md — manual test guide.

    Language split (spec #9): `en` (default) = English; `id` =
    Indonesian. This is one of only three things the `id` setting
    switches (verbose log, menu, manual-test.md) — everything else
    stays English.
    """
    name = meta.get("name") or meta.get("slug") or "Plugin"
    version = meta.get("version") or finding.get("version") or "?"
    steps = _finding_steps(finding)
    if str(lang or "en").lower().startswith("id"):
        return _render_manual_test_md_id(finding, meta, name, version,
                                         steps)
    lines = [
        "# Manual Test — %s" % (finding.get("title") or "Finding"),
        "",
        "Run this yourself in the local lab when the automated PoC was "
        "blocked or has not run yet.",
        "",
    ]
    lines.extend(_render_information_block(finding, meta))
    lines.extend([
        "## Preparation",
        "",
        "- Lab running: `wp-audit lab up` (check `wp-audit lab status`).",
        "- Plugin %s %s active in the lab." % (name, version),
        "- Dummy account: log in as `%s` (role %s)."
        % (finding.get("test_user") or "<test user>",
           finding.get("role") or "?"),
        "",
        "## Steps",
        "",
    ])
    if steps:
        for n, step in enumerate(steps, 1):
            lines.append("%d. Run this one command in your terminal, wait for "
                         "the result, then continue:" % n)
            lines.append("")
            lines.append("   ```sh")
            lines.append("   %s" % step)
            lines.append("   ```")
            lines.append("")
    else:
        lines.append("1. [FILL IN STEP 1 — one curl command, wait for "
                     "the result, then continue to the next step]")
        lines.append("")
    lines.extend([
        "## Expected result",
        "",
        finding.get("expected_result")
        or "[FILL IN — what should be visible if this finding is real]",
        "",
        "## Negative controls",
        "",
        "- Repeat the steps above as a logged-out user → must fail "
        "(401/403).",
        "- Repeat with clean input (no payload) → no impact.",
        "",
        "## Cleanup",
        "",
        "Restore fixtures to their original state after the test.",
        "",
        "## Notes (common misreads)",
        "",
        "- A 302 from `wp-login.php` = SUCCESSFUL login (redirect), "
        "not a failure.",
        "- The cookie file is named `cookies-<user>.txt` — digit `1`, "
        "not letter `l`.",
        "- The nonce for WP forms is the `wp_nonce` parameter (not "
        "`ure_nonce`).",
        "- If the admin bar is missing from the curl HTML, suspect a "
        "LiteSpeed Cache ESI artifact: disable LiteSpeed Cache first, "
        "then repeat.",
        "",
    ])
    return "\n".join(lines)


def _render_manual_test_md_id(finding, meta, name, version, steps):
    """manual-test.md Indonesian version (language=id setting)."""
    lines = [
        "# Tes Manual — %s" % (finding.get("title") or "Finding"),
        "",
        "Panduan ini untuk Anda: jalankan sendiri di lab lokal "
        "bila PoC otomatis terblokir atau belum sempat dijalankan.",
        "",
    ]
    lines.extend(_render_information_block_id(finding, meta))
    lines.extend([
        "## Persiapan",
        "",
        "- Lab jalan: `wp-audit lab up` (cek `wp-audit lab status`).",
        "- Plugin %s %s aktif di lab." % (name, version),
        "- Akun dummy: login sebagai `%s` (role %s)."
        % (finding.get("test_user") or "<user uji>",
           finding.get("role") or "?"),
        "",
        "## Langkah",
        "",
    ])
    if steps:
        for n, step in enumerate(steps, 1):
            lines.append("%d. Jalankan satu perintah ini di terminal, "
                         "tunggu hasilnya, baru lanjut:" % n)
            lines.append("")
            lines.append("   ```sh")
            lines.append("   %s" % step)
            lines.append("   ```")
            lines.append("")
    else:
        lines.append("1. [ISI LANGKAH 1 — satu perintah curl, tunggu "
                     "hasilnya, baru lanjut ke langkah berikut]")
        lines.append("")
    lines.extend([
        "## Hasil yang diharapkan",
        "",
        finding.get("expected_result")
        or "[ISI — apa yang harus terlihat bila temuan ini nyata]",
        "",
        "## Kontrol negatif",
        "",
        "- Ulangi langkah di atas sebagai pengguna logged-out → harus "
        "gagal (401/403).",
        "- Ulangi dengan input bersih (tanpa payload) → tidak ada dampak.",
        "",
        "## Cleanup",
        "",
        "Kembalikan fixture ke keadaan semula setelah tes selesai.",
        "",
        "## Catatan (sering bikin salah baca)",
        "",
        "- 302 dari `wp-login.php` = login BERHASIL (redirect), bukan gagal.",
        "- File cookie bernama `cookies-<user>.txt` — huruf `1` (angka), "
        "bukan huruf `l`.",
        "- Nonce untuk form WP adalah parameter `wp_nonce` (bukan "
        "`ure_nonce`).",
        "- Bila admin bar tidak muncul di HTML hasil curl, curigai ESI "
        "LiteSpeed Cache: nonaktifkan dulu LiteSpeed Cache, lalu ulangi.",
        "",
    ])
    return "\n".join(lines)


def _render_technique_md(finding, meta):
    """technique.md — provenance: vector/probe/technique/tool that found it."""
    lines = [
        "# Technique — %s" % (finding.get("title") or "Finding"),
        "",
        "Provenance notes so this technique is reusable in the next "
        "audit — not just one-off evidence.",
        "",
    ]
    lines.extend(_render_information_block(finding, meta))
    lines.extend([
        "## How this finding was found",
        "",
        "- Attack-vector id: `%s`"
        % (finding.get("vector_id") or finding.get("attack_vector") or "-"),
        "- Probe template: `%s`"
        % (finding.get("probe_template") or finding.get("probe_id") or "-"),
        "- Technique: %s" % (finding.get("technique") or "-"),
        "- Tools: %s"
        % (finding.get("tools") or "wp-audit (fetch + static + probes), "
                                  "curl (single-curl, lab-only)"),
        "",
    ])
    lines.extend([
        "## Attack pattern",
        "",
        "- Hypothesis: %s" % (finding.get("hypothesis") or "-"),
        "- Guard looked for: %s" % (finding.get("guard") or "-"),
        "- Missing condition: %s"
        % (finding.get("missing_condition") or "-"),
        "",
        "## Reuse (next audit)",
        "",
        "- Worth trying as variants: other endpoints/parameters/fields "
        "with the same guard (sibling pattern).",
        "- If this pattern shows up again, add the probe template to "
        "`data/probe_library.json` and the vector to "
        "`data/attack_matrix.json` so the next audit finds it "
        "automatically.",
        "- Guard database: record this guard so variants still blocked "
        "by the same guard are not re-tested blindly.",
        "",
    ])
    # Dedup info (spec update #3): when this finding is the merge of
    # several similar vectors/findings, record them all here.
    vectors = finding.get("vectors")
    merged = finding.get("merged_from")
    if vectors or merged:
        lines.append("## Merged vectors / findings (dedup)")
        lines.append("")
        if vectors:
            lines.append("- Vectors: %s" % ", ".join(
                str(v) for v in vectors))
        if merged:
            lines.append("- Merged from: %s" % ", ".join(
                str(m) for m in merged))
        lines.append("")
    excerpt = finding.get("log_excerpt")
    if excerpt:
        lines.append("## Verbose log (excerpt)")
        lines.append("")
        lines.append("```")
        lines.append(str(excerpt)[:3000])
        lines.append("```")
        lines.append("")
    return "\n".join(lines)


def render_finding_folders(audit_dir, findings, meta=None, lang="en"):
    """Build the per-target results folder structure next to the audit directory.

    ``results-<slug>/`` is created next to (sibling of) ``audit_dir``,
    containing one subfolder per severity (``low/``, ``medium/``, ``high/``,
    ``critical/``, ``zero-day/``) — a level folder is ONLY created when there
    is a finding at that level. When there are no findings at all, NO
    folder is created (the audit report is still created in the audit directory).

    Each finding gets one ``<finding-id>/`` folder with 5 files:
    ``poc.md``, ``documentation.md``, ``manual-test.md``,
    ``technique.md``, and ``patchstack-draft.md`` (draft ONLY — the tool
    never submits).

    Every file is a complete report, not a stub: poc.md, documentation.md
    and technique.md open with a Standard Information block (plugin,
    version tested, bug type, severity, CVSS, attacker role, VDP/mVDP,
    affected versions); poc.md explains each curl step; documentation.md
    adds a "How to reproduce" narrative and an "Additional information"
    section (lab environment, references, related findings);
    manual-test.md carries the same Information block in English and
    Indonesian. Values come from the finding/meta objects; anything the
    pipeline genuinely does not record is an explicit "[FILL IN — ...]"
    placeholder, never invented evidence.

    Severity comes from the CVSS score (``cvss.severity``); zero-day = flag
    ``zero_day=True`` (not from the score). The slug is taken from ``meta``,
    then from the finding, then from the ``audit_dir`` name (``<slug>-<version>``).

    ``lang`` sets the language of manual-test.md only (spec #9): "en"
    (default) or "id". All other files are always English.

    Return the list of finding folder paths created (empty when
    there are no findings).
    """
    findings = [f for f in (findings or []) if isinstance(f, dict)]
    if not findings:
        return []
    meta = dict(meta or {})
    slug = (meta.get("slug")
            or next((f.get("slug") or f.get("plugin_slug")
                     for f in findings
                     if f.get("slug") or f.get("plugin_slug")), None)
            or (os.path.basename(os.path.abspath(audit_dir))
                and _slug_from_audit_dir(audit_dir)))
    if meta.get("version") is None:
        meta["version"] = next(
            (f.get("version") for f in findings if f.get("version")),
            None)
    parent = os.path.dirname(os.path.abspath(audit_dir))
    results_root = os.path.join(parent, "results-" + slug)
    created = []
    for finding in findings:
        level = _severity_folder(finding)
        folder_id = _safe_folder_name(finding.get("id") or "finding")
        folder = os.path.join(results_root, level, folder_id)
        # Attack narrative (spec #10): the tactic -> probe chain story
        # -> exploit -> impact, written to documentation.md.
        if not finding.get("narrative"):
            try:
                from . import narrative as _narr_mod
                finding["narrative"] = _narr_mod.build_narrative(finding)
            except Exception:
                pass
        _write_text(os.path.join(folder, "poc.md"),
                    _render_poc_md(finding, meta))
        _write_text(os.path.join(folder, "documentation.md"),
                    _render_documentation_md(finding, meta))
        _write_text(os.path.join(folder, "manual-test.md"),
                    _render_manual_test_md(finding, meta, lang=lang))
        _write_text(os.path.join(folder, "technique.md"),
                    _render_technique_md(finding, meta))
        _write_text(os.path.join(folder, "patchstack-draft.md"),
                    render_patchstack_draft(finding, meta))
        created.append(folder)
    return created


def render_report(audit_dir, data):
    """Combine fetch + static + dynamic + verdict into report.md.

    ``data`` may contain ``fetch`` / ``static`` / ``dynamic`` /
    ``verdict`` keys (each a dict from loading JSON), or flat keys
    (``meta``, ``ps``, ...). Writes ``<audit_dir>/report.md`` and
    ``<audit_dir>/audit.json`` (full summary via
    ``build_audit_json``) and returns the report.md path; when
    ``audit_dir`` is empty, return the markdown string.
    """
    data = data or {}
    fetch = data.get("fetch") or data.get("meta") or {}
    static = data.get("static") or {}
    dynamic = data.get("dynamic") or {}
    verdict = data.get("verdict") or {}
    ps = _get(fetch, "patchstack", default={}) or data.get("ps") or {}

    name = fetch.get("name") or fetch.get("slug") or "Plugin"
    version = fetch.get("version") or "?"
    slug = fetch.get("slug") or "?"
    audit_date = data.get("audit_date") or fetch.get("audit_date") or "?"

    lines = []
    lines.append("# Audit Report — %s %s" % (name, version))
    lines.append("")
    info_rows = [
        ["Plugin", "%s (slug: `%s`)" % (name, slug)],
        ["Version audited", str(version)],
        ["Active installs", str(fetch.get("active_installs") or "?")],
        ["Patchstack", "%s present / %s patched"
         % (ps.get("present", "?"), ps.get("patched", "?"))],
        ["VDP", str(ps.get("vdp") or fetch.get("vdp") or "?")],
        ["Zip SHA-256", "`%s`" % fetch.get("sha256", "?")],
        ["Code size", "%s PHP files / %s lines"
         % (static.get("files", "?"), static.get("lines", "?"))],
        ["Audit date", str(audit_date)],
        ["Lab", str(dynamic.get("lab_url")
                     or "http://127.0.0.1:8080/ (lab-only)")],
        ["Verdict", _verdict_line(verdict)],
    ]
    lines.append(_table(info_rows, ["Field", "Value"]))
    lines.append("")
    if isinstance(verdict, dict) and verdict.get("rationale"):
        lines.append("> %s" % verdict["rationale"])
        lines.append("")
    lines.append(_render_freshness(fetch, ps))
    lines.append(_render_static(static))
    lines.append(_render_dynamic(dynamic))
    lines.append(_render_weak(verdict, static, dynamic))
    lines.append(_render_coverage(data, static, dynamic, verdict))

    # Bagian 6: cleanup / lab state.
    lines.append("## 6. Lab state after audit")
    lines.append("")
    cleanup = dynamic.get("cleanup") or data.get("cleanup")
    if cleanup:
        if isinstance(cleanup, list):
            for item in cleanup:
                lines.append("- %s" % item)
        else:
            lines.append(str(cleanup))
    else:
        lines.append("Fixtures and dummy accounts cleaned up; the plugin "
                     "stays installed in the lab unless stated otherwise.")
    lines.append("")

    # Bagian 7: scope / VDP note.
    lines.append("## 7. Scope / VDP note")
    lines.append("")
    vdp = str(ps.get("vdp") or fetch.get("vdp") or "not indicated")
    if "no vdp" in vdp.lower() or vdp.lower() == "not indicated":
        lines.append("Patchstack shows **No VDP** for %s. If a finding "
                     "appears on a No-VDP plugin, the path is direct "
                     "vendor disclosure, not Patchstack." % name)
    else:
        lines.append("VDP: %s." % vdp)
    lines.append("")

    # Section 8: compliance — what was NOT done.
    lines.append("## 8. Compliance")
    lines.append("")
    lines.append("- Nothing submitted to Patchstack (the tool never "
                 "submits; a draft needs manual approval from the user).")
    lines.append("- No vendor contacted.")
    lines.append("- Lab-only: all dynamic probes ran on the local lab "
                 "(localhost), never on live sites, never on real data.")
    lines.append("- One finding per plugin: the audit stops at the first "
                 "genuine finding that passes triage.")
    lines.append("")

    # Bagian 9: evidence.
    lines.append("## 9. Evidence")
    lines.append("")
    lines.append("- `fetch.json`, `static.json`, `dynamic.json`, "
                 "`verdict.json` in this audit directory.")
    lines.append("- This `report.md` (generated by `wpaudit/report.py`).")
    lines.append("")

    markdown = "\n".join(lines)
    if not audit_dir:
        return markdown
    os.makedirs(audit_dir, exist_ok=True)
    path = os.path.join(audit_dir, "report.md")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(markdown)
    # audit.json is always written next to report.md (full summary).
    write_audit_json(audit_dir, data)
    return path


def render_ledger_entry(finding, meta):
    """One numbered ledger entry, following the ledger.md format.

    Return the string only — adding it to ledger.md stays manual /
    with the user's approval. The entry number comes from ``meta["ledger_entry_number"]``
    or ``finding["ledger_number"]`` (default "N").
    """
    finding = finding or {}
    meta = meta or {}
    number = (meta.get("ledger_entry_number")
              or finding.get("ledger_number") or "N")
    name = meta.get("name") or meta.get("slug") or "Plugin"
    version = meta.get("version") or "?"
    title = finding.get("title") or "Finding"
    status = finding.get("ledger_status") or (
        "lab-CONFIRMED, below strict gate" if
        (finding.get("status") == "confirmed") else
        "Static-only, NOT CONFIRMED dynamically, NOT disproven")
    vector = finding.get("cvss_vector") or ""
    cvss_score = finding.get("cvss_score")
    if cvss_score is not None and vector:
        severity_text = "CVSS %.1f (`%s`)" % (float(cvss_score), vector)
    elif cvss_score is not None:
        severity_text = "CVSS %.1f" % float(cvss_score)
    else:
        severity_text = "CVSS not assessed yet"
    lines = [
        "## %s. %s %s — %s — PARKED" % (number, name, version, title),
        "",
        "- **Date parked:** %s" % (meta.get("date_parked")
                                    or finding.get("date_parked")
                                    or "fill in parking date"),
        "- **Status:** %s." % status,
        "- **Severity:** %s." % severity_text,
        "- **Installs / VDP:** %s installs, Patchstack %s."
        % (meta.get("active_installs") or "?",
           meta.get("vdp") or "VDP not recorded"),
    ]
    chain = finding.get("chain") or []
    if chain:
        lines.append("- **Chain:**")
        if isinstance(chain, str):
            lines.append("  - %s" % chain)
        else:
            for step in chain:
                lines.append("  - %s" % step)
    elif finding.get("file"):
        lines.append("- **Chain:** `%s:%s` — %s"
                     % (finding.get("file"), finding.get("line", "?"),
                        finding.get("hypothesis") or ""))
    attack = finding.get("attack") or finding.get("impact")
    if attack:
        lines.append("- **Attack:** %s" % attack)
    scope = finding.get("scope_problem")
    if scope:
        lines.append("- **Scope problem:** %s" % scope)
    poc = finding.get("lab_poc")
    if poc:
        lines.append("- **Lab PoC:** %s" % poc)
    fix = finding.get("suggested_fix")
    if fix:
        lines.append("- **Suggested fix:** %s" % fix)
    reports = meta.get("audit_report") or finding.get("audit_report")
    if reports:
        lines.append("- **Reports:**")
        if isinstance(reports, str):
            reports = [reports]
        for rep in reports:
            lines.append("  - Audit: `%s`" % rep)
    from .verdict import load_gate
    _gate = load_gate()
    _th = _gate.get("thresholds", {})
    _min_cvss = _th.get("min_cvss", 2.0)
    _min_ac = _th.get("min_ac", "any")
    _ac_part = (" AC:%s" % _min_ac) if _min_ac in ("L", "H") else ""
    _gate_text = ("lab CONFIRMED + CVSS >= %.1f%s + role/VDP + "
                  "duplicate check + approval" % (_min_cvss, _ac_part))
    lines.append("- **Next options when revisited:**")
    options = finding.get("next_options") or [
        "Disclose directly to the vendor and ask for a changelog "
        "credit, OR",
        "Submit to Patchstack only if the strict gate passes on "
        "re-check (%s), OR" % _gate_text,
        "Skip.",
    ]
    for option in options:
        lines.append("  - %s" % option)
    lines.append("")
    return "\n".join(lines)


if __name__ == "__main__":
    # Quick demo: render the example Redirection report + Duplicate Post W1 entry.
    _data = {
        "fetch": {"name": "Redirection", "slug": "redirection",
                  "version": "5.10.1", "active_installs": "2,000,000+",
                  "is_latest": True,
                  "sha256": "f68a4be447ecba00c64e8a39d7517807ed49cc18e77b7a"
                            "364c20cb31848235b7",
                  "patchstack": {"present": 0, "patched": 5,
                                 "vdp": "not indicated"}},
        "static": {"files": 188, "lines": 37111,
                   "entry_points": [
                       {"surface": "REST routes (redirection/v1)",
                        "count": 8,
                        "guard": "permission_callback -> manage_options"},
                       {"surface": "wp_ajax_nopriv_", "count": 0,
                        "guard": "-"}]},
        "dynamic": {"lab_url": "http://127.0.0.1:8080/",
                    "probes": [
                        {"id": "P1",
                         "probe": "Unauth GET /redirection/v1/redirect",
                         "expected": "401", "got": "401",
                         "verdict": "CLOSED"},
                        {"id": "P2",
                         "probe": "sub1 GET /redirect (valid nonce)",
                         "expected": "403", "got": "403 rest_forbidden",
                         "verdict": "CLOSED"}]},
        "verdict": {"decision": "PARK",
                    "rationale": "NO FINDING for the strict gate."},
        "audit_date": "2026-12-06",
    }
    print(render_report(None, _data))
