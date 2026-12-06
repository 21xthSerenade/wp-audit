"""wp-audit — HTML report export (spec #9, P0).

Renders one audit dir as a SINGLE self-contained ``report.html`` next
to ``report.md``: inline CSS in <style>, no external assets, no
external fonts/scripts, no <a href> links. All dynamic content is
escaped with html.escape, so a finding snippet can never break out of
the page (or inject markup).

Input: audit.json + verdict.json (+ report.md if present, for the
generated date line). Pure stdlib, no pipeline execution — reading
files and rendering a template.

Sections: header (slug, version, date, verdict), summary counts,
findings table (id, title, severity, CVSS, confidence, file:line),
per-stage summary, tool versions, strict-gate note.

Confidence: taken from finding["confidence"] when present (set by
verdict.evaluate since spec #9); otherwise derived with
verdict.confidence_for() from the finding's own fields, so older
audit.json files still render a confidence column honestly.
"""

import html
import json
import os
import sys
from datetime import datetime, timezone

try:  # used as a package (wp-audit/wpaudit/...)
    from .verdict import confidence_for as _confidence_for
except ImportError:  # used as a loose module (python3 html_report.py)
    try:
        from verdict import confidence_for as _confidence_for
    except ImportError:
        _confidence_for = None

__all__ = ["render_html_report"]

_CSS = """
body { font-family: system-ui, -apple-system, sans-serif; margin: 2em auto;
  max-width: 960px; padding: 0 1em; color: #1a1a1a; background: #fff;
  line-height: 1.5; }
h1 { font-size: 1.6em; border-bottom: 3px solid #23282d; padding-bottom: .3em; }
h2 { font-size: 1.25em; margin-top: 1.8em; border-bottom: 1px solid #ccc;
  padding-bottom: .2em; }
table { border-collapse: collapse; width: 100%; margin: .8em 0; }
th, td { border: 1px solid #bbb; padding: .4em .6em; text-align: left;
  vertical-align: top; font-size: .92em; }
th { background: #f0f0f1; }
tr:nth-child(even) td { background: #fbfbfb; }
.badge { display: inline-block; padding: .1em .5em; border-radius: 3px;
  font-weight: bold; font-size: .85em; }
.badge-critical { background: #d63638; color: #fff; }
.badge-high { background: #d63638; color: #fff; }
.badge-medium { background: #dba617; color: #1a1a1a; }
.badge-low { background: #4ab866; color: #fff; }
.badge-none { background: #8c8f94; color: #fff; }
.badge-confirmed { background: #007cba; color: #fff; }
.badge-probable { background: #dba617; color: #1a1a1a; }
.badge-possible { background: #8c8f94; color: #fff; }
.meta { color: #50575e; }
pre { background: #f6f7f7; padding: .8em; overflow-x: auto; font-size: .85em; }
.note { background: #fcf9e8; border-left: 4px solid #dba617; padding: .6em 1em; }
footer { margin-top: 2em; color: #50575e; font-size: .85em;
  border-top: 1px solid #ccc; padding-top: .6em; }
"""


def _read_json(path):
    """Load a JSON file; {} when missing/unreadable (never crash)."""
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
            return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _esc(value):
    """Escape anything for HTML text (None -> '-')."""
    if value is None:
        return "-"
    return html.escape(str(value), quote=True)


def _severity_of(finding, verdict_map):
    """Severity label for one finding: verdict decision first, then
    the finding's own severity/cvss_score, else '-'."""
    entry = verdict_map.get(str(finding.get("id") or "")) or {}
    if entry.get("severity"):
        return str(entry["severity"])
    if finding.get("severity"):
        return str(finding["severity"])
    score = finding.get("cvss_score")
    if score is None and entry.get("cvss_score") is not None:
        score = entry["cvss_score"]
    if score is None:
        return "-"
    try:
        score = float(score)
    except (TypeError, ValueError):
        return "-"
    if score == 0:
        return "None"
    if score < 4.0:
        return "Low"
    if score < 7.0:
        return "Medium"
    if score < 9.0:
        return "High"
    return "Critical"


def _confidence_of(finding):
    """Confidence for one finding: stored value, else derived with
    verdict.confidence_for(), else 'n/a' when verdict.py is missing."""
    stored = finding.get("confidence")
    if stored in ("confirmed", "probable", "possible"):
        return stored
    if _confidence_for is not None:
        try:
            return _confidence_for(finding)
        except Exception:
            return "n/a"
    return "n/a"


def _cvss_of(finding, verdict_map):
    """CVSS score for one finding (finding first, then verdict)."""
    entry = verdict_map.get(str(finding.get("id") or "")) or {}
    score = finding.get("cvss_score")
    if score is None:
        score = entry.get("cvss_score")
    if score is None:
        return "-"
    try:
        return "%.1f" % float(score)
    except (TypeError, ValueError):
        return _esc(score)


def _badge(text, kind):
    """A coloured <span> badge; kind is a fixed CSS class suffix,
    never user input."""
    safe_kinds = {"critical", "high", "medium", "low", "none",
                  "confirmed", "probable", "possible"}
    suffix = kind if kind in safe_kinds else "none"
    return ('<span class="badge badge-%s">%s</span>'
            % (suffix, _esc(text)))


def render_html_report(audit_dir):
    """Render <audit_dir>/report.html from audit.json + verdict.json.

    Reads audit.json (plugin, summaries, findings) and verdict.json
    (per-finding decisions + gate), plus report.md only to note its
    presence. Writes a single self-contained report.html next to
    report.md and returns the written path. Raises ValueError if the
    audit dir has no audit.json.
    """
    audit_dir = os.path.abspath(audit_dir)
    audit_path = os.path.join(audit_dir, "audit.json")
    if not os.path.exists(audit_path):
        raise ValueError("no audit.json in %s — run an audit first "
                         "(or render from an existing audit dir)" % audit_dir)
    audit = _read_json(audit_path)
    verdict = _read_json(os.path.join(audit_dir, "verdict.json"))

    plugin = audit.get("plugin") or {}
    slug = plugin.get("slug") or "?"
    name = plugin.get("name") or slug
    version = plugin.get("version") or "?"
    generated = audit.get("generated_at") or "?"
    tool_version = audit.get("version") or "?"

    # Verdict: audit.json carries a summary verdict dict; verdict.json
    # carries the per-finding "decisions" list (and a top-level
    # decision for single-finding audits).
    verdict_summary = audit.get("verdict") or {}
    if not isinstance(verdict_summary, dict):
        verdict_summary = {}
    decision = (verdict_summary.get("decision")
                or verdict.get("decision") or "NO FINDING")
    rationale = verdict_summary.get("rationale") or ""
    verdict_map = {}
    decisions = verdict.get("decisions") or []
    if isinstance(decisions, list):
        for entry in decisions:
            if isinstance(entry, dict) and entry.get("finding_id"):
                verdict_map[str(entry["finding_id"])] = entry
    elif isinstance(verdict, dict) and verdict.get("finding_id"):
        verdict_map[str(verdict["finding_id"])] = verdict

    findings = audit.get("findings") or []
    if not isinstance(findings, list):
        findings = []
    static_summary = audit.get("static_summary") or {}
    dynamic_summary = audit.get("dynamic_summary") or {}
    patchstack = audit.get("patchstack") or {}

    # --- findings table rows (all dynamic content escaped) ---
    rows = []
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        fid = finding.get("id") or "?"
        title = finding.get("title") or "?"
        severity = _severity_of(finding, verdict_map)
        confidence = _confidence_of(finding)
        file_line = "%s:%s" % (finding.get("file") or "?",
                               finding.get("line") or "?")
        rows.append(
            "<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td>"
            "<td>%s</td><td><code>%s</code></td></tr>"
            % (_esc(fid), _esc(title),
               _badge(severity, severity.lower()),
               _esc(_cvss_of(finding, verdict_map)),
               _badge(confidence, confidence),
               _esc(file_line)))

    # --- per-stage summary ---
    static_files = static_summary.get("files")
    static_lines = static_summary.get("lines")
    static_findings = static_summary.get("findings")
    probes_total = dynamic_summary.get("probes_total")
    probes_closed = dynamic_summary.get("probes_closed")
    gate = verdict_summary.get("gate")
    if gate is None and decisions:
        gate = decisions[0].get("gate") if isinstance(
            decisions[0], dict) else None
    gate_rows = ""
    if isinstance(gate, list):
        for check in gate:
            if not isinstance(check, dict):
                continue
            gate_rows += ("<tr><td>%s</td><td>%s</td><td>%s</td></tr>"
                          % (_esc(check.get("item")),
                             _esc(check.get("result")),
                             _esc(check.get("note"))))
    warnings = verdict_summary.get("warnings") or []
    if not warnings and isinstance(verdict, dict):
        warnings = verdict.get("warnings") or []
    warning_items = "".join("<li>%s</li>" % _esc(w)
                            for w in warnings if isinstance(w, str))

    findings_html = (
        "\n".join(rows) if rows else
        "<tr><td colspan=\"6\">No findings recorded in this audit.</td></tr>")

    parts = []
    parts.append("<!DOCTYPE html>")
    parts.append('<html lang="en">')
    parts.append("<head>")
    parts.append('<meta charset="utf-8">')
    parts.append("<title>%s</title>"
                 % _esc("Audit report — %s %s" % (name, version)))
    parts.append("<style>%s</style>" % _CSS)
    parts.append("</head>")
    parts.append("<body>")
    parts.append("<h1>Audit report &mdash; %s %s</h1>" % (_esc(name),
                                                          _esc(version)))
    parts.append('<p class="meta">Slug: <code>%s</code> &middot; '
                 'Generated: %s &middot; Verdict: <strong>%s</strong></p>'
                 % (_esc(slug), _esc(generated), _esc(decision)))
    if rationale:
        parts.append("<p>%s</p>" % _esc(rationale))

    parts.append("<h2>Summary</h2>")
    parts.append("<table>")
    parts.append("<tr><th>Field</th><th>Value</th></tr>")
    parts.append("<tr><td>Plugin</td><td>%s (<code>%s</code>)</td></tr>"
                 % (_esc(name), _esc(slug)))
    parts.append("<tr><td>Version audited</td><td>%s</td></tr>"
                 % _esc(version))
    parts.append("<tr><td>Active installs</td><td>%s</td></tr>"
                 % _esc(plugin.get("active_installs")))
    parts.append("<tr><td>Patchstack</td><td>%s present / %s patched"
                 " (VDP: %s)</td></tr>"
                 % (_esc(patchstack.get("present")),
                    _esc(patchstack.get("patched")),
                    _esc(patchstack.get("vdp"))))
    parts.append("<tr><td>Static findings</td><td>%s</td></tr>"
                 % _esc(static_findings))
    parts.append("<tr><td>Dynamic probes</td><td>%s total, %s closed"
                 "</td></tr>" % (_esc(probes_total), _esc(probes_closed)))
    parts.append("<tr><td>Verdict</td><td><strong>%s</strong></td></tr>"
                 % _esc(decision))
    parts.append("</table>")

    parts.append("<h2>Findings</h2>")
    parts.append("<table>")
    parts.append("<tr><th>ID</th><th>Title</th><th>Severity</th>"
                 "<th>CVSS</th><th>Confidence</th><th>File:line</th></tr>")
    parts.append(findings_html)
    parts.append("</table>")

    # Hotspot map (spec #11 P0): heatmap from hotspots.json (written
    # Stage 1) — hottest zones first. Timeline (spec #11 P1):
    # chronological narrative from progress.log + dynamic.json. Both
    # optional and guarded: the report must not fail because of this.
    try:
        _hot_path = os.path.join(audit_dir, "hotspots.json")
        if os.path.exists(_hot_path):
            _hot_data = _read_json(_hot_path) or {}
            _hot_list = _hot_data.get("hotspots") or []
            if _hot_list:
                from . import hotspots as _hot_mod
                parts.append("<h2>Hotspot map</h2>")
                parts.append(_hot_mod.heatmap_html(_hot_list))
    except Exception:
        pass
    try:
        from . import timeline as _tl_mod
        _timeline = _tl_mod.build_timeline(audit_dir)
        if _timeline:
            parts.append("<h2>Timeline</h2>")
            parts.append(_tl_mod.timeline_html(_timeline))
    except Exception:
        pass

    parts.append("<h2>Per-stage summary</h2>")
    parts.append("<table>")
    parts.append("<tr><th>Stage</th><th>Result</th></tr>")
    parts.append("<tr><td>Static</td><td>%s PHP files / %s lines, "
                 "%s findings</td></tr>"
                 % (_esc(static_files), _esc(static_lines),
                    _esc(static_findings)))
    parts.append("<tr><td>Dynamic</td><td>Lab: %s; %s probes total, "
                 "%s closed</td></tr>"
                 % (_esc(dynamic_summary.get("lab_url")),
                    _esc(probes_total), _esc(probes_closed)))
    parts.append("<tr><td>Verdict</td><td>%s</td></tr>" % _esc(decision))
    parts.append("</table>")

    if gate_rows:
        parts.append("<h2>Strict-gate checks</h2>")
        parts.append("<table>")
        parts.append("<tr><th>Check</th><th>Result</th><th>Note</th></tr>")
        parts.append(gate_rows)
        parts.append("</table>")
    if warning_items:
        parts.append("<h2>Warnings</h2>")
        parts.append("<ul>%s</ul>" % warning_items)

    parts.append("<h2>Tool versions</h2>")
    parts.append("<table>")
    parts.append("<tr><th>Tool</th><th>Version</th></tr>")
    parts.append("<tr><td>wp-audit</td><td>%s</td></tr>"
                 % _esc(tool_version))
    parts.append("<tr><td>Python</td><td>%s</td></tr>"
                 % _esc(sys.version.split()[0]))
    parts.append("<tr><td>Report generated</td><td>%s</td></tr>"
                 % _esc(datetime.now(timezone.utc).isoformat()))
    parts.append("</table>")

    from .verdict import load_gate
    _gate = load_gate()
    _th = _gate.get("thresholds", {})
    _min_cvss = _th.get("min_cvss", 2.0)
    _min_ac = _th.get("min_ac", "any")
    _ac_part = (" AC:%s" % _min_ac) if _min_ac in ("L", "H") else ""
    parts.append('<div class="note"><strong>Strict-gate note:</strong> '
                 "a finding is a SUBMIT-CANDIDATE only when every strict-"
                 "gate check passes (lab CONFIRMED + substantive impact + "
                 "CVSS &ge; %.1f%s or Zero Day + role/VDP + duplicate "
                 "check + no never-submit pattern + freshness + the user's "
                 "manual approval). This HTML report is a rendering of "
                 "the audit data — it never submits anything and never "
                 "contacts a vendor.</div>" % (_min_cvss, _ac_part))

    parts.append("<footer>Generated by wp-audit %s from audit.json + "
                 "verdict.json in %s. Markdown version: report.md "
                 "in the same directory.</footer>"
                 % (_esc(tool_version), _esc(audit_dir)))
    parts.append("</body>")
    parts.append("</html>")
    parts.append("")

    out_path = os.path.join(audit_dir, "report.html")
    with open(out_path, "w", encoding="utf-8") as handle:
        handle.write("\n".join(parts))
    return out_path


if __name__ == "__main__":
    import sys
    if len(sys.argv) < 2:
        print("usage: python3 html_report.py <audit-dir>")
        sys.exit(2)
    print(render_html_report(sys.argv[1]))
