"""timeline.py — timeline view of one audit (spec #11, P1).

build_timeline(audit_dir) -> chronological list of
{"ts": ..., "stage": ..., "event": ..., "detail": ...} built from:

- progress.log timestamps (the verbose log: "[HH:MM:SS] text" or
  "[YYYY-MM-DD HH:MM:SS] text" lines),
- dynamic.json probe results (stage "dynamic", one event per probe,
  verdict included; probes carry no timestamp, so they keep their
  run order with ts "" and sort after the last dated log line),
- verdict.json (stage "verdict", the final decision).

Pure file reads, tolerant of missing files (a missing file just
contributes no events — never an exception). timeline_html() renders
a self-contained HTML fragment (inline styles only, all text
escaped) that the coordinator wires into the HTML report.
"""

import html
import json
import os
import re

__all__ = ["build_timeline", "timeline_html", "render_timeline",
           "cmd_timeline"]

# "[2026-12-06 10:00:00] text" or "[10:00:00] text" at line start.
_LOG_RE = re.compile(
    r"^\[(?:(\d{4}-\d{2}-\d{2}) )?(\d{2}:\d{2}:\d{2})\]\s*(.*)$")


def _load_json(path):
    """Load a JSON file; return None when missing or broken."""
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return None


def _events_from_log(audit_dir):
    """Events from progress.log (one per line with a timestamp)."""
    events = []
    path = os.path.join(audit_dir, "progress.log")
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            lines = handle.read().splitlines()
    except OSError:
        return events
    for line in lines:
        match = _LOG_RE.match(line.strip())
        if not match:
            continue
        date_part, time_part, text = match.groups()
        ts = ("%s %s" % (date_part, time_part)) if date_part else time_part
        # Stage guess from the text: fetch/static/dynamic/verdict/lab.
        lowered = text.lower()
        if "fetch" in lowered or "download" in lowered:
            stage = "fetch"
        elif "static" in lowered:
            stage = "static"
        elif "probe" in lowered or "dynamic" in lowered:
            stage = "dynamic"
        elif "verdict" in lowered or "decision" in lowered:
            stage = "verdict"
        elif "lab" in lowered:
            stage = "lab"
        else:
            stage = "audit"
        events.append({"ts": ts, "stage": stage, "event": text,
                       "detail": ""})
    return events


def _events_from_dynamic(audit_dir):
    """One event per probe in dynamic.json (no timestamps — ts "")."""
    events = []
    dynamic = _load_json(os.path.join(audit_dir, "dynamic.json"))
    if not isinstance(dynamic, dict):
        return events
    for probe in dynamic.get("probes") or []:
        if not isinstance(probe, dict):
            continue
        verdict = str(probe.get("verdict", "")).strip()
        events.append({
            "ts": "",
            "stage": "dynamic",
            "event": "%s — %s" % (probe.get("id", "?"),
                                  probe.get("title", "")),
            "detail": "HTTP %s, verdict %s"
                      % (probe.get("status_code", "?"),
                         verdict or "?"),
        })
    return events


def _events_from_verdict(audit_dir):
    """Final decision event from verdict.json (ts from audit.json)."""
    verdict = _load_json(os.path.join(audit_dir, "verdict.json"))
    if not isinstance(verdict, dict):
        return []
    decision = verdict.get("decision")
    if decision is None:
        raw = verdict.get("decisions")
        if isinstance(raw, list) and raw and isinstance(raw[0], dict):
            decision = raw[0].get("decision")
    if not decision:
        return []
    audit = _load_json(os.path.join(audit_dir, "audit.json"))
    ts = ""
    if isinstance(audit, dict):
        ts = str(audit.get("generated_at") or "")[:19].replace("T", " ")
    return [{"ts": ts, "stage": "verdict",
             "event": "Verdict: %s" % decision,
             "detail": str(verdict.get("rationale") or "")[:200]}]


def _sort_key(event):
    """Sort key for dated events: full dates first (chronological),
    then time-only log lines (no date known — they sort after the
    dated lines, in time order). Plain string sort would put
    "10:05:00" before "2026-12-06 10:00:00", which is wrong."""
    ts = event.get("ts") or ""
    if "-" in ts:
        return (0, ts)
    return (1, ts)


def build_timeline(audit_dir):
    """Chronological event list for one audit dir (pure file reads).

    Dated events sort by ts; undated probe events keep their run
    order and sort after the last dated event (stable sort, so their
    relative order is preserved).
    """
    dated = _events_from_log(audit_dir)
    dated.sort(key=_sort_key)
    undated = _events_from_dynamic(audit_dir)
    verdict_events = [e for e in _events_from_verdict(audit_dir)]
    # Verdict event with a real ts joins the dated list; without one
    # it goes last.
    timeline = list(dated)
    for event in verdict_events:
        if event["ts"]:
            timeline.append(event)
        else:
            undated.append(event)
    timeline.sort(key=_sort_key)
    timeline.extend(undated)
    return timeline


def timeline_html(timeline):
    """Self-contained HTML fragment for a timeline (inline styles only).

    Returns a <section> string; all event text is escaped. Empty
    timeline -> a short "no timeline data" note, never an empty page.
    """
    esc = html.escape
    if not timeline:
        return ('<section style="font-family:sans-serif">'
                '<h2>Audit timeline</h2>'
                '<p>No timeline data (no progress.log / dynamic.json / '
                'verdict.json found).</p></section>')
    rows = []
    for event in timeline:
        ts = esc(str(event.get("ts") or "—"))
        stage = esc(str(event.get("stage") or ""))
        text = esc(str(event.get("event") or ""))
        detail = esc(str(event.get("detail") or ""))
        detail_html = ("<br><span style=\"color:#666\">%s</span>" % detail
                       if detail else "")
        rows.append(
            "<tr><td style=\"white-space:nowrap\">%s</td>"
            "<td>%s</td><td>%s%s</td></tr>"
            % (ts, stage, text, detail_html))
    return (
        '<section style="font-family:sans-serif">'
        '<h2>Audit timeline</h2>'
        '<table style="border-collapse:collapse;width:100%">'
        '<tr><th style="text-align:left">Time</th>'
        '<th style="text-align:left">Stage</th>'
        '<th style="text-align:left">Event</th></tr>'
        + "".join(rows) +
        '</table></section>')


def render_timeline(audit_dir):
    """Build the timeline and write <audit_dir>/timeline.html.

    Returns the written path.
    """
    timeline = build_timeline(audit_dir)
    path = os.path.join(audit_dir, "timeline.html")
    with open(path, "w", encoding="utf-8") as handle:
        handle.write("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n"
                     "<meta charset=\"utf-8\">\n"
                     "<title>Audit timeline</title>\n</head>\n<body>\n")
        handle.write(timeline_html(timeline))
        handle.write("\n</body>\n</html>\n")
    return path


def cmd_timeline(args):
    """Handler CLI `wp-audit timeline <audit-dir>` (return exit code)."""
    import argparse
    if isinstance(args, (list, tuple)):
        parser = argparse.ArgumentParser(prog="wp-audit timeline")
        parser.add_argument("audit_dir")
        args = parser.parse_args(list(args))
    audit_dir = getattr(args, "audit_dir", None)
    if not audit_dir or not os.path.isdir(audit_dir):
        print("timeline: audit dir not found: %s" % audit_dir)
        return 1
    timeline = build_timeline(audit_dir)
    for event in timeline:
        print("%-19s %-8s %s%s"
              % (event.get("ts") or "—", event.get("stage") or "",
                 event.get("event") or "",
                 (" — " + event["detail"]) if event.get("detail") else ""))
    print("Timeline written: %s" % render_timeline(audit_dir))
    return 0


# ---------------------------------------------------------------------------
# html_report.py wiring snippet — timeline section in the HTML report
# (for the coordinator; do NOT paste this module into html_report.py,
# only the snippet). Insert it in render_html_report(), right BEFORE
# the "Tool versions" section (i.e. before parts.append("<h2>Tool
# versions</h2>")), so the timeline sits between Warnings and Tool
# versions:
#
#   # Timeline (spec #11, P1): chronological view from progress.log +
#   # dynamic.json + verdict.json. Best-effort — a missing log must
#   # never break the report.
#   try:
#       from . import timeline as _timeline_mod
#       _timeline = _timeline_mod.build_timeline(audit_dir)
#       parts.append(_timeline_mod.timeline_html(_timeline))
#   except Exception:
#       pass
#
# NOTE: timeline_html() returns a <section> fragment with inline
# styles only, so it renders inside the existing report.html shell
# without touching the report's own CSS.
# ---------------------------------------------------------------------------


if __name__ == "__main__":
    import sys
    if len(sys.argv) < 2:
        print("usage: python3 timeline.py <audit-dir>")
        raise SystemExit(2)
    raise SystemExit(cmd_timeline(sys.argv[1:]))
