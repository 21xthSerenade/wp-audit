"""wp-audit — hotspot map (spec #11, P0).

Idea: a static audit finds dozens of code smells, but not all of them
deserve the same attention. This module ranks files / handlers by a
simple risk score built from the smells static.py already found, so
the dynamic phase can probe the hottest spots first.

Scoring (per finding, merged per file:line):
  missing capability check ......... +30
  eval() / create_function() ........ +30
  unserialize / maybe_unserialize ... +25
  raw echo of a superglobal ......... +25
  $wpdb query with interpolation ... +20
  include / require with variable .. +20
  REST route, permissive callback .. +20
  file upload handling .............. +15
  missing nonce check ............... +15
  other sink kinds .................. +5..+25 (see _KIND_SCORES)

Entry points that static.py did NOT turn into a finding (same
file:line) are scored too — e.g. a public REST route whose handler
body was never reached. Scores from a finding and an entry point at
the same location are never counted twice.

Pure stdlib, no network, no lab. Input is an already-written
static.json (or the dict loaded from it), so `wp-audit hotspots`
works fully offline from cached audit data.
"""

import argparse
import html
import json
import os
import re

__all__ = [
    "rank_hotspots",
    "rollup_by_file",
    "heatmap_html",
    "hotspots_for_audit_dir",
    "cmd_hotspots",
    "register_parser",
]

# Superglobals: raw user input reaching a sink without escaping.
_SUPERGLOBALS = ("$_GET", "$_POST", "$_REQUEST", "$_COOKIE",
                 "$_FILES", "$_SERVER")

# Finding kind -> (score, reason). The score is the base value; a few
# kinds are adjusted by looking at the snippet (see _score_finding).
_KIND_SCORES = {
    "missing-cap-check": (30, "missing capability check"),
    "missing-nonce": (15, "missing nonce check"),
    "sink-unserialize": (25, "unserialize / maybe_unserialize sink"),
    "sink-echo": (25, "raw echo of user input"),
    "sink-sql": (20, "$wpdb query with interpolation"),
    "sink-include": (20, "include / require with variable path"),
    "sink-upload": (15, "file upload handling"),
    "sink-eval": (30, "eval() sink"),
    "sink-create-function": (30, "create_function() sink"),
    "sink-assert": (25, "assert() sink"),
    "rest-no-perm": (20, "REST route without permission callback"),
    "sink-file-put": (15, "file write sink"),
    "sink-ssrf": (20, "SSRF sink (remote fetch of user input)"),
    "sink-file-get": (15, "file read sink"),
    "sink-redirect": (10, "redirect sink"),
    "sink-update-option": (15, "option update sink"),
    "sink-update-user-meta": (15, "user meta update sink"),
    "sink-phar": (20, "Phar handling sink"),
    "sink-zip-slip": (20, "ZIP extraction sink"),
    "sink-xxe": (25, "XXE sink"),
    "sink-csv": (10, "CSV injection sink"),
    "sink-exif": (10, "EXIF handling sink"),
}

# Entry point types that are scored when no finding covers them.
# (type, missing-gate key, score, reason)
_ENTRY_SCORES = (
    ("rest", "has_permission_callback", 20,
     "REST route with permissive callback"),
    ("ajax-auth", "has_cap_check", 30, "missing capability check"),
    ("ajax-nopriv", "has_cap_check", 30, "missing capability check"),
    ("admin-post", "has_cap_check", 30, "missing capability check"),
    ("admin-post-nopriv", "has_cap_check", 30,
     "missing capability check"),
    ("admin-action", "has_cap_check", 30, "missing capability check"),
)

_FUNCTION_RE = re.compile(r"function\s+([A-Za-z0-9_]+)\s*\(")
_CALLBACK_RE = re.compile(
    r"['\"]([A-Za-z0-9_\\\\]+)::?([A-Za-z0-9_]+)['\"]")


def _score_finding(finding):
    """Score one static finding -> (score, reason).

    A few kinds depend on the snippet: echo only counts full points
    when a superglobal is actually echoed, a $wpdb query only when it
    is NOT wrapped in prepare(), an include only when the path holds
    a variable. Guarded variants still score a little — they are
    worth a look, just less hot.
    """
    kind = finding.get("kind", "") or ""
    snippet = finding.get("snippet", "") or ""
    base = _KIND_SCORES.get(kind)
    if base is None:
        return 5, "code smell: %s" % kind
    score, reason = base
    if kind == "sink-echo":
        if not any(g in snippet for g in _SUPERGLOBALS):
            return 10, "echo sink (no superglobal in snippet)"
    if kind == "sink-sql":
        if "prepare(" in snippet:
            return 10, "$wpdb query (prepared, still review)"
    if kind == "sink-include":
        if "$" not in snippet.replace("$this", ""):
            return 10, "include / require (static path)"
    return score, reason


def _handler_name(finding, entry_points):
    """Best-effort handler / function name for a finding.

    1. an entry point at the same file:line (has callback / name),
    2. a `function foo(` declaration inside the snippet,
    3. a 'Class::method' callback string inside the snippet,
    4. unknown: "" (no name found — renderers show a dash instead
       of repeating the file:line location).
    """
    file = finding.get("file", "") or ""
    line = finding.get("line")
    for entry in entry_points or []:
        if entry.get("file") == file and entry.get("line") == line:
            callback = entry.get("callback") or entry.get("name")
            if callback:
                return str(callback)
    snippet = finding.get("snippet", "") or ""
    match = _FUNCTION_RE.search(snippet)
    if match:
        return match.group(1)
    match = _CALLBACK_RE.search(snippet)
    if match:
        return "%s::%s" % (match.group(1), match.group(2))
    return ""


def _matrix_boost(kind, matrix_data):
    """Extra +5 when the finding kind is a priority in matrix_data.

    matrix_data may be a dict with "priority_kinds" (list of kinds) or
    a plain list of kinds. Anything else -> no boost. Kept tiny on
    purpose: the matrix ranks vectors, not finding kinds, so this is
    only a nudge, never the main score.
    """
    if not matrix_data:
        return 0
    kinds = None
    if isinstance(matrix_data, dict):
        kinds = matrix_data.get("priority_kinds")
    elif isinstance(matrix_data, (list, tuple)):
        kinds = matrix_data
    if kinds and kind in set(kinds):
        return 5
    return 0


def rank_hotspots(static_data, matrix_data=None):
    """Rank hotspots from static audit data.

    static_data: dict as written by static.run_static() (keys
    "findings", "entry_points", "sinks") or a plain list of findings.
    matrix_data: optional, see _matrix_boost().

    Returns a list of dicts, sorted by risk_score desc (ties: file,
    then line):
        {file, line, function_or_handler, risk_score, reasons[]}
    One row per (file, line): several findings at the same spot are
    merged and their scores added up. function_or_handler is "" when
    the static engine gave no function name (the file:line location
    is already its own column, so it is not repeated here).
    """
    if isinstance(static_data, list):
        findings = static_data
        entry_points = []
    elif isinstance(static_data, dict):
        findings = static_data.get("findings") or []
        entry_points = static_data.get("entry_points") or []
    else:
        return []

    merged = {}  # (file, line) -> hotspot dict
    covered = set()  # (file, line) already scored from a finding

    def _add(file, line, handler, score, reason):
        key = (file, line)
        # No function name known: keep the handler empty. The
        # file:line location is already its own column, so repeating
        # it here would show the same location twice.
        if not handler or handler == "?":
            handler = ""
        row = merged.get(key)
        if row is None:
            row = {
                "file": file,
                "line": line,
                "function_or_handler": handler,
                "risk_score": 0,
                "reasons": [],
            }
            merged[key] = row
        row["risk_score"] += score
        if reason and reason not in row["reasons"]:
            row["reasons"].append(reason)
        # A real handler name beats the empty placeholder.
        if not row["function_or_handler"] and handler:
            row["function_or_handler"] = handler

    for finding in findings:
        if not isinstance(finding, dict):
            continue
        file = finding.get("file", "") or "?"
        line = finding.get("line")
        score, reason = _score_finding(finding)
        score += _matrix_boost(finding.get("kind", ""), matrix_data)
        _add(file, line, _handler_name(finding, entry_points),
             score, reason)
        covered.add((file, line))

    # Entry points with no finding at the same spot: score the gate
    # they are missing (a public REST route, an AJAX handler without
    # a capability check). REST "permission_callback_true" counts as
    # permissive even when a callback key exists.
    for entry in entry_points:
        if not isinstance(entry, dict):
            continue
        file = entry.get("file", "") or "?"
        line = entry.get("line")
        if (file, line) in covered:
            continue
        gates = entry.get("gates") or {}
        etype = entry.get("type", "") or ""
        for want_type, gate_key, score, reason in _ENTRY_SCORES:
            if etype != want_type:
                continue
            if want_type == "rest":
                permissive = (not gates.get("has_permission_callback")
                              or gates.get("permission_callback_true"))
                if permissive:
                    handler = (entry.get("callback")
                               or entry.get("name") or "?")
                    _add(file, line, str(handler), score, reason)
            elif not gates.get(gate_key):
                handler = (entry.get("callback")
                           or entry.get("name") or "?")
                _add(file, line, str(handler), score, reason)
            break  # one entry point scores at most once

    rows = sorted(merged.values(),
                  key=lambda r: (-r["risk_score"], r["file"],
                                 r["line"] if r["line"] is not None
                                 else 0))
    return rows


def rollup_by_file(hotspots):
    """Per-file rollup of ranked hotspots.

    Returns a list of {file, total_score, hotspots, top_reasons},
    sorted by total_score desc. top_reasons are the reasons of the
    hottest row in that file, in order.
    """
    by_file = {}
    for row in hotspots or []:
        entry = by_file.setdefault(row["file"], {
            "file": row["file"],
            "total_score": 0,
            "hotspots": 0,
            "top_reasons": [],
        })
        entry["total_score"] += row["risk_score"]
        entry["hotspots"] += 1
        if not entry["top_reasons"]:
            entry["top_reasons"] = list(row["reasons"])
    return sorted(by_file.values(),
                  key=lambda e: (-e["total_score"], e["file"]))


def _heat_color(score):
    """Heat color for a score: red >= 60, orange >= 30, yellow else."""
    if score >= 60:
        return "#c0392b"
    if score >= 30:
        return "#e67e22"
    return "#f1c40f"


def heatmap_html(hotspots, max_rows=25):
    """Render hotspots as a self-contained HTML fragment.

    Inline styles only, no external assets, all dynamic text escaped.
    Each row has a heat bar whose width is the score relative to the
    hottest row. Returns "" when there is nothing to show.
    """
    rows = list(hotspots or [])[:max_rows]
    if not rows:
        return ""
    top = max(r["risk_score"] for r in rows) or 1
    out = []
    out.append('<table style="border-collapse:collapse;width:100%;'
               'font-family:system-ui,sans-serif;font-size:.92em;">')
    out.append("<tr>"
               '<th style="border:1px solid #bbb;padding:.4em .6em;'
               'text-align:left;background:#f0f0f1;">Score</th>'
               '<th style="border:1px solid #bbb;padding:.4em .6em;'
               'text-align:left;background:#f0f0f1;">Heat</th>'
               '<th style="border:1px solid #bbb;padding:.4em .6em;'
               'text-align:left;background:#f0f0f1;">File:line</th>'
               '<th style="border:1px solid #bbb;padding:.4em .6em;'
               'text-align:left;background:#f0f0f1;">Handler</th>'
               '<th style="border:1px solid #bbb;padding:.4em .6em;'
               'text-align:left;background:#f0f0f1;">Why hot</th>'
               "</tr>")
    for row in rows:
        score = row["risk_score"]
        width = max(4, int(round(100.0 * score / top)))
        color = _heat_color(score)
        file_line = "%s:%s" % (row["file"], row["line"])
        reasons = "; ".join(row["reasons"])
        out.append(
            "<tr>"
            '<td style="border:1px solid #bbb;padding:.4em .6em;'
            'font-weight:bold;">%d</td>'
            '<td style="border:1px solid #bbb;padding:.4em .6em;">'
            '<div style="background:#eee;height:12px;width:120px;">'
            '<div style="background:%s;height:12px;width:%d%%;">'
            "</div></div></td>"
            '<td style="border:1px solid #bbb;padding:.4em .6em;">'
            "<code>%s</code></td>"
            '<td style="border:1px solid #bbb;padding:.4em .6em;">%s</td>'
            '<td style="border:1px solid #bbb;padding:.4em .6em;">%s</td>'
            "</tr>" % (score, color, width, html.escape(file_line),
                       html.escape(str(row["function_or_handler"] or "—")),
                       html.escape(reasons)))
    out.append("</table>")
    return "\n".join(out)


def hotspots_for_audit_dir(audit_dir):
    """Rank hotspots from <audit_dir>/static.json.

    Returns (hotspots, error): hotspots is the ranked list (possibly
    empty), error is None on success or a short message string.
    """
    static_path = os.path.join(audit_dir, "static.json")
    try:
        with open(static_path, "r", encoding="utf-8") as handle:
            static_data = json.load(handle)
    except OSError:
        return [], "no static.json in %s — run an audit first" % audit_dir
    except ValueError:
        return [], "static.json in %s is not valid JSON" % audit_dir
    return rank_hotspots(static_data), None


def _find_audit_dir(slug, audits_dir):
    """Latest audit dir for a slug (audits/<slug>-<version>/)."""
    try:
        from .checkpoint import find_audit_dir
        found = find_audit_dir(audits_dir, slug)
        if found:
            return found
    except ImportError:
        pass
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


def cmd_hotspots(args):
    """CLI entry: wp-audit hotspots <slug> [--audit-dir DIR].

    Reads only cached static.json — no network, no lab. Returns an
    exit code (0 = ok, 2 = no audit data found).
    """
    slug = getattr(args, "slug", None)
    if not slug:
        print("hotspots: a plugin/theme slug is required.")
        return 2
    audit_dir = getattr(args, "audit_dir", None)
    if not audit_dir:
        audit_dir = _find_audit_dir(
            slug, getattr(args, "audits_dir", "audits"))
    if not audit_dir:
        print("hotspots: no audit found for %s — run an audit first."
              % slug)
        return 2
    hotspots, error = hotspots_for_audit_dir(audit_dir)
    if error:
        print("hotspots: %s" % error)
        return 2
    if not hotspots:
        print("hotspots: no hotspots in %s (static audit is clean)."
              % audit_dir)
        return 0
    print("Hotspots for %s (%s), hottest first:" % (slug, audit_dir))
    for row in hotspots:
        print("  %3d  %s:%s  %s  [%s]" % (
            row["risk_score"], row["file"], row["line"],
            row["function_or_handler"] or "—",
            "; ".join(row["reasons"])))
    print("Per-file rollup:")
    for entry in rollup_by_file(hotspots):
        print("  %3d  %s  (%d hotspots; %s)" % (
            entry["total_score"], entry["file"], entry["hotspots"],
            "; ".join(entry["top_reasons"])))
    return 0


def register_parser(subparsers):
    """Register the `hotspots` subcommand (coordinator wires it in).

    Wiring snippet for wpaudit/cli.py (do NOT edit cli.py here):
        sub = parser.add_subparsers(dest="command")
        from .hotspots import register_parser as _reg_hotspots
        _reg_hotspots(sub)
        ...
        if opts.command == "hotspots":
            return hotspots_mod.cmd_hotspots(opts)
    """
    parser = subparsers.add_parser(
        "hotspots", help="rank code hotspots from a cached static audit")
    parser.add_argument("slug", help="wordpress.org plugin/theme slug")
    parser.add_argument("--audit-dir", default=None,
                        help="audit directory (default: latest audit "
                             "for that slug)")
    parser.add_argument("--audits-dir", default="audits",
                        help="audit history directory")
    parser.set_defaults(func=cmd_hotspots)
    return parser


if __name__ == "__main__":
    # Manual use: python -m wpaudit.hotspots <slug> [--audit-dir DIR]
    _parser = argparse.ArgumentParser(description=__doc__)
    _parser.add_argument("slug")
    _parser.add_argument("--audit-dir", default=None)
    _parser.add_argument("--audits-dir", default="audits")
    raise SystemExit(cmd_hotspots(_parser.parse_args()))
