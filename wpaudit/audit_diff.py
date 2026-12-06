"""audit_diff.py — `wp-audit diff-audit <slug> <v1> <v2>` (spec #11, P1).

Compare two audits of the SAME plugin: audits/<slug>-<v1>/ versus
audits/<slug>-<v2>/.

Pure file reads only (audit.json / verdict.json / static.json /
dynamic.json). No network, no lab, no probes. Output:

- what changed (version, PHP files / lines),
- FIXED: findings present in v1, gone in v2 (by finding id + title),
- NEW: findings in v2, not in v1,
- UNCHANGED: still present in both,
- verdict change (decision v1 -> decision v2).

Writes a short diff-audit.md into the v2 audit dir and prints a
summary. Findings are keyed by id; when a finding has no id, the
lower-cased title is used as the key instead.
"""

import json
import os

__all__ = ["compare_audit_dirs", "render_diff_markdown", "cmd_audit_diff",
           "build_audit_diff_parser"]


def _load_json(path):
    """Load a JSON file; return None when missing or broken."""
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return None


def _finding_key(finding):
    """Stable key for one finding: id first, else lower-cased title."""
    if not isinstance(finding, dict):
        return None
    fid = finding.get("id")
    if fid:
        return "id:%s" % str(fid).strip()
    title = finding.get("title")
    if title:
        return "title:%s" % str(title).strip().lower()
    return None


def _collect_findings(audit_dir):
    """All findings of one audit dir, keyed by _finding_key().

    Sources, in order: static.json findings, audit.json findings,
    verdict.json decisions (each decision carries its finding, or IS
    the finding). Later sources only fill keys not seen yet, so the
    static entry (richest) wins on duplicates.
    """
    found = {}
    static = _load_json(os.path.join(audit_dir, "static.json"))
    if isinstance(static, dict):
        for finding in static.get("findings") or []:
            key = _finding_key(finding)
            if key and key not in found:
                found[key] = finding
    audit = _load_json(os.path.join(audit_dir, "audit.json"))
    if isinstance(audit, dict):
        for finding in audit.get("findings") or []:
            key = _finding_key(finding)
            if key and key not in found:
                found[key] = finding
    verdict = _load_json(os.path.join(audit_dir, "verdict.json"))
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
        finding = item.get("finding")
        if not isinstance(finding, dict):
            finding = item
        key = _finding_key(finding)
        if key and key not in found:
            found[key] = finding
    return found


def _audit_meta(audit_dir):
    """(slug, version, files, lines, decision) for one audit dir."""
    slug = None
    version = None
    files = None
    lines = None
    fetch = _load_json(os.path.join(audit_dir, "fetch.json"))
    if isinstance(fetch, dict):
        meta = fetch.get("meta") or fetch
        if isinstance(meta, dict):
            slug = meta.get("slug")
            version = meta.get("version")
    static = _load_json(os.path.join(audit_dir, "static.json"))
    if isinstance(static, dict):
        files = static.get("files")
        lines = static.get("lines")
    audit = _load_json(os.path.join(audit_dir, "audit.json"))
    if isinstance(audit, dict):
        plugin = audit.get("plugin") or {}
        slug = slug or plugin.get("slug")
        version = version or plugin.get("version")
        summary = audit.get("static_summary") or {}
        files = files if files is not None else summary.get("files")
        lines = lines if lines is not None else summary.get("lines")
    verdict = _load_json(os.path.join(audit_dir, "verdict.json"))
    decision = None
    if isinstance(verdict, dict):
        decision = verdict.get("decision")
        if decision is None:
            raw = verdict.get("decisions")
            if isinstance(raw, list) and raw and isinstance(raw[0], dict):
                decision = raw[0].get("decision")
    if not slug:
        base = os.path.basename(os.path.abspath(audit_dir))
        parts = base.split("-")
        while len(parts) > 1 and parts[-1] and parts[-1][0].isdigit():
            parts.pop()
        slug = "-".join(parts) or base
    return slug, version, files, lines, decision


def _short(finding):
    """One-line summary of a finding: 'S1 — Title (CVSS 7.5)'."""
    fid = finding.get("id") or "?"
    title = finding.get("title") or "?"
    cvss = finding.get("cvss_score")
    if cvss is not None:
        return "%s — %s (CVSS %s)" % (fid, title, cvss)
    return "%s — %s" % (fid, title)


def compare_audit_dirs(dir_v1, dir_v2):
    """Compare two audit dirs. Returns a plain dict (no I/O besides reads)."""
    slug1, ver1, files1, lines1, dec1 = _audit_meta(dir_v1)
    slug2, ver2, files2, lines2, dec2 = _audit_meta(dir_v2)
    findings1 = _collect_findings(dir_v1)
    findings2 = _collect_findings(dir_v2)
    keys1 = set(findings1)
    keys2 = set(findings2)
    fixed = [findings1[k] for k in sorted(keys1 - keys2)]
    new = [findings2[k] for k in sorted(keys2 - keys1)]
    unchanged = [findings1[k] for k in sorted(keys1 & keys2)]
    return {
        "slug": slug2 or slug1,
        "slug_v1": slug1,
        "slug_v2": slug2,
        "version_v1": ver1,
        "version_v2": ver2,
        "files_v1": files1,
        "files_v2": files2,
        "lines_v1": lines1,
        "lines_v2": lines2,
        "decision_v1": dec1,
        "decision_v2": dec2,
        "fixed": fixed,
        "new": new,
        "unchanged": unchanged,
        "counts": {"v1": len(findings1), "v2": len(findings2),
                   "fixed": len(fixed), "new": len(new),
                   "unchanged": len(unchanged)},
        "dir_v1": os.path.abspath(dir_v1),
        "dir_v2": os.path.abspath(dir_v2),
    }


def render_diff_markdown(diff):
    """Render the comparison as short Markdown (for diff-audit.md)."""
    lines = [
        "# Audit diff — %s %s -> %s" % (
            diff["slug"], diff["version_v1"] or "?",
            diff["version_v2"] or "?"),
        "",
        "- Audits compared: `%s` vs `%s`" % (diff["dir_v1"],
                                              diff["dir_v2"]),
        "- Codebase: %s PHP files / %s lines -> %s files / %s lines"
        % (diff["files_v1"] or "?", diff["lines_v1"] or "?",
           diff["files_v2"] or "?", diff["lines_v2"] or "?"),
        "- Verdict: %s -> %s" % (diff["decision_v1"] or "none",
                                 diff["decision_v2"] or "none"),
        "- Findings: %d (v1) -> %d (v2): %d fixed, %d new, %d unchanged"
        % (diff["counts"]["v1"], diff["counts"]["v2"],
           diff["counts"]["fixed"], diff["counts"]["new"],
           diff["counts"]["unchanged"]),
        "",
    ]
    for label, items in (("FIXED (gone in v2)", diff["fixed"]),
                         ("NEW (only in v2)", diff["new"]),
                         ("UNCHANGED (still present)", diff["unchanged"])):
        lines.append("## %s" % label)
        lines.append("")
        if not items:
            lines.append("None.")
        else:
            for finding in items:
                lines.append("- %s" % _short(finding))
        lines.append("")
    lines.append("Generated by `wp-audit diff-audit` (pure file reads — "
                 "no re-audit, no lab). A finding listed as FIXED was "
                 "simply absent from the v2 audit data; re-check the v2 "
                 "report before treating it as proof of a vendor fix.")
    lines.append("")
    return "\n".join(lines)


def build_audit_diff_parser():
    """Argparse parser for `wp-audit diff-audit <slug> <v1> <v2>`."""
    import argparse
    parser = argparse.ArgumentParser(prog="wp-audit diff-audit")
    parser.add_argument("slug")
    parser.add_argument("v1", help="older version, e.g. 4.6")
    parser.add_argument("v2", help="newer version, e.g. 4.7")
    parser.add_argument("--audits-dir", default="audits")
    parser.add_argument("--out", default=None,
                        help="output markdown path (default: "
                             "<v2 audit dir>/diff-audit.md)")
    return parser


def cmd_audit_diff(args):
    """Handler CLI `wp-audit diff-audit` (return exit code)."""
    if isinstance(args, (list, tuple)):
        args = build_audit_diff_parser().parse_args(list(args))
    slug = getattr(args, "slug", None)
    v1 = getattr(args, "v1", None)
    v2 = getattr(args, "v2", None)
    if not slug or not v1 or not v2:
        print("diff-audit: need <slug> <v1> <v2>.")
        print("  wp-audit diff-audit <slug> <old-version> <new-version>")
        return 2
    audits_dir = getattr(args, "audits_dir", None) or "audits"
    dir_v1 = os.path.join(audits_dir, "%s-%s" % (slug, v1))
    dir_v2 = os.path.join(audits_dir, "%s-%s" % (slug, v2))
    missing = [d for d in (dir_v1, dir_v2) if not os.path.isdir(d)]
    if missing:
        print("diff-audit: audit dir not found: %s"
              % ", ".join(missing))
        print("  Run both audits first (one plugin per run).")
        return 1
    diff = compare_audit_dirs(dir_v1, dir_v2)
    if diff["slug_v1"] != diff["slug_v2"]:
        print("diff-audit: warning — slugs differ (%s vs %s); "
              "comparing anyway." % (diff["slug_v1"], diff["slug_v2"]))
    out = getattr(args, "out", None) or os.path.join(dir_v2,
                                                     "diff-audit.md")
    with open(out, "w", encoding="utf-8") as handle:
        handle.write(render_diff_markdown(diff))
    print("Audit diff — %s %s -> %s" % (diff["slug"], v1, v2))
    print("  Codebase: %s files / %s lines -> %s files / %s lines"
          % (diff["files_v1"] or "?", diff["lines_v1"] or "?",
             diff["files_v2"] or "?", diff["lines_v2"] or "?"))
    print("  Verdict: %s -> %s" % (diff["decision_v1"] or "none",
                                   diff["decision_v2"] or "none"))
    print("  FIXED: %d | NEW: %d | UNCHANGED: %d"
          % (diff["counts"]["fixed"], diff["counts"]["new"],
             diff["counts"]["unchanged"]))
    for finding in diff["fixed"]:
        print("    fixed: %s" % _short(finding))
    for finding in diff["new"]:
        print("    new:   %s" % _short(finding))
    for finding in diff["unchanged"]:
        print("    same:  %s" % _short(finding))
    print("Diff written: %s" % out)
    return 0


# ---------------------------------------------------------------------------
# cli.py wiring snippet — diff-audit command (for the coordinator;
# do NOT paste this module into cli.py, only the snippet):
#
#   def _cmd_diff_audit(rest, cfg):
#       try:
#           from . import audit_diff as audit_diff_mod
#       except ImportError:
#           print("diff-audit: modul audit_diff belum tersedia.")
#           return 2
#       parser = audit_diff_mod.build_audit_diff_parser()
#       return audit_diff_mod.cmd_audit_diff(parser.parse_args(rest))
#
# And in _COMMAND_HANDLERS add:  "diff-audit": _cmd_diff_audit,
# (Note: "diff" already exists for the patch-diff mode — diff-audit
# is a different command: it compares two AUDIT dirs, not two zips.)
# ---------------------------------------------------------------------------


if __name__ == "__main__":
    raise SystemExit(cmd_audit_diff(build_audit_diff_parser().parse_args()))
