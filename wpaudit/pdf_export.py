"""pdf_export.py — PDF export + shareable finding card (v1.1, real).

Goal
----
Two shareable outputs from an audit, for humans outside the tool:
a PDF of the full report (for records / portfolios) and a single-file
"finding card" (for vendors — one finding, neat template, no hunt
internals).

PDF export — pure stdlib, no new dependencies
---------------------------------------------
The PDF is written by hand in this module: PDF 1.4 objects, Helvetica
(base-14 font, no embedding needed), multi-page text with word wrap,
and a correct cross-reference table. No chromium, no weasyprint, no
external tool — the file is a real PDF, not HTML renamed to .pdf.
The command is `wp-audit pdf report <audit-dir> [--out FILE]`.
The source text is report.md (or audit-report-*.md when report.md
is missing); markdown headings become bold lines, the rest plain text.

Finding card — single-file shareable HTML
-----------------------------------------
`wp-audit pdf card <finding-folder> [--out FILE]` builds one
self-contained HTML file from a subset of report.html: exactly one
finding — title, severity + CVSS, affected version, summary, steps
to reproduce, impact, suggested fix, and the reporter's handle
(21xthSerenade). It deliberately EXCLUDES: the probe plan, the
attack-vector matrix, the mutation/tactic library, ledger notes,
bounty estimates — a vendor gets the bug,
not the hunt playbook. Styling is inline (same approach as
timeline_html in wpaudit/timeline.py) so the file opens anywhere
with no assets. The card is also the attachment format for the
vendor-disclosure draft (wpaudit/disclosure.py).

Python 3.8+ stdlib only. Comments in simple English.
"""

import argparse
import html as _html
import json
import os
import re

__all__ = ["cmd_pdf", "build_pdf_parser", "write_pdf", "export_report_pdf",
           "build_finding_card"]

# Page geometry (A4, points): 595 x 842.
_PAGE_WIDTH = 595
_PAGE_HEIGHT = 842
_MARGIN = 40
_FONT_SIZE = 10
_HEADING_SIZE = 13
_HEADING_SMALL_SIZE = 11
_LINE_HEIGHT = 14
_HEADING_LINE_HEIGHT = 17
_MAX_LINE_CHARS = 96  # ~10pt Helvetica across the text width


def _pdf_escape(text):
    """Escape text for a PDF literal string (latin-1, PDF-safe)."""
    safe = str(text).encode("latin-1", "replace").decode("latin-1")
    return safe.replace("\\", "\\\\").replace("(", "\\(").replace(
        ")", "\\)").replace("\n", " ").replace("\r", " ")


def _wrap_line(text, width=_MAX_LINE_CHARS):
    """Word-wrap one logical line into display lines (no word split)."""
    if len(text) <= width:
        return [text]
    words = text.split(" ")
    lines = []
    current = ""
    for word in words:
        if len(word) > width:
            # One very long word: hard-split it.
            while len(word) > width:
                if current:
                    lines.append(current)
                    current = ""
                lines.append(word[:width])
                word = word[width:]
            if word:
                current = word if not current else current + " " + word
            continue
        candidate = word if not current else current + " " + word
        if len(candidate) <= width:
            current = candidate
        else:
            lines.append(current)
            current = word
    if current:
        lines.append(current)
    return lines or [""]


def _parse_markdown_lines(text):
    """Split report text into (kind, text) display lines.

    kind is "h1", "h2", or "text". Markdown headings (# / ##) become
    bold headings; list markers and code fences pass through as text.
    """
    display = []
    for raw in str(text).splitlines():
        line = raw.rstrip()
        if line.startswith("# "):
            display.append(("h1", line[2:].strip()))
        elif line.startswith("## "):
            display.append(("h2", line[3:].strip()))
        elif line.startswith("### "):
            display.append(("h2", line[4:].strip()))
        else:
            display.extend(("text", piece) for piece in _wrap_line(line))
    return display


def write_pdf(path, title, text):
    """Write a multi-page PDF of plain/markdown text. Returns the path.

    Hand-built PDF 1.4: Catalog, Pages, one Page + content stream per
    page, one Helvetica base-14 font object, and a correct xref
    table. `title` goes on the first page as the document heading.
    """
    display = [("h1", title)] + [("text", "")] + _parse_markdown_lines(text)
    # Paginate: each display line costs its line height.
    lines_per_page = int((_PAGE_HEIGHT - 2 * _MARGIN) / _LINE_HEIGHT)
    pages = []
    current = []
    for item in display:
        current.append(item)
        if len(current) >= lines_per_page:
            pages.append(current)
            current = []
    if current or not pages:
        pages.append(current)

    objects = []  # (object number, bytes) in order; numbers assigned below

    def _content_stream(page_lines, page_number, total_pages):
        """One page's content stream (text operators only)."""
        ops = ["BT /F1 %d Tf" % _HEADING_SIZE]
        y = _PAGE_HEIGHT - _MARGIN
        first = True
        for kind, line in page_lines:
            if kind == "h1":
                size = _HEADING_SIZE
                leading = _HEADING_LINE_HEIGHT
            elif kind == "h2":
                size = _HEADING_SMALL_SIZE
                leading = _HEADING_LINE_HEIGHT
            else:
                size = _FONT_SIZE
                leading = _LINE_HEIGHT
            if not first:
                y -= leading
            first = False
            ops.append("1 0 0 1 %d %d Tm %d Tf (%s) Tj"
                       % (_MARGIN, y, size, _pdf_escape(line)))
        # Footer: page number.
        ops.append("1 0 0 1 %d %d Tm %d Tf (%s) Tj"
                   % (_MARGIN, _MARGIN - 20, 9,
                      _pdf_escape("Page %d of %d" % (page_number,
                                                     total_pages))))
        ops.append("ET")
        stream = "\n".join(ops).encode("latin-1", "replace")
        return stream

    num_pages = len(pages)
    # Object numbers: 1 Catalog, 2 Pages, 3 Font, then per page
    # (page object, content object) pairs starting at 4.
    font_obj = 3
    page_obj_start = 4
    content_obj_start = page_obj_start + num_pages
    kids = " ".join("%d 0 R" % (page_obj_start + i)
                    for i in range(num_pages))
    objects.append((1, b"<< /Type /Catalog /Pages 2 0 R >>"))
    objects.append((2, (b"<< /Type /Pages /Kids [%s] /Count %d >>"
                        % (kids.encode("latin-1"), num_pages))))
    objects.append((font_obj,
                    b"<< /Type /Font /Subtype /Type1 /BaseFont "
                    b"/Helvetica /Encoding /WinAnsiEncoding >>"))
    streams = []
    for index, page_lines in enumerate(pages):
        page_obj = page_obj_start + index
        content_obj = content_obj_start + index
        objects.append((page_obj,
                        (b"<< /Type /Page /Parent 2 0 R "
                         b"/MediaBox [0 0 %d %d] /Resources "
                         b"<< /Font << /F1 %d 0 R >> >> "
                         b"/Contents %d 0 R >>"
                         % (_PAGE_WIDTH, _PAGE_HEIGHT, font_obj,
                            content_obj))))
        streams.append((content_obj,
                        _content_stream(page_lines, index + 1, num_pages)))
    for content_obj, stream in streams:
        objects.append((content_obj,
                        b"<< /Length %d >>\nstream\n" % len(stream)
                        + stream + b"\nendstream"))
    objects.sort(key=lambda item: item[0])

    out = bytearray()
    out += b"%PDF-1.4\n"
    offsets = {}
    for number, body in objects:
        offsets[number] = len(out)
        out += ("%d 0 obj\n" % number).encode("latin-1")
        out += body
        out += b"\nendobj\n"
    xref_pos = len(out)
    total = (max(offsets) + 1) if offsets else 1
    out += ("xref\n0 %d\n" % total).encode("latin-1")
    out += b"0000000000 65535 f \n"
    for number in range(1, total):
        out += ("%010d 00000 n \n" % offsets.get(number, 0)).encode("latin-1")
    out += ("trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n"
            % (total, xref_pos)).encode("latin-1")
    with open(path, "wb") as handle:
        handle.write(bytes(out))
    return path


def _read_report_text(audit_dir):
    """Report markdown text from an audit dir, or None."""
    for name in ("report.md",):
        path = os.path.join(audit_dir, name)
        if os.path.isfile(path):
            try:
                with open(path, "r", encoding="utf-8",
                          errors="replace") as handle:
                    return handle.read(), path
            except OSError:
                return None, None
    try:
        names = sorted(n for n in os.listdir(audit_dir)
                       if n.startswith("audit-report-")
                       and n.endswith(".md"))
    except OSError:
        return None, None
    if names:
        path = os.path.join(audit_dir, names[-1])
        try:
            with open(path, "r", encoding="utf-8",
                      errors="replace") as handle:
                return handle.read(), path
        except OSError:
            return None, None
    return None, None


def export_report_pdf(audit_dir, out=None):
    """Export an audit's report.md to PDF. Returns (path, title).

    Raises ValueError when the audit dir has no readable report.
    """
    text, source = _read_report_text(audit_dir)
    if text is None:
        raise ValueError("no report.md (or audit-report-*.md) in %s"
                         % audit_dir)
    slug = os.path.basename(os.path.abspath(audit_dir))
    title = "Audit report — %s" % slug
    if out is None:
        out = os.path.join(audit_dir, "report.pdf")
    write_pdf(out, title, text)
    return out, title


# ---------------------------------------------------------------------------
# Finding card (single-file HTML for vendors)
# ---------------------------------------------------------------------------

_CARD_CSS = (
    "body{font-family:system-ui,Arial,sans-serif;margin:40px auto;"
    "max-width:720px;color:#222;line-height:1.5;padding:0 16px}"
    "h1{font-size:22px;border-bottom:2px solid #333;padding-bottom:8px}"
    "h2{font-size:15px;margin-top:24px;color:#444}"
    ".meta{color:#555;font-size:14px}"
    ".sev{display:inline-block;padding:2px 10px;border-radius:4px;"
    "background:#b00020;color:#fff;font-weight:700}"
    "pre{background:#f4f4f4;padding:12px;border-radius:6px;"
    "white-space:pre-wrap;word-wrap:break-word;font-size:13px}"
    ".foot{margin-top:32px;color:#777;font-size:13px;"
    "border-top:1px solid #ccc;padding-top:8px}"
)


def _finding_from_folder(finding_folder):
    """Load one finding dict from a results-<slug> finding folder.

    Reads poc.md / documentation.md / manual-test.md when present and
    pulls the structured fields from them; falls back to a finding
    dict stored as finding.json. Returns a dict with the card fields
    (missing fields stay empty — never invented).
    """
    finding = {}
    json_path = os.path.join(finding_folder, "finding.json")
    if os.path.isfile(json_path):
        try:
            with open(json_path, "r", encoding="utf-8") as handle:
                data = json.load(handle)
            if isinstance(data, dict):
                finding.update(data)
        except (OSError, ValueError):
            pass
    # documentation.md carries title / severity / CVSS / version /
    # summary in a stable shape (see report.py _render_documentation_md).
    doc_path = os.path.join(finding_folder, "documentation.md")
    if os.path.isfile(doc_path):
        try:
            with open(doc_path, "r", encoding="utf-8",
                      errors="replace") as handle:
                text = handle.read()
        except OSError:
            text = ""
        if text:
            title_match = re.search(r"^#\s+(.+)$", text, re.MULTILINE)
            if title_match and not finding.get("title"):
                finding["title"] = title_match.group(1).strip()
            for key, pattern in (
                    ("severity", r"Severity:\s*([A-Za-z]+)"),
                    ("cvss", r"CVSS[^:]*:\s*([0-9.]+)"),
                    ("version", r"(?:Affected version|Version):\s*([^\n]+)")):
                match = re.search(pattern, text)
                if match and not finding.get(key):
                    finding[key] = match.group(1).strip()
            summary_match = re.search(
                r"## Summary\s*\n(.+?)(?:\n## |\Z)", text, re.DOTALL)
            if summary_match and not finding.get("summary"):
                finding["summary"] = summary_match.group(1).strip()
            impact_match = re.search(
                r"## Impact\s*\n(.+?)(?:\n## |\Z)", text, re.DOTALL)
            if impact_match and not finding.get("impact"):
                finding["impact"] = impact_match.group(1).strip()
            fix_match = re.search(
                r"## (?:Suggested fix|Fix|Recommendation)\s*\n(.+?)"
                r"(?:\n## |\Z)", text, re.DOTALL)
            if fix_match and not finding.get("fix"):
                finding["fix"] = fix_match.group(1).strip()
    # Steps to reproduce come from poc.md / manual-test.md.
    if not finding.get("steps"):
        for name in ("poc.md", "manual-test.md"):
            path = os.path.join(finding_folder, name)
            if os.path.isfile(path):
                try:
                    with open(path, "r", encoding="utf-8",
                              errors="replace") as handle:
                        finding["steps"] = handle.read().strip()
                    break
                except OSError:
                    continue
    return finding


def build_finding_card(finding_folder, out=None):
    """Build the single-file HTML finding card. Returns the output path.

    Raises ValueError when the folder has no usable finding data.
    """
    finding = _finding_from_folder(finding_folder)
    if not finding.get("title") and not finding.get("summary"):
        raise ValueError("no finding data in %s (need finding.json or "
                         "documentation.md)" % finding_folder)
    esc = _html.escape
    title = finding.get("title") or "Untitled finding"
    severity = finding.get("severity") or "Unknown"
    cvss = finding.get("cvss") or "-"
    version = finding.get("version") or "-"
    summary = finding.get("summary") or ""
    impact = finding.get("impact") or ""
    fix = finding.get("fix") or ""
    steps = finding.get("steps") or ""
    parts = [
        "<!DOCTYPE html><html><head><meta charset=\"utf-8\">",
        "<title>%s</title>" % esc(title),
        "<style>%s</style></head><body>" % _CARD_CSS,
        "<h1>%s</h1>" % esc(title),
        "<p class=\"meta\"><span class=\"sev\">%s</span> &nbsp; "
        "CVSS %s &nbsp;·&nbsp; Affected version: %s</p>"
        % (esc(severity), esc(str(cvss)), esc(str(version))),
    ]
    if summary:
        parts.append("<h2>Summary</h2><p>%s</p>" % esc(summary))
    if steps:
        parts.append("<h2>Steps to reproduce</h2><pre>%s</pre>"
                     % esc(steps))
    if impact:
        parts.append("<h2>Impact</h2><p>%s</p>" % esc(impact))
    if fix:
        parts.append("<h2>Suggested fix</h2><p>%s</p>" % esc(fix))
    parts.append("<p class=\"foot\">Reported by 21xthSerenade. "
                 "This card describes one finding only.</p>")
    parts.append("</body></html>")
    if out is None:
        out = os.path.join(finding_folder, "finding-card.html")
    with open(out, "w", encoding="utf-8") as handle:
        handle.write("\n".join(parts))
    return out


def build_pdf_parser():
    """Argparse parser for `wp-audit pdf ...`."""
    parser = argparse.ArgumentParser(prog="wp-audit pdf")
    sub = parser.add_subparsers(dest="pdf_action")
    full = sub.add_parser("report", help="PDF of the full report")
    full.add_argument("audit_dir")
    full.add_argument("--out", default=None)
    card = sub.add_parser("card", help="shareable finding card")
    card.add_argument("finding_folder")
    card.add_argument("--out", default=None)
    return parser


def cmd_pdf(args):
    """Handler CLI `wp-audit pdf` (return exit code)."""
    if isinstance(args, (list, tuple)):
        args = build_pdf_parser().parse_args(list(args))
    action = getattr(args, "pdf_action", None)
    if action == "report":
        audit_dir = getattr(args, "audit_dir", None)
        if not audit_dir or not os.path.isdir(audit_dir):
            print("pdf report: need an audit dir holding report.md.")
            return 2
        try:
            out, _title = export_report_pdf(
                audit_dir, out=getattr(args, "out", None))
        except ValueError as exc:
            print("pdf: %s" % exc)
            return 2
        print("pdf: wrote %s" % out)
        return 0
    if action == "card":
        folder = getattr(args, "finding_folder", None)
        if not folder or not os.path.isdir(folder):
            print("pdf card: need a finding folder.")
            return 2
        try:
            out = build_finding_card(
                folder, out=getattr(args, "out", None))
        except ValueError as exc:
            print("pdf: %s" % exc)
            return 2
        print("pdf: wrote finding card %s" % out)
        return 0
    print("pdf: sub-command needed (report/card).")
    print("  wp-audit pdf report <audit-dir> [--out FILE]")
    print("  wp-audit pdf card <finding-folder> [--out FILE]")
    return 2


if __name__ == "__main__":
    raise SystemExit(cmd_pdf(build_pdf_parser().parse_args()))
