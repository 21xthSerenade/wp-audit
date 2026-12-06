"""pdf_export.py — PDF export + shareable finding card (v1.1 STUB).

STATUS: v1.1 — NOT IMPLEMENTED YET. cmd_pdf() prints that message
and returns exit code 2. Nothing in this module writes any file; do
not treat it as an export.

FULL DESIGN (to implement in v1.1):

Goal
----
Two shareable outputs from an audit, for humans outside the tool:
a PDF of the full report (for records / portfolios) and a single-file
"finding card" (for vendors — one finding, neat template, no hunt
internals).

PDF export — constraint first
-----------------------------
The phone (proot Ubuntu) is the runtime that matters, and v1.1 adds
NO new dependencies there. So the PDF path is: HTML report
(report.html, already self-contained) -> a headless print path that
uses a tool already present or trivially installable via apt:
Chromium headless (`chromium --headless --print-to-pdf`) when
available, else `weasyprint` (pure Python, pip-installable) as the
fallback. The command is `wp-audit pdf <audit-dir> [--out FILE]`.
When NEITHER print path exists, the command fails honestly ("no PDF
printer available — install chromium or weasyprint") instead of
producing a broken file. No wkhtmltopdf (unmaintained), no LaTeX
(too heavy for the phone).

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

Why a stub in v1
----------------
The PDF path depends on which headless printer actually works in
proot Ubuntu on the phone, and that has to be tested ON THE PHONE
(the VM must never run the audit tooling end-to-end). Until that
test happens, v1 ships the design and the honest "not implemented
yet" message instead of a PDF path that only works on the VM.
"""

__all__ = ["cmd_pdf", "build_pdf_parser"]


def build_pdf_parser():
    """Argparse parser for `wp-audit pdf ...` (stub — parses, then refuses)."""
    import argparse
    parser = argparse.ArgumentParser(prog="wp-audit pdf")
    sub = parser.add_subparsers(dest="pdf_action")
    full = sub.add_parser("report", help="(v1.1) PDF of the full report")
    full.add_argument("audit_dir")
    full.add_argument("--out", default=None)
    card = sub.add_parser("card", help="(v1.1) shareable finding card")
    card.add_argument("finding_folder")
    card.add_argument("--out", default=None)
    return parser


def cmd_pdf(args):
    """Handler CLI `wp-audit pdf` (STUB — always returns 2)."""
    print("pdf: v1.1 — not implemented yet.")
    print("  Design: PDF via HTML report + a headless print path")
    print("  (chromium headless or weasyprint — no new deps on the")
    print("  phone); single-file shareable HTML 'finding card' for")
    print("  vendors (one finding, neat template, no hunt internals).")
    print("  See the module docstring of wpaudit/pdf_export.py.")
    return 2


# ---------------------------------------------------------------------------
# cli.py wiring snippet — pdf command (for the coordinator, v1.1):
#
#   def _cmd_pdf(rest, cfg):
#       try:
#           from . import pdf_export as pdf_mod
#       except ImportError:
#           print("pdf: modul pdf_export belum tersedia.")
#           return 2
#       parser = pdf_mod.build_pdf_parser()
#       return pdf_mod.cmd_pdf(parser.parse_args(rest))
#
# And in _COMMAND_HANDLERS add:  "pdf": _cmd_pdf,
# ---------------------------------------------------------------------------


if __name__ == "__main__":
    raise SystemExit(cmd_pdf(build_pdf_parser().parse_args()))
