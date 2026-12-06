"""wp-audit — ledger.md parser (P1).

The ledger is the source of truth for parked findings
(~/workspace/patchstack/ledger.md): each entry is numbered, starting with
the heading "## N. <Title> — PARKED/SKIPPED/...". This module ONLY reads —
it never writes the ledger (adding entries stays manual / with the user's
approval, via render_ledger_entry in report.py).

Design rule: the ledger is a parking lot, not a retest queue —
retesting parked findings is the hunter's own job during a hunt.
The ledger starts EMPTY before a hunt. There is deliberately no
ledger-retest command, queue, or reminder in this tool.

Parsed format (matching the real ledger.md):
- Entry heading: "## 7. Duplicate Post 4.7 — ... — PARKED (...)"
- Severity: the "- **Severity:** CVSS 3.1 Low ..." line (when present) or
  "CVSS ~3.1 Low" in the entry body.
- Status: the word PARKED / SKIPPED / SUBMITTED / DISCLOSED in the heading.
"""

import os
import re

__all__ = ["default_ledger_path", "list_entries", "show_entry",
           "count_by_status", "cmd_ledger"]

# The user's ledger location (outside the wp-audit repo — belongs to the hunt, not the tool).
DEFAULT_LEDGER = os.path.expanduser(
    "~/workspace/patchstack/ledger.md")

# Entry heading: "## 7. Duplicate Post 4.7 — ... — PARKED (lab-CONFIRMED...)"
_ENTRY_RE = re.compile(
    r"^##\s+(\d+)\.\s+(.+?)\s*$", re.MULTILINE)
# Status at the end of the heading title, e.g. "— PARKED (static-only)".
_STATUS_RE = re.compile(
    r"\b(PARKED|SKIPPED|SUBMITTED|DISCLOSED|CLOSED)\b", re.IGNORECASE)
# Severity from the "**Severity:** ..." line or "CVSS x.y ..." in the body.
_SEVERITY_LINE_RE = re.compile(
    r"\*\*Severity:\*\*\s*(.+)", re.IGNORECASE)
_CVSS_RE = re.compile(
    r"CVSS(?:\s+v?3\.1)?\s*\**~?\s*"
    r"(\d+(?:\.\d+)?(?:\s*[–\-]\s*\d+(?:\.\d+)?)?)\s*\**\s*"
    r"(Low|Medium|High|Critical)?", re.IGNORECASE)


def default_ledger_path():
    """Default ledger path when the file exists, else None.

    The caller must require --ledger PATH when this is None.
    """
    return DEFAULT_LEDGER if os.path.isfile(DEFAULT_LEDGER) else None


def _read_ledger(ledger_path):
    """Read the ledger contents; raise FileNotFoundError when missing."""
    with open(ledger_path, "r", encoding="utf-8") as fh:
        return fh.read()


def _split_entries(text):
    """Split ledger text into (id:int, title:str, body:str) per entry."""
    matches = list(_ENTRY_RE.finditer(text))
    entries = []
    for i, match in enumerate(matches):
        start = match.start()
        end = matches[i + 1].start() if i + 1 < len(matches) else len(text)
        body = text[start:end].strip()
        entries.append((int(match.group(1)), match.group(2).strip(), body))
    return entries


def _entry_severity(title, body):
    """Guess an entry severity: the Severity line first, then CVSS patterns."""
    m = _SEVERITY_LINE_RE.search(body)
    if m:
        # A Severity line can be long ("Strict CVSS 3.1 **4.3 Low** ...
        # — below threshold ...") — take just the summary (score + level).
        cvss = _CVSS_RE.search(m.group(1))
        if cvss:
            level = cvss.group(2)
            return "CVSS %s%s" % (cvss.group(1).strip(),
                                  (" " + level) if level else "")
        return m.group(1).strip()[:80]
    m = _CVSS_RE.search(body)
    if m:
        level = m.group(2)
        return "CVSS %s%s" % (m.group(1),
                              (" " + level) if level else "")
    return "not recorded"


def _entry_status(title):
    """Status from the heading (PARKED/SKIPPED/...), default PARKED."""
    m = _STATUS_RE.search(title)
    return m.group(1).upper() if m else "PARKED"


def list_entries(ledger_path):
    """Short list of all entries: [{id, title, severity, status}].

    ``title`` is the heading title without the trailing status
    (e.g. "Duplicate Post 4.7 — Contributor+ ... via check-changes
    diff (W1)"). Order follows the entry numbers in the file.
    """
    text = _read_ledger(ledger_path)
    out = []
    for entry_id, title, body in _split_entries(text):
        status = _entry_status(title)
        # Drop the trailing status marker so the title is clean.
        clean = _STATUS_RE.sub("", title)
        # Drop a "(...)" marker attached to the trailing status,
        # e.g. "— PARKED (static-only)" -> clean title; a "(W1)" in the
        # middle of the title is not dropped because only the end is cut.
        clean = re.sub(r"\s*\([^)]*\)\s*$", "", clean)
        clean = re.sub(r"\s*[—\-]\s*$", "", clean).strip()
        clean = re.sub(r"\s+", " ", clean)
        out.append({
            "id": entry_id,
            "title": clean,
            "severity": _entry_severity(title, body),
            "status": status,
        })
    return out


def show_entry(ledger_path, entry_id):
    """Full text of one entry (including its heading).

    ``entry_id`` int or numeric str. Raises KeyError when the id does not exist.
    """
    text = _read_ledger(ledger_path)
    for eid, _title, body in _split_entries(text):
        if eid == int(entry_id):
            return body
    raise KeyError("ledger entry %s not found in %s"
                   % (entry_id, ledger_path))


def count_by_status(ledger_path):
    """Count entries per status: {"PARKED": n, "SKIPPED": n, ...}."""
    counts = {}
    for entry in list_entries(ledger_path):
        status = entry["status"]
        counts[status] = counts.get(status, 0) + 1
    return counts


def _resolve_ledger(args):
    """Ledger path from --ledger, else default; None when missing."""
    path = getattr(args, "ledger", None) or default_ledger_path()
    return path


def cmd_ledger(args):
    """Handler CLI `wp-audit ledger` / `ledger show <id>` (return exit code).

    Without an id: list all entries (id, status, severity, title) +
    a count_by_status summary. With an id: print that entry full text.
    """
    path = _resolve_ledger(args)
    if not path:
        print("ledger: ledger file not found. Give --ledger PATH "
              "(default: ~/workspace/patchstack/ledger.md).")
        return 2
    if not os.path.isfile(path):
        print("ledger: %s not found." % path)
        return 1
    entry_id = getattr(args, "entry_id", None)
    if entry_id is not None:
        try:
            print(show_entry(path, entry_id))
        except KeyError as exc:
            print("ledger: %s" % exc)
            return 1
        except ValueError:
            print("ledger: entry id must be a number, not %r." % entry_id)
            return 2
        return 0
    try:
        entries = list_entries(path)
    except OSError as exc:
        print("ledger: cannot read %s: %s" % (path, exc))
        return 1
    print("Ledger: %s (%d entries)" % (path, len(entries)))
    for entry in entries:
        print("%2d. [%s] %s — %s"
              % (entry["id"], entry["status"], entry["title"],
                 entry["severity"]))
    print("")
    print("Per status: %s" % count_by_status(path))
    return 0


if __name__ == "__main__":
    # Read-only demo on the user's real ledger (when present).
    _path = default_ledger_path()
    if _path:
        _entries = list_entries(_path)
        print("Entries: %d" % len(_entries))
        for _e in _entries:
            print("%2d. [%s] %s — %s"
                  % (_e["id"], _e["status"], _e["title"], _e["severity"]))
        print("Per status: %s" % count_by_status(_path))
    else:
        print("Default ledger not found: %s" % DEFAULT_LEDGER)
