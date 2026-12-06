"""wp-audit — parser ledger.md (P1).

Ledger adalah sumber kebenaran temuan yang diparkir
(~/workspace/patchstack/ledger.md): tiap entri bernomor, diawali heading
"## N. <Judul> — PARKED/SKIPPED/...". Modul ini HANYA membaca — tidak
pernah menulis ledger (penambahan entri tetap manual / atas persetujuan
Arief, lewat render_ledger_entry di report.py).

Format yang diparse (sesuai ledger.md nyata):
- Heading entri: "## 7. Duplicate Post 4.7 — ... — PARKED (...)"
- Severity: baris "- **Severity:** CVSS 3.1 Low ..." (bila ada) atau
  "CVSS ~3.1 Low" di badan entri.
- Status: kata PARKED / SKIPPED / SUBMITTED / DISCLOSED di heading.
"""

import os
import re

__all__ = ["default_ledger_path", "list_entries", "show_entry",
           "count_by_status", "cmd_ledger"]

# Lokasi ledger Arief (di luar repo wp-audit — milik hunt, bukan tool).
DEFAULT_LEDGER = os.path.expanduser(
    "~/workspace/patchstack/ledger.md")

# Heading entri: "## 7. Duplicate Post 4.7 — ... — PARKED (lab-CONFIRMED...)"
_ENTRY_RE = re.compile(
    r"^##\s+(\d+)\.\s+(.+?)\s*$", re.MULTILINE)
# Status di ujung judul heading, mis. "— PARKED (static-only)".
_STATUS_RE = re.compile(
    r"\b(PARKED|SKIPPED|SUBMITTED|DISCLOSED|CLOSED)\b", re.IGNORECASE)
# Severity dari baris "**Severity:** ..." atau "CVSS x.y ..." di badan.
_SEVERITY_LINE_RE = re.compile(
    r"\*\*Severity:\*\*\s*(.+)", re.IGNORECASE)
_CVSS_RE = re.compile(
    r"CVSS(?:\s+v?3\.1)?\s*\**~?\s*"
    r"(\d+(?:\.\d+)?(?:\s*[–\-]\s*\d+(?:\.\d+)?)?)\s*\**\s*"
    r"(Low|Medium|High|Critical)?", re.IGNORECASE)


def default_ledger_path():
    """Path ledger default bila file-nya ada, else None.

    Pemanggil wajib meminta --ledger PATH bila ini None.
    """
    return DEFAULT_LEDGER if os.path.isfile(DEFAULT_LEDGER) else None


def _read_ledger(ledger_path):
    """Baca isi ledger; raise FileNotFoundError bila tidak ada."""
    with open(ledger_path, "r", encoding="utf-8") as fh:
        return fh.read()


def _split_entries(text):
    """Bagi teks ledger menjadi (id:int, judul:str, badan:str) per entri."""
    matches = list(_ENTRY_RE.finditer(text))
    entries = []
    for i, match in enumerate(matches):
        start = match.start()
        end = matches[i + 1].start() if i + 1 < len(matches) else len(text)
        body = text[start:end].strip()
        entries.append((int(match.group(1)), match.group(2).strip(), body))
    return entries


def _entry_severity(title, body):
    """Tebak severity entri: baris Severity dulu, lalu pola CVSS."""
    m = _SEVERITY_LINE_RE.search(body)
    if m:
        # Baris Severity bisa panjang ("Strict CVSS 3.1 **4.3 Low** ...
        # — below threshold ...") — ambil ringkasnya saja (skor + level).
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
    return "tidak dicatat"


def _entry_status(title):
    """Status dari heading (PARKED/SKIPPED/...), default PARKED."""
    m = _STATUS_RE.search(title)
    return m.group(1).upper() if m else "PARKED"


def list_entries(ledger_path):
    """Daftar ringkas semua entri: [{id, title, severity, status}].

    ``title`` adalah judul heading tanpa status di ujungnya
    (mis. "Duplicate Post 4.7 — Contributor+ ... via check-changes
    diff (W1)"). Urutan sesuai nomor entri di file.
    """
    text = _read_ledger(ledger_path)
    out = []
    for entry_id, title, body in _split_entries(text):
        status = _entry_status(title)
        # Buang penanda status di ujung judul supaya title bersih.
        clean = _STATUS_RE.sub("", title)
        # Buang penanda "(...)" yang menempel pada status di ujung judul,
        # mis. "— PARKED (static-only)" -> judul bersih; "(W1)" di tengah
        # judul tidak ikut terbuang karena hanya ujung yang dipotong.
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
    """Teks lengkap satu entri (termasuk heading-nya).

    ``entry_id`` int atau str angka. Raise KeyError bila id tidak ada.
    """
    text = _read_ledger(ledger_path)
    for eid, _title, body in _split_entries(text):
        if eid == int(entry_id):
            return body
    raise KeyError("entri ledger %s tidak ditemukan di %s"
                   % (entry_id, ledger_path))


def count_by_status(ledger_path):
    """Hitung entri per status: {"PARKED": n, "SKIPPED": n, ...}."""
    counts = {}
    for entry in list_entries(ledger_path):
        status = entry["status"]
        counts[status] = counts.get(status, 0) + 1
    return counts


def _resolve_ledger(args):
    """Path ledger dari --ledger, else default; None bila tidak ada."""
    path = getattr(args, "ledger", None) or default_ledger_path()
    return path


def cmd_ledger(args):
    """Handler CLI `wp-audit ledger` / `ledger show <id>` (return exit code).

    Tanpa id: daftar semua entri (id, status, severity, judul) +
    ringkasan count_by_status. Dengan id: cetak teks lengkap entri itu.
    """
    path = _resolve_ledger(args)
    if not path:
        print("ledger: file ledger tidak ditemukan. Beri --ledger PATH "
              "(default: ~/workspace/patchstack/ledger.md).")
        return 2
    if not os.path.isfile(path):
        print("ledger: %s tidak ditemukan." % path)
        return 1
    entry_id = getattr(args, "entry_id", None)
    if entry_id is not None:
        try:
            print(show_entry(path, entry_id))
        except KeyError as exc:
            print("ledger: %s" % exc)
            return 1
        except ValueError:
            print("ledger: id entri harus angka, bukan %r." % entry_id)
            return 2
        return 0
    try:
        entries = list_entries(path)
    except OSError as exc:
        print("ledger: tidak bisa membaca %s: %s" % (path, exc))
        return 1
    print("Ledger: %s (%d entri)" % (path, len(entries)))
    for entry in entries:
        print("%2d. [%s] %s — %s"
              % (entry["id"], entry["status"], entry["title"],
                 entry["severity"]))
    print("")
    print("Per status: %s" % count_by_status(path))
    return 0


if __name__ == "__main__":
    # Demo read-only pada ledger nyata Arief (bila ada).
    _path = default_ledger_path()
    if _path:
        _entries = list_entries(_path)
        print("Entri: %d" % len(_entries))
        for _e in _entries:
            print("%2d. [%s] %s — %s"
                  % (_e["id"], _e["status"], _e["title"], _e["severity"]))
        print("Per status: %s" % count_by_status(_path))
    else:
        print("Ledger default tidak ditemukan: %s" % DEFAULT_LEDGER)
