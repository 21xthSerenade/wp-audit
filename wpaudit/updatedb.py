"""wp-audit — update database lokal (P2 STUB untuk v1.1).

Rencana v1.1: refresh data yang dipakai audit supaya tidak basi —
riwayat CVE/patched per plugin yang pernah diaudit, probe library
(data/probe_library.json), profil plugin (data/plugin_profiles.json),
dan pola statis (data/patterns.json) — dari sumber publik yang sama
dengan fetch.py (wordpress.org, Patchstack, NVD).

STATUS: STUB. Fungsi inti ``update_db()`` sengaja melempar
NotImplementedError("v1.1") — JANGAN pura-pura selesai. Yang sudah
nyata di v1 ini: ``check_freshness()`` — membandingkan tanggal
modifikasi tiap file data di data/ dengan hari ini, supaya Arief
tahu file mana yang sudah basi (> 30 hari) sebelum audit jalan.
"""

import glob
import os
from datetime import date

__all__ = ["check_freshness", "update_db", "cmd_updatedb"]

# File data dianggap basi bila lebih tua dari ini (hari).
STALE_AFTER_DAYS = 30


def _data_dir(data_dir=None):
    if data_dir:
        return data_dir
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(here, "..", "data")


def check_freshness(data_dir=None):
    """Periksa umur tiap file data JSON di data_dir.

    Mengembalikan dict {"date", "files": {nama: {"days_old": n,
    "stale": bool}}, "stale_files": [...], "newest_days_old": n|None}.
    ``days_old`` dihitung dari mtime file (bukan dari isi file —
    file data wp-audit tidak menyimpan tanggal di dalamnya).
    Tidak pernah raise bila direktori/file hilang: file yang hilang
    dicatat di "missing".
    """
    directory = _data_dir(data_dir)
    result = {"date": date.today().isoformat(), "files": {},
              "stale_files": [], "missing": [], "newest_days_old": None}
    today = date.today()
    newest = None
    for path in sorted(glob.glob(os.path.join(directory, "*.json"))):
        name = os.path.basename(path)
        try:
            mtime = date.fromtimestamp(os.path.getmtime(path))
        except OSError:
            result["missing"].append(name)
            continue
        days_old = (today - mtime).days
        stale = days_old > STALE_AFTER_DAYS
        result["files"][name] = {"days_old": days_old, "stale": stale}
        if stale:
            result["stale_files"].append(name)
        if newest is None or days_old < newest:
            newest = days_old
    result["newest_days_old"] = newest
    return result


def update_db(data_dir=None):
    """STUB v1.1 — refresh data CVE/patched/probe library/profil.

    Desain (belum diimplementasi): untuk tiap plugin yang pernah
    diaudit (audits/) + tiap slug di watchlist, tarik ulang
    fetch_patchstack + fetch_cve_history dan simpan snapshot-nya di
    data/; lalu refresh data/probe_library.json dan
    data/plugin_profiles.json dari sumber yang sama. Semua langkah
    baca-saja terhadap sumber publik; penulisan hanya ke data/ lokal.

    Saat ini selalu melempar NotImplementedError("v1.1").
    """
    raise NotImplementedError(
        "update_db() adalah fitur v1.1 (refresh database lokal) — belum "
        "diimplementasi. Yang sudah bisa dipakai sekarang: "
        "check_freshness() untuk melihat file data mana yang basi.")


def cmd_updatedb(args):
    """Handler CLI `wp-audit updatedb` (return exit code).

    Tanpa opsi: jalankan check_freshness() (nyata) dan cetak tabel
    umur file data. `--refresh` meminta update_db() yang sesungguhnya
    — karena itu STUB v1.1, kembalikan 3 dengan pesan yang jelas.
    """
    if getattr(args, "refresh", False):
        print("updatedb --refresh: STUB v1.1 — belum diimplementasi.")
        print("Yang sudah bisa dipakai: `wp-audit updatedb` (tanpa "
              "--refresh) untuk memeriksa umur file data.")
        return 3
    data_dir = getattr(args, "data_dir", None)
    result = check_freshness(data_dir)
    print("Freshness data (%s):" % result["date"])
    if not result["files"]:
        print("  Tidak ada file *.json di %s." % _data_dir(data_dir))
        return 0
    for name in sorted(result["files"]):
        info = result["files"][name]
        print("  %-24s %3d hari lalu %s"
              % (name, info["days_old"],
                 "STALE (> %d hari)" % STALE_AFTER_DAYS
                 if info["stale"] else ""))
    if result["stale_files"]:
        print("File basi: %s — jalankan `wp-audit updatedb --refresh` "
              "bila v1.1 sudah tersedia." % ", ".join(result["stale_files"]))
    else:
        print("Semua file data masih segar (<= %d hari)."
              % STALE_AFTER_DAYS)
    return 0


if __name__ == "__main__":
    _result = check_freshness()
    print("check_freshness: %d file, %d basi"
          % (len(_result["files"]), len(_result["stale_files"])))
    try:
        update_db()
    except NotImplementedError as exc:
        print("update_db() -> NotImplementedError: %s" % exc)
