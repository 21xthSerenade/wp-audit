"""wp-audit — watch mode (P2 STUB untuk v1.1).

Rencana v1.1: pantau target yang diawasi — bila versi baru rilis atau
ada disclosure baru (Patchstack/CVE) untuk slug itu, beri tahu Arief
supaya audit ulang / cek apakah temuannya yang diparkir sudah di-fix
vendor (atau malah sudah dilaporkan orang lain).

STATUS: STUB. Fungsi inti ``watch()`` sengaja melempar
NotImplementedError("v1.1") — JANGAN pura-pura selesai. Yang sudah
nyata di v1 ini: pengelolaan watchlist berbasis JSON
(``load_watchlist`` / ``save_watchlist`` / ``add_target`` /
``remove_target``), supaya daftar pantauan bisa dibangun dari sekarang
dan dipakai v1.1 nanti tanpa migrasi.

Format watchlist.json: {"targets": [{"slug": "...", "kind": "plugin",
"added": "YYYY-MM-DD", "last_seen_version": "1.2.3",
"last_checked": "YYYY-MM-DD"}]}.
"""

import json
import os

__all__ = ["default_watchlist_path", "load_watchlist", "save_watchlist",
           "add_target", "remove_target", "watch", "cmd_watch"]


def default_watchlist_path():
    """Path watchlist default (state user, di data/ repo)."""
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(here, "..", "data", "watchlist.json")


def load_watchlist(path=None):
    """Muat watchlist JSON; bila file belum ada, kembalikan {"targets": []}."""
    path = path or default_watchlist_path()
    if not os.path.isfile(path):
        return {"targets": []}
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict) or not isinstance(
            data.get("targets"), list):
        return {"targets": []}
    return data


def save_watchlist(data, path=None):
    """Simpan watchlist JSON (buat direktori bila perlu); kembalikan path."""
    path = path or default_watchlist_path()
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, ensure_ascii=False)
        fh.write("\n")
    return path


def add_target(slug, kind="plugin", path=None):
    """Tambah slug ke watchlist (idempotent); kembalikan watchlist."""
    from datetime import date
    data = load_watchlist(path)
    if not any(t.get("slug") == slug for t in data["targets"]):
        data["targets"].append({
            "slug": slug, "kind": kind,
            "added": date.today().isoformat(),
            "last_seen_version": None, "last_checked": None})
        save_watchlist(data, path)
    return data


def remove_target(slug, path=None):
    """Hapus slug dari watchlist; kembalikan True bila ada yang dihapus."""
    data = load_watchlist(path)
    before = len(data["targets"])
    data["targets"] = [t for t in data["targets"]
                       if t.get("slug") != slug]
    if len(data["targets"]) != before:
        save_watchlist(data, path)
        return True
    return False


def watch(slug, watchlist_path=None):
    """STUB v1.1 — cek versi baru / disclosure baru untuk satu target.

    Desain (belum diimplementasi): ambil metadata terbaru lewat
    wpaudit.fetch (fetch_plugin/fetch_patchstack/fetch_cve_history),
    bandingkan ``last_seen_version`` di watchlist dengan versi terbaru,
    dan bandingkan tanggal disclosure terbaru dengan ``last_checked``.
    Bila ada yang baru: update watchlist + kembalikan dict
    {"slug", "new_version": bool, "new_disclosures": [...]}.
    Bila tidak ada yang baru: {"slug", "new_version": False,
    "new_disclosures": []}.

    Saat ini selalu melempar NotImplementedError("v1.1").
    """
    raise NotImplementedError(
        "watch() adalah fitur v1.1 (watch mode) — belum diimplementasi. "
        "Yang sudah bisa dipakai sekarang: add_target/remove_target/ "
        "load_watchlist untuk membangun daftar pantauan.")


def cmd_watch(args):
    """Handler CLI `wp-audit watch ...` (return exit code).

    Sub-perintah yang sudah nyata: `watch add <slug>`, `watch remove
    <slug>`, `watch list`. `watch check <slug>` (dan `watch check`
    tanpa slug = semua target) masih STUB v1.1 dan mengembalikan 3
    dengan pesan yang jelas — bukan crash misterius.
    """
    path = getattr(args, "watchlist", None) or default_watchlist_path()
    action = getattr(args, "watch_action", None)
    if action == "add":
        data = add_target(args.slug, path=path)
        print("Ditambahkan ke watchlist (%s): %s"
              % (path, args.slug))
        print("Target terpantau: %d"
              % len(data["targets"]))
        return 0
    if action == "remove":
        if remove_target(args.slug, path=path):
            print("Dihapus dari watchlist: %s" % args.slug)
            return 0
        print("watch: %s tidak ada di watchlist." % args.slug)
        return 1
    if action == "list":
        data = load_watchlist(path)
        if not data["targets"]:
            print("Watchlist kosong (%s)." % path)
            return 0
        for target in data["targets"]:
            print("- %s (%s), terakhir terlihat v%s, dicek %s"
                  % (target.get("slug"), target.get("kind", "plugin"),
                     target.get("last_seen_version") or "?",
                     target.get("last_checked") or "belum pernah"))
        return 0
    if action == "check":
        # Inti v1.1 — belum ada.
        print("watch check: STUB v1.1 — belum diimplementasi.")
        print("Yang sudah bisa dipakai: `watch add/remove/list` untuk "
              "mengelola daftar pantauan.")
        return 3
    print("watch: sub-perintah tidak dikenal (add/remove/list/check).")
    return 2


if __name__ == "__main__":
    print("watch.py — STUB v1.1. load/save watchlist sudah nyata; "
          "watch() melempar NotImplementedError('v1.1').")
    try:
        watch("duplicate-post")
    except NotImplementedError as exc:
        print("watch('duplicate-post') -> NotImplementedError: %s" % exc)
