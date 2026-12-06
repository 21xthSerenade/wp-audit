"""wp-audit — weak-candidate watchlist (spec update #8).

Tandai kandidat lemah gaya W1–W5 (temuan statis yang belum bisa
dibuktikan, sinyal lemah, hipotesis yang guard-nya belum runtuh)
supaya diuji ulang saat versi baru rilis. State tinggal di
`hunt/watchlist.json` (ikut ter-backup oleh `wp-audit backup`).

Perintah:
  wp-audit watchlist add <slug> [catatan]   — tandai kandidat
  wp-audit watchlist list                    — tampilkan semua
  wp-audit watchlist remove <slug>          — hapus dari watchlist
  wp-audit watchlist check                  — cek versi terbaru tiap
                                              entri; bila ada versi
                                              baru, tandai RE-TEST.

Entri: {slug, kind, note, version (saat ditandai), added (tanggal),
last_checked, latest_version}. `check` memakai fetch_plugin /
fetch_theme (baca publik saja, tanpa lab).
"""

import json
import os
from datetime import datetime, timezone

try:
    from . import fetch as _fetch_mod
except ImportError:
    _fetch_mod = None

WATCHLIST_FILENAME = "watchlist.json"


def _today_str():
    return datetime.now(timezone.utc).date().isoformat()


def _path(hunt_dir):
    return os.path.join(hunt_dir, WATCHLIST_FILENAME)


def load_watchlist(hunt_dir="hunt"):
    """Baca watchlist (list kosong bila belum ada / rusak)."""
    try:
        with open(_path(hunt_dir), "r", encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, dict) and isinstance(data.get("entries"), list):
            return data["entries"]
        if isinstance(data, list):
            return data
    except (OSError, ValueError):
        pass
    return []


def save_watchlist(entries, hunt_dir="hunt"):
    """Tulis watchlist secara atomik (.tmp + os.replace)."""
    os.makedirs(hunt_dir, exist_ok=True)
    path = _path(hunt_dir)
    tmp = path + ".tmp"
    data = {"version": 1, "updated": _today_str(), "entries": entries}
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, ensure_ascii=False)
    os.replace(tmp, path)
    return path


def _current_version(slug, kind="plugin"):
    """Versi terbaru wordpress.org (None bila fetch gagal)."""
    if _fetch_mod is None:
        return None
    try:
        meta = (_fetch_mod.fetch_theme(slug) if kind == "theme"
                else _fetch_mod.fetch_plugin(slug))
        if meta.get("error"):
            return None
        return meta.get("version")
    except Exception:
        return None


def cmd_watchlist(args):
    """Handler CLI `wp-audit watchlist` (return exit code)."""
    sub = getattr(args, "subcommand", None)
    hunt_dir = getattr(args, "hunt_dir", None) or "hunt"
    if sub == "add":
        return _add(getattr(args, "slug", None),
                    getattr(args, "note", None) or "",
                    getattr(args, "kind", "plugin") or "plugin", hunt_dir)
    if sub == "remove":
        return _remove(getattr(args, "slug", None), hunt_dir)
    if sub == "check":
        return _check(hunt_dir)
    return _list(hunt_dir)


def _add(slug, note, kind, hunt_dir):
    if not slug:
        print("watchlist add: butuh slug. Contoh: wp-audit watchlist add "
              "<slug> \"W1: maybe_unserialize di class-member-directory.php\"")
        return 2
    entries = load_watchlist(hunt_dir)
    if any(e.get("slug") == slug for e in entries):
        print("watchlist: `%s` sudah ada di watchlist." % slug)
        return 1
    version = _current_version(slug, kind)
    entries.append({
        "slug": slug, "kind": kind, "note": note,
        "version": version, "added": _today_str(),
        "last_checked": _today_str(), "latest_version": version,
    })
    save_watchlist(entries, hunt_dir)
    print("watchlist: `%s` ditandai (versi saat ini: %s). Re-test saat "
          "versi baru rilis (`wp-audit watchlist check`)."
          % (slug, version or "?"))
    return 0


def _remove(slug, hunt_dir):
    if not slug:
        print("watchlist remove: butuh slug.")
        return 2
    entries = load_watchlist(hunt_dir)
    kept = [e for e in entries if e.get("slug") != slug]
    if len(kept) == len(entries):
        print("watchlist: `%s` tidak ada di watchlist." % slug)
        return 1
    save_watchlist(kept, hunt_dir)
    print("watchlist: `%s` dihapus." % slug)
    return 0


def _list(hunt_dir):
    entries = load_watchlist(hunt_dir)
    if not entries:
        print("watchlist kosong. Tambah dengan: wp-audit watchlist add "
              "<slug> \"catatan W1...\"")
        return 0
    print("watchlist (%d entri):" % len(entries))
    for e in entries:
        print("  %-28s v%-10s ditandai %s%s"
              % (e.get("slug") or "?",
                 e.get("version") or "?",
                 e.get("added") or "?",
                 (" — " + e["note"]) if e.get("note") else ""))
    return 0


def _check(hunt_dir):
    entries = load_watchlist(hunt_dir)
    if not entries:
        print("watchlist kosong — tidak ada yang dicek.")
        return 0
    retest = []
    for e in entries:
        latest = _current_version(e.get("slug") or "",
                                  e.get("kind") or "plugin")
        e["last_checked"] = _today_str()
        e["latest_version"] = latest
        old = e.get("version")
        if latest and old and latest != old:
            retest.append((e, old, latest))
        elif latest and not old:
            e["version"] = latest
    save_watchlist(entries, hunt_dir)
    if not retest:
        print("watchlist check: tidak ada versi baru (%d entri dicek)."
              % len(entries))
        return 0
    print("watchlist check: %d entri punya versi baru — RE-TEST:"
          % len(retest))
    for e, old, latest in retest:
        print("  RE-TEST `%s`: %s -> %s%s"
              % (e.get("slug"), old, latest,
                 (" — " + e["note"]) if e.get("note") else ""))
        e["version"] = latest  # baseline baru setelah re-test dicatat
    save_watchlist(entries, hunt_dir)
    return 0
