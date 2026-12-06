"""wp-audit — weak-candidate watchlist (spec update #8).

Flag weak W1–W5 style candidates (static findings that cannot be
proven yet, weak signals, hypotheses whose guards have not fallen)
for re-testing when a new version is released. State lives in
`hunt/watchlist.json` (backed up by `wp-audit backup` too).

Commands:
  wp-audit watchlist add <slug> [note]   — flag a candidate
  wp-audit watchlist list                — show all
  wp-audit watchlist remove <slug>       — remove from the watchlist
  wp-audit watchlist check               — check the newest version of
                                           each entry; when a new
                                           version exists, flag RE-TEST.

Entry: {slug, kind, note, version (when flagged), added (date),
last_checked, latest_version}. `check` uses fetch_plugin /
fetch_theme (public reads only, no lab).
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
    """Read the watchlist (empty list when missing / broken)."""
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
    """Write the watchlist atomically (.tmp + os.replace)."""
    os.makedirs(hunt_dir, exist_ok=True)
    path = _path(hunt_dir)
    tmp = path + ".tmp"
    data = {"version": 1, "updated": _today_str(), "entries": entries}
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, ensure_ascii=False)
    os.replace(tmp, path)
    return path


def _current_version(slug, kind="plugin"):
    """Newest wordpress.org version (None when the fetch fails)."""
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
    """CLI handler for `wp-audit watchlist` (returns an exit code)."""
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
        print("watchlist add: needs a slug. Example: wp-audit watchlist add "
              "<slug> \"W1: maybe_unserialize in class-member-directory.php\"")
        return 2
    entries = load_watchlist(hunt_dir)
    if any(e.get("slug") == slug for e in entries):
        print("watchlist: `%s` is already in the watchlist." % slug)
        return 1
    version = _current_version(slug, kind)
    entries.append({
        "slug": slug, "kind": kind, "note": note,
        "version": version, "added": _today_str(),
        "last_checked": _today_str(), "latest_version": version,
    })
    save_watchlist(entries, hunt_dir)
    print("watchlist: `%s` flagged (current version: %s). Re-test "
          "when a new version is released (`wp-audit watchlist check`)."
          % (slug, version or "?"))
    return 0


def _remove(slug, hunt_dir):
    if not slug:
        print("watchlist remove: needs a slug.")
        return 2
    entries = load_watchlist(hunt_dir)
    kept = [e for e in entries if e.get("slug") != slug]
    if len(kept) == len(entries):
        print("watchlist: `%s` is not in the watchlist." % slug)
        return 1
    save_watchlist(kept, hunt_dir)
    print("watchlist: `%s` removed." % slug)
    return 0


def _list(hunt_dir):
    entries = load_watchlist(hunt_dir)
    if not entries:
        print("watchlist is empty. Add with: wp-audit watchlist add "
              "<slug> \"W1 note...\"")
        return 0
    print("watchlist (%d entries):" % len(entries))
    for e in entries:
        print("  %-28s v%-10s flagged %s%s"
              % (e.get("slug") or "?",
                 e.get("version") or "?",
                 e.get("added") or "?",
                 (" — " + e["note"]) if e.get("note") else ""))
    return 0


def _check(hunt_dir):
    entries = load_watchlist(hunt_dir)
    if not entries:
        print("watchlist is empty — nothing to check.")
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
        print("watchlist check: no new version (%d entries checked)."
              % len(entries))
        return 0
    print("watchlist check: %d entries have a new version — RE-TEST:"
          % len(retest))
    for e, old, latest in retest:
        print("  RE-TEST `%s`: %s -> %s%s"
              % (e.get("slug"), old, latest,
                 (" — " + e["note"]) if e.get("note") else ""))
        e["version"] = latest  # new baseline once the re-test is recorded
    save_watchlist(entries, hunt_dir)
    return 0
