"""wp-audit — watch mode (P2 STUB for v1.1).

v1.1 plan: monitor watched targets — when a new version is released
or there is a new disclosure (Patchstack/CVE) for that slug, notify
the user so they can re-audit / check whether their parked findings
have been fixed by the vendor (or have been reported by someone else).

STATUS: STUB. The core function ``watch()`` deliberately raises
NotImplementedError("v1.1") — do NOT pretend it is done. What is real
in v1: JSON-based watchlist management (``load_watchlist`` /
``save_watchlist`` / ``add_target`` / ``remove_target``), so the
watch list can be built now and used by v1.1 later without migration.

Format watchlist.json: {"targets": [{"slug": "...", "kind": "plugin",
"added": "YYYY-MM-DD", "last_seen_version": "1.2.3",
"last_checked": "YYYY-MM-DD"}]}.
"""

import json
import os

__all__ = ["default_watchlist_path", "load_watchlist", "save_watchlist",
           "add_target", "remove_target", "watch", "cmd_watch"]


def default_watchlist_path():
    """Default watchlist path (user state, in the repo data/)."""
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(here, "..", "data", "watchlist.json")


def load_watchlist(path=None):
    """Load the watchlist JSON; when the file does not exist yet, return {"targets": []}."""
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
    """Save the watchlist JSON (create the directory when needed); return the path."""
    path = path or default_watchlist_path()
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, ensure_ascii=False)
        fh.write("\n")
    return path


def add_target(slug, kind="plugin", path=None):
    """Add a slug to the watchlist (idempotent); return the watchlist."""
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
    """Remove a slug from the watchlist; return True when something was removed."""
    data = load_watchlist(path)
    before = len(data["targets"])
    data["targets"] = [t for t in data["targets"]
                       if t.get("slug") != slug]
    if len(data["targets"]) != before:
        save_watchlist(data, path)
        return True
    return False


def watch(slug, watchlist_path=None):
    """STUB v1.1 — check for a new version / new disclosures for one target.

    Design (not implemented yet): fetch the latest metadata via
    wpaudit.fetch (fetch_plugin/fetch_patchstack/fetch_cve_history),
    compare the watchlist ``last_seen_version`` against the newest
    version, and compare the newest disclosure date against
    ``last_checked``. When something is new: update the watchlist +
    return a dict {"slug", "new_version": bool,
    "new_disclosures": [...]}. When nothing is new: {"slug",
    "new_version": False, "new_disclosures": []}.

    Currently always raises NotImplementedError("v1.1").
    """
    raise NotImplementedError(
        "watch() is a v1.1 feature (watch mode) — not implemented yet. "
        "What works now: add_target/remove_target/ "
        "load_watchlist to build the watch list.")


def cmd_watch(args):
    """CLI handler for `wp-audit watch ...` (returns an exit code).

    Sub-commands that are already real: `watch add <slug>`, `watch
    remove <slug>`, `watch list`. `watch check <slug>` (and `watch
    check` without a slug = all targets) is still a v1.1 STUB and
    returns 3 with a clear message — not a mysterious crash.
    """
    path = getattr(args, "watchlist", None) or default_watchlist_path()
    action = getattr(args, "watch_action", None)
    if action == "add":
        data = add_target(args.slug, path=path)
        print("Added to watchlist (%s): %s"
              % (path, args.slug))
        print("Watched targets: %d"
              % len(data["targets"]))
        return 0
    if action == "remove":
        if remove_target(args.slug, path=path):
            print("Removed from watchlist: %s" % args.slug)
            return 0
        print("watch: %s is not in the watchlist." % args.slug)
        return 1
    if action == "list":
        data = load_watchlist(path)
        if not data["targets"]:
            print("Watchlist is empty (%s)." % path)
            return 0
        for target in data["targets"]:
            print("- %s (%s), last seen v%s, checked %s"
                  % (target.get("slug"), target.get("kind", "plugin"),
                     target.get("last_seen_version") or "?",
                     target.get("last_checked") or "never"))
        return 0
    if action == "check":
        # v1.1 core — not there yet.
        print("watch check: STUB v1.1 — not implemented yet.")
        print("What works now: `watch add/remove/list` to "
              "manage the watch list.")
        return 3
    print("watch: unknown sub-command (add/remove/list/check).")
    return 2


if __name__ == "__main__":
    print("watch.py — STUB v1.1. load/save watchlist is real; "
          "watch() raises NotImplementedError('v1.1').")
    try:
        watch("duplicate-post")
    except NotImplementedError as exc:
        print("watch('duplicate-post') -> NotImplementedError: %s" % exc)
