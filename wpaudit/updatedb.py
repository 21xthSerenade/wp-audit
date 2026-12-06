"""wp-audit — update the local database (P2 STUB for v1.1).

v1.1 plan: refresh the data audits use so it does not go stale —
CVE/patched history per plugin ever audited, the probe library
(data/probe_library.json), plugin profiles
(data/plugin_profiles.json), and static patterns (data/patterns.json)
— from the same public sources as fetch.py (wordpress.org,
Patchstack, NVD).

STATUS: STUB. The core function ``update_db()`` deliberately raises
NotImplementedError("v1.1") — do NOT pretend it is done. What is
real in v1: ``check_freshness()`` — compares the modification date
of each data file in data/ against today, so the user knows which
files are already stale (> 30 days) before an audit runs.
"""

import glob
import os
from datetime import date

__all__ = ["check_freshness", "update_db", "cmd_updatedb"]

# A data file is considered stale when older than this (days).
STALE_AFTER_DAYS = 30


def _data_dir(data_dir=None):
    if data_dir:
        return data_dir
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(here, "..", "data")


def check_freshness(data_dir=None):
    """Check the age of each JSON data file in data_dir.

    Returns a dict {"date", "files": {name: {"days_old": n,
    "stale": bool}}, "stale_files": [...], "newest_days_old": n|None}.
    ``days_old`` is computed from the file mtime (not from the file
    contents — wp-audit data files store no date inside).
    Never raises when a directory/file is missing: missing files are
    recorded under "missing".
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
    """STUB v1.1 — refresh CVE/patched/probe-library/profile data.

    Design (not implemented yet): for each plugin ever audited
    (audits/) + each slug on the watchlist, re-fetch
    fetch_patchstack + fetch_cve_history and store their snapshots in
    data/; then refresh data/probe_library.json and
    data/plugin_profiles.json from the same sources. Every step is
    read-only against public sources; writes go only to local data/.

    Currently always raises NotImplementedError("v1.1").
    """
    raise NotImplementedError(
        "update_db() is a v1.1 feature (local database refresh) — not "
        "implemented yet. What works now: "
        "check_freshness() to see which data files are stale.")


def cmd_updatedb(args):
    """CLI handler for `wp-audit updatedb` (returns an exit code).

    Without options: run check_freshness() (real) and print a table of
    data-file ages. `--refresh` asks for the real update_db() —
    because that is a v1.1 STUB, return 3 with a clear message.
    """
    if getattr(args, "refresh", False):
        print("updatedb --refresh: STUB v1.1 — not implemented yet.")
        print("What works now: `wp-audit updatedb` (without "
              "--refresh) to check data-file ages.")
        return 3
    data_dir = getattr(args, "data_dir", None)
    result = check_freshness(data_dir)
    print("Freshness data (%s):" % result["date"])
    if not result["files"]:
        print("  No *.json files in %s." % _data_dir(data_dir))
        return 0
    for name in sorted(result["files"]):
        info = result["files"][name]
        print("  %-24s %3d days ago %s"
              % (name, info["days_old"],
                 "STALE (> %d days)" % STALE_AFTER_DAYS
                 if info["stale"] else ""))
    if result["stale_files"]:
        print("Stale files: %s — run `wp-audit updatedb --refresh` "
              "once v1.1 is available." % ", ".join(result["stale_files"]))
    else:
        print("All data files are still fresh (<= %d days)."
              % STALE_AFTER_DAYS)
    return 0


if __name__ == "__main__":
    _result = check_freshness()
    print("check_freshness: %d files, %d stale"
          % (len(_result["files"]), len(_result["stale_files"])))
    try:
        update_db()
    except NotImplementedError as exc:
        print("update_db() -> NotImplementedError: %s" % exc)
