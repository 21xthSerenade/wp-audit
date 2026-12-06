"""wp-audit — update the local database (CVE corpus refresh).

What this does, in plain English:
  * ``wp-audit updatedb`` (no flags) checks the age of the data files
    and reports the CVE corpus counts — no network.
  * ``wp-audit updatedb --refresh`` fetches fresh CVE data and rebuilds
    the corpus (``data/cve_corpus.sqlite3``) via
    ``wpaudit/cve_corpus.py``:
      - NVD API 2.0, keywordSearch=wordpress, paginated. Without an
        API key NVD allows 5 requests / 30 seconds, so the fetch is
        paced (6.5 s between pages); with a free key (env NVD_API_KEY
        or the 0600 config file) the limit is 50 / 30 s and the fetch
        is much faster. A full refresh is 12 pages of 2,000 records.
      - WPVulnerability records are carried over from the existing
        corpus when no fresh WPVuln fetch directory is given
        (``--fetch-dir``), because WPVuln has no unauthenticated bulk
        API — the shipped snapshot keeps those 1,541 records.
    The rebuild goes to a temporary file first and only replaces the
    shipped corpus on success, so a failed fetch never leaves a half
    corpus behind. On any fetch failure the old corpus is kept and the
    error is reported — the command never pretends a refresh happened.
  * ``wp-audit updatedb --refresh --offline`` skips the network and
    only verifies + reports the shipped corpus.

API keys live in the 0600 config file or the environment, never in
the repo. The tool works offline from the shipped snapshot when no
key or no network is available.
"""

import glob
import json
import os
import sqlite3
import time
import urllib.parse
from datetime import date

__all__ = ["check_freshness", "update_db", "cmd_updatedb"]

# A data file is considered stale when older than this (days).
STALE_AFTER_DAYS = 30

# NVD rate limits: 5 requests / 30 s without a key, 50 / 30 s with one.
_NVD_NO_KEY_PAUSE = 6.5
_NVD_KEY_PAUSE = 0.7
_NVD_PAGE_SIZE = 2000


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


def _nvd_api_key():
    """NVD API key from the environment (never from the repo)."""
    return os.environ.get("NVD_API_KEY") or ""


def _fetch_nvd_pages(tmp_dir):
    """Fetch every NVD page for keywordSearch=wordpress into tmp_dir.

    Returns (page_files, error). On any HTTP failure returns ([], msg)
    and the caller keeps the old corpus. Paced to the NVD rate limit.
    """
    try:
        from . import config as config_mod
        from . import fetch as fetch_mod
    except ImportError:  # used as a loose module
        import config as config_mod
        import fetch as fetch_mod
    api_key = _nvd_api_key()
    pause = _NVD_KEY_PAUSE if api_key else _NVD_NO_KEY_PAUSE
    headers = {"apiKey": api_key} if api_key else {}
    page_files = []
    start = 0
    total = None
    while True:
        params = {"keywordSearch": "wordpress",
                  "resultsPerPage": _NVD_PAGE_SIZE, "startIndex": start}
        url = config_mod.NVD_API_BASE + "?" + urllib.parse.urlencode(params)
        status, body = fetch_mod.http_get(
            url, timeout=config_mod.HTTP_TIMEOUT, headers=headers)
        if status != 200:
            return [], ("NVD fetch failed: HTTP %s at startIndex %d"
                        % (status, start))
        try:
            data = json.loads(body)
        except ValueError:
            return [], "NVD fetch failed: response is not JSON"
        if total is None:
            total = data.get("totalResults") or 0
        page_path = os.path.join(
            tmp_dir, "page_%d.json" % (start // _NVD_PAGE_SIZE))
        with open(page_path, "w", encoding="utf-8") as fh:
            json.dump(data, fh)
        page_files.append(page_path)
        got = len(data.get("vulnerabilities") or [])
        start += got
        if got == 0 or start >= total:
            break
        time.sleep(pause)
    return page_files, None


def _carry_over_wpvuln(old_db_path, new_db_path):
    """Copy WPVuln-sourced rows from the old corpus into the new one.

    Rows whose id starts with WPV- or whose sources mention wpvuln /
    patchstack / wpscan / wordfence are copied when the new corpus does
    not already have that id. Returns the number of rows carried over.
    """
    if not os.path.exists(old_db_path):
        return 0
    conn = sqlite3.connect(new_db_path)
    try:
        conn.execute("ATTACH DATABASE ? AS old", (old_db_path,))
        rows = conn.execute(
            "SELECT cve_id, slug, plugin_name, title, description,"
            " bug_class, cwe, endpoint, param, severity, cvss,"
            " published, fixed_version, tier, sources FROM old.cves"
            ).fetchall()
        carried = 0
        for row in rows:
            exists = conn.execute(
                "SELECT 1 FROM cves WHERE cve_id = ?", (row[0],)
                ).fetchone()
            if exists:
                continue
            try:
                sources = json.loads(row[14] or "[]")
            except ValueError:
                sources = []
            dbs = {str(s.get("db") or "") for s in sources}
            if row[0].startswith("WPV-") or dbs & {
                    "wpvuln", "patchstack", "wpscan", "wordfence"}:
                conn.execute(
                    "INSERT OR IGNORE INTO cves (cve_id, slug,"
                    " plugin_name, title, description, bug_class, cwe,"
                    " endpoint, param, severity, cvss, published,"
                    " fixed_version, tier, sources)"
                    " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    row)
                carried += 1
        conn.commit()
        return carried
    finally:
        conn.close()


def update_db(data_dir=None, fetch_dir=None, offline=False):
    """Refresh the CVE corpus and return a report dict.

    Offline: verify the shipped corpus and report its counts (no
    network). Online: fetch fresh NVD pages, rebuild the corpus in a
    temporary file, carry over WPVuln rows from the old corpus (or
    from ``fetch_dir``/wpvuln when given), then swap the new corpus
    into place and rewrite data/cve_sources.json. On any fetch failure
    the old corpus is kept and the report carries "ok": False plus the
    error — the command never pretends a refresh happened.
    """
    from . import cve_corpus as corpus_mod
    directory = _data_dir(data_dir)
    db_path = os.path.join(directory, corpus_mod.DB_FILENAME)
    if offline:
        counts = corpus_mod.corpus_counts(db_path)
        return {"ok": counts.get("exists", False), "mode": "offline",
                "db": db_path, "counts": counts,
                "error": None if counts.get("exists") else
                "no shipped corpus at %s — run with --refresh once"
                % db_path}
    import tempfile
    tmp_dir = tempfile.mkdtemp(prefix="wp-audit-nvd-")
    try:
        page_files, error = _fetch_nvd_pages(tmp_dir)
        if error:
            counts = corpus_mod.corpus_counts(db_path)
            return {"ok": False, "mode": "online", "db": db_path,
                    "counts": counts, "error": error,
                    "kept_old_corpus": counts.get("exists", False)}
        tmp_db = os.path.join(tmp_dir, corpus_mod.DB_FILENAME)
        wpvuln_dir = None
        if fetch_dir:
            candidate = os.path.join(fetch_dir, "wpvuln")
            if os.path.isdir(candidate):
                wpvuln_dir = candidate
        counts = corpus_mod.build_corpus(tmp_dir, wpvuln_dir or tmp_dir,
                                         tmp_db)
        carried = 0
        if not wpvuln_dir:
            carried = _carry_over_wpvuln(db_path, tmp_db)
            counts = corpus_mod.corpus_counts(tmp_db)
            counts["carried_wpvuln"] = carried
        os.replace(tmp_db, db_path)
        sources_path = os.path.join(
            directory, corpus_mod.SOURCES_FILENAME)
        sources_doc = {
            "built": date.today().isoformat(),
            "note": ("Refreshed by `wp-audit updatedb --refresh` from "
                     "NVD API 2.0 (keywordSearch=wordpress); WPVuln "
                     "records carried over from the previous corpus."),
            "sources": [
                {"name": "NVD API 2.0",
                 "access": "keywordSearch=wordpress, paginated API",
                 "url": "https://services.nvd.nist.gov/rest/json/cves/2.0",
                 "fetched": date.today().isoformat(),
                 "records": counts["total"]},
                {"name": "WPVulnerability",
                 "access": "carried over from the previous corpus "
                           "(no unauthenticated bulk API)",
                 "records": counts.get("carried_wpvuln", 0)},
            ],
            "counts": counts,
        }
        with open(sources_path, "w", encoding="utf-8") as fh:
            json.dump(sources_doc, fh, indent=1, sort_keys=True)
        return {"ok": True, "mode": "online", "db": db_path,
                "counts": counts, "error": None}
    finally:
        for path in glob.glob(os.path.join(tmp_dir, "*")):
            try:
                os.remove(path)
            except OSError:
                pass
        try:
            os.rmdir(tmp_dir)
        except OSError:
            pass


def cmd_updatedb(args):
    """CLI handler for `wp-audit updatedb` (returns an exit code).

    Without options: check_freshness() table + corpus counts.
    `--refresh`: run the real update_db() (online unless --offline).
    `--offline`: with --refresh, verify/report the shipped corpus only.
    """
    from . import cve_corpus as corpus_mod
    if getattr(args, "refresh", False):
        report = update_db(
            data_dir=getattr(args, "data_dir", None),
            fetch_dir=getattr(args, "fetch_dir", None),
            offline=getattr(args, "offline", False))
        counts = report.get("counts") or {}
        if report.get("ok"):
            if report["mode"] == "offline":
                print("update-db (offline): shipped corpus verified, "
                      "no network used.")
            else:
                print("update-db (%s): corpus refreshed." % report["mode"])
        else:
            print("update-db: refresh FAILED — %s" % report.get("error"))
            if report.get("kept_old_corpus"):
                print("Kept the previous corpus untouched.")
        print("  total records: %s" % counts.get("total", 0))
        print("  real CVE ids:  %s" % counts.get("cve_ids", 0))
        print("  tiers:         %s" % counts.get("tiers", {}))
        if counts.get("carried_wpvuln"):
            print("  WPVuln rows carried over: %s"
                  % counts["carried_wpvuln"])
        return 0 if report.get("ok") else 2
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
        print("Stale files: %s — run `wp-audit updatedb --refresh`."
              % ", ".join(result["stale_files"]))
    else:
        print("All data files are still fresh (<= %d days)."
              % STALE_AFTER_DAYS)
    counts = corpus_mod.corpus_counts(
        os.path.join(_data_dir(data_dir), corpus_mod.DB_FILENAME))
    if counts.get("exists"):
        print("CVE corpus: %s records (%s real CVE ids), tiers %s."
              % (counts["total"], counts["cve_ids"], counts["tiers"]))
    else:
        print("CVE corpus: none yet — run `wp-audit updatedb --refresh`.")
    return 0


if __name__ == "__main__":
    _result = check_freshness()
    print("check_freshness: %d files, %d stale"
          % (len(_result["files"]), len(_result["stale_files"])))
    print("update_db() is real now — use `wp-audit updatedb --refresh`.")
