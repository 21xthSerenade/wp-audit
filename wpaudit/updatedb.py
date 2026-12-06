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
      - ExploitDB WordPress-tagged entries are mined from
        ``files_exploits.csv`` (+ PoC files on demand) into the
        corpus via ``wpaudit/exploitdb_mine.py``: CVE dedupe against
        the corpus (an already-covered CVE only gains PoC technique
        detail + the EDB-ID as provenance), new ``EDB-<id>`` records
        only for genuinely new techniques. Previous ExploitDB data
        is carried over first, so a failed ExploitDB fetch keeps
        the old ExploitDB-derived rows and reports the failure.
    After a successful corpus rebuild the derivation pipeline runs
    (``wpaudit/derive.py``): probes, payloads, exploits and vectors
    are re-derived from the new corpus, the shipped snapshots and
    overlays are rebuilt in a staging directory, verified, and then
    swapped into place atomically (with a backup, so a failed swap
    rolls back). The corpus refresh and the derivation refresh are
    ONE atomic update — a failed derivation or a failed swap leaves
    the previous corpus AND the previous derived data untouched, and
    the command never pretends a refresh happened. The output prints
    before/after counts for all four derived artifacts.
  * ``wp-audit updatedb --refresh --offline`` skips the network and
    only verifies + reports the shipped corpus and the shipped
    derived artifacts (snapshots decode, counts, integrity manifest).

API keys live in the 0600 config file or the environment, never in
the repo. The tool works offline from the shipped snapshot when no
key or no network is available.
"""

import errno
import glob
import json
import os
import shutil
import sqlite3
import tempfile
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


def _refresh_exploitdb(old_db_path, new_db_path, fetch_dir):
    """Mine ExploitDB into the new corpus (fetch failure-safe).

    A local ExploitDB checkout / fetch dir wins: when
    ``fetch_dir/exploitdb/files_exploits.csv`` exists it is used
    with no network. Otherwise the index (+ PoC files on demand)
    is fetched into the outside-repo cache dir (see
    ``wpaudit/exploitdb_mine.py``). Previous ExploitDB-derived
    rows are carried over FIRST, so a failed fetch keeps the old
    ExploitDB data and the report says so. Returns the mining
    report dict.
    """
    try:
        from . import exploitdb_mine as edb_mod
    except ImportError:  # used as a loose module
        import exploitdb_mine as edb_mod
    carried = edb_mod.carry_over_exploitdb(old_db_path, new_db_path)
    local_csv = None
    cache_dir = None
    if fetch_dir:
        candidate = os.path.join(fetch_dir, "exploitdb")
        csv_candidate = os.path.join(candidate, "files_exploits.csv")
        if os.path.exists(csv_candidate):
            local_csv = csv_candidate
            cache_dir = candidate
    if local_csv is not None:
        report = edb_mod.mine_and_merge(new_db_path,
                                        cache_dir=cache_dir,
                                        csv_path=local_csv)
    else:
        report = edb_mod.mine_and_merge(new_db_path)
    report["carried_inserted"] = carried["inserted"]
    report["carried_merged"] = carried["merged"]
    return report


def _staged_files(stage_dir, data_dir, new_db_path, db_path):
    """(source, destination) pairs for the atomic swap.

    Everything derive_all staged, plus the new corpus DB. Corpus
    parts are listed by index (all staged parts); live parts beyond
    the staged count are returned separately as ``extras`` — they
    must be DELETED on swap, because the snapshot unpacker reads
    parts sequentially until the first missing one, so a stale tail
    part would corrupt the unpack.
    """
    try:
        from . import derive as derive_mod
        from . import cve_corpus as corpus_mod
    except ImportError:  # used as a loose module
        import derive as derive_mod
        import cve_corpus as corpus_mod
    pairs = []
    pairs.append((os.path.join(stage_dir,
                              derive_mod.PROBE_SNAPSHOT_FILENAME),
                  os.path.join(data_dir,
                               derive_mod.PROBE_SNAPSHOT_FILENAME)))
    index = 0
    while True:
        part = "%s.part%02d" % (
            os.path.join(stage_dir, derive_mod.CORPUS_PARTS_PREFIX),
            index)
        if not os.path.exists(part):
            break
        pairs.append((part, "%s.part%02d" % (
            os.path.join(data_dir, derive_mod.CORPUS_PARTS_PREFIX),
            index)))
        index += 1
    staged_parts = index
    for name in (derive_mod.PROBE_CONTROLS_FILENAME,
                 derive_mod.CANARIES_FILENAME,
                 derive_mod.PARAM_VALUES_FILENAME,
                 derive_mod.MATRIX_FILENAME,
                 corpus_mod.SOURCES_FILENAME):
        src = os.path.join(stage_dir, name)
        if os.path.exists(src):
            pairs.append((src, os.path.join(data_dir, name)))
    pairs.append((new_db_path, db_path))
    extras = []
    index = staged_parts
    while True:
        part = "%s.part%02d" % (
            os.path.join(data_dir, derive_mod.CORPUS_PARTS_PREFIX),
            index)
        if not os.path.exists(part):
            break
        extras.append(part)
        index += 1
    return pairs, extras


def _replace_file(src, dst):
    """Move src onto dst, across filesystems when needed.

    ``os.replace`` is atomic on one filesystem but raises EXDEV
    (errno 18) across filesystems — the staging dir lives in /tmp
    (``tempfile.mkdtemp``) while ``data/`` usually lives on another
    device. Fall back to copy + remove in that case; the swap's
    backup / rollback still covers a failure mid-copy, and the
    backup itself is always a copy, so no state is lost.
    """
    try:
        os.replace(src, dst)
    except OSError as exc:
        if exc.errno != errno.EXDEV:
            raise
        shutil.copy2(src, dst)
        os.remove(src)


def _swap_derived(stage_dir, data_dir, new_db_path, db_path,
                  backup_dir):
    """Swap staged artifacts + the new corpus DB into place.

    Each file swap is one ``_replace_file`` (os.replace, atomic on
    the same filesystem, copy + remove across filesystems).
    Before swapping, every live file that will be replaced or
    deleted is copied into ``backup_dir`` (and the integrity
    manifest too, since it is regenerated after the swap).
    On any failure the backup is restored and the exception is
    re-raised — the caller reports it and keeps the old state.
    Returns (backed_up, created): the live paths that were backed
    up, and the destinations that did not exist before the swap
    (created by it — a rollback removes those again).
    """
    try:
        from . import derive as derive_mod
    except ImportError:  # used as a loose module
        import derive as derive_mod
    pairs, extras = _staged_files(stage_dir, data_dir, new_db_path,
                                  db_path)
    plain_library = os.path.join(data_dir,
                                 derive_mod.PROBE_LIBRARY_FILENAME)
    manifest = os.path.join(data_dir, derive_mod.INTEGRITY_FILENAME)
    backed_up = []
    created = []
    os.makedirs(backup_dir, exist_ok=True)

    def _backup(path):
        if os.path.exists(path):
            target = os.path.join(backup_dir,
                                  os.path.basename(path) + ".bak")
            shutil.copy2(path, target)
            backed_up.append(path)
        else:
            # The swap will create this destination; remember it so
            # a rollback can remove the half-swapped file again.
            created.append(path)

    try:
        for _src, dst in pairs:
            _backup(dst)
        for path in extras:
            _backup(path)
        _backup(plain_library)
        _backup(manifest)
        for src, dst in pairs:
            _replace_file(src, dst)
        for path in extras:
            os.remove(path)
        # The plain probe library is generated from the snapshot on
        # first use — delete it so the loader unpacks the new one.
        if os.path.exists(plain_library):
            os.remove(plain_library)
        return backed_up, created
    except Exception:
        _restore_backup(backup_dir, backed_up, created)
        raise


def _restore_backup(backup_dir, backed_up, created=()):
    """Restore live files from a swap backup (rollback).

    ``backed_up`` files are restored from their ``.bak`` copies;
    ``created`` files — destinations that did not exist before the
    swap and were created by it — are removed, so a failed swap
    leaves no trace of the new artifacts behind.
    """
    for dst in backed_up:
        backup = os.path.join(backup_dir,
                              os.path.basename(dst) + ".bak")
        if os.path.exists(backup):
            _replace_file(backup, dst)
    for dst in created:
        try:
            os.remove(dst)
        except OSError:
            pass


def update_db(data_dir=None, fetch_dir=None, offline=False):
    """Refresh the CVE corpus AND re-derive all four artifacts.

    Offline: verify the shipped corpus and the shipped derived
    artifacts (snapshots decode, counts, integrity manifest) and
    report them — no network.

    Online: fetch fresh NVD pages, rebuild the corpus in a temporary
    file, carry over WPVuln rows from the old corpus (or from
    ``fetch_dir``/wpvuln when given), then run the derivation
    pipeline (``wpaudit/derive.py``) into a staging directory,
    verify the staged artifacts, and swap everything into place
    atomically (corpus + snapshots + overlays + matrix, with a
    backup for rollback). On any fetch, derivation or swap failure
    the old corpus AND the old derived data are kept and the report
    carries "ok": False plus the error — the command never pretends
    a refresh happened.
    """
    from . import cve_corpus as corpus_mod
    from . import derive as derive_mod
    directory = _data_dir(data_dir)
    db_path = os.path.join(directory, corpus_mod.DB_FILENAME)
    if offline:
        counts = corpus_mod.corpus_counts(db_path)
        verification = derive_mod.verify_shipped(directory)
        # ok follows the corpus (the old contract: a data dir with a
        # shipped corpus verifies offline, even before any derived
        # artifacts exist there). The derived-artifact verification
        # rides along in the report — its issues are printed by the
        # CLI — so a corrupt snapshot is still visible, it just does
        # not pretend the corpus itself is missing.
        ok = bool(counts.get("exists"))
        return {"ok": ok,
                "mode": "offline",
                "db": db_path, "counts": counts,
                "derived": verification["counts"],
                "verification": verification,
                "error": None if ok else
                "no shipped corpus at %s — run with --refresh once"
                % db_path}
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
        # ExploitDB mining: previous ExploitDB rows are carried over
        # first (inside _refresh_exploitdb), then the fresh index is
        # mined. A failed fetch keeps the carried-over data.
        edb_report = _refresh_exploitdb(db_path, tmp_db, fetch_dir)
        # --- derivation: rebuild all four artifacts in staging ---
        stage_dir = os.path.join(tmp_dir, "stage")
        os.makedirs(stage_dir)
        try:
            derivation = derive_mod.derive_all(directory, tmp_db,
                                               stage_dir,
                                               old_db_path=db_path)
        except Exception as exc:  # noqa: BLE001 - report, keep old
            counts = corpus_mod.corpus_counts(db_path)
            return {"ok": False, "mode": "online", "db": db_path,
                    "counts": counts,
                    "error": ("derivation failed: %s — kept the "
                              "previous corpus and derived data" % exc),
                    "kept_old_corpus": counts.get("exists", False),
                    "exploitdb": edb_report}
        counts = corpus_mod.corpus_counts(tmp_db)
        counts["carried_wpvuln"] = carried
        counts["exploitdb"] = edb_report
        sources_doc = {
            "built": date.today().isoformat(),
            "note": ("Refreshed by `wp-audit updatedb --refresh` from "
                     "NVD API 2.0 (keywordSearch=wordpress); WPVuln "
                     "records carried over from the previous corpus; "
                     "ExploitDB WordPress entries mined from "
                     "files_exploits.csv (+ PoC files on demand), "
                     "deduplicated by CVE ID — a failed ExploitDB "
                     "fetch keeps the previous ExploitDB-derived data."),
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
                {"name": "ExploitDB",
                 "access": ("files_exploits.csv + per-entry PoC files "
                            "on demand (raw GitLab), WordPress-tagged "
                            "entries only; CVE dedupe, EDB-ID records "
                            "for new techniques"),
                 "url": "https://gitlab.com/exploit-database/exploitdb.git",
                 "fetched": date.today().isoformat(),
                 "records": edb_report.get("mined", 0),
                 "enriched": edb_report.get("enriched", 0),
                 "new_records": edb_report.get("new_cve_records", 0)
                 + edb_report.get("new_edb_records", 0),
                 "fetch_error": edb_report.get("fetch_error")},
            ],
            "counts": counts,
            "derived": derivation["after"],
        }
        sources_path = os.path.join(
            stage_dir, corpus_mod.SOURCES_FILENAME)
        with open(sources_path, "w", encoding="utf-8") as fh:
            json.dump(sources_doc, fh, indent=1, sort_keys=True)
        # --- atomic swap (backup + rollback on failure) ---
        backup_dir = os.path.join(tmp_dir, "backup")
        backed_up = []
        created = []
        try:
            backed_up, created = _swap_derived(
                stage_dir, directory, tmp_db, db_path, backup_dir)
            try:
                from . import doctor_cli as doctor_mod
            except ImportError:  # used as a loose module
                import doctor_cli as doctor_mod
            doctor_mod.update_manifest(directory)
        except Exception as exc:  # noqa: BLE001 - report, keep old
            _restore_backup(backup_dir, backed_up, created)
            counts = corpus_mod.corpus_counts(db_path)
            return {"ok": False, "mode": "online", "db": db_path,
                    "counts": counts,
                    "error": ("swap failed: %s — rolled back to the "
                              "previous corpus and derived data" % exc),
                    "kept_old_corpus": counts.get("exists", False)}
        # --- post-swap verification (detects a torn swap) ---
        verification = derive_mod.verify_shipped(directory)
        if not verification["ok"]:
            _restore_backup(backup_dir, backed_up, created)
            counts = corpus_mod.corpus_counts(db_path)
            return {"ok": False, "mode": "online", "db": db_path,
                    "counts": counts,
                    "error": ("post-swap verification failed: %s — "
                              "rolled back to the previous corpus and "
                              "derived data"
                              % "; ".join(verification["issues"])),
                    "kept_old_corpus": True,
                    "verification": verification}
        return {"ok": True, "mode": "online", "db": db_path,
                "counts": counts, "error": None,
                "before": derivation["before"],
                "after": derivation["after"],
                "derivation": derivation,
                "exploitdb": edb_report,
                "verification": verification}
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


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
                if (report.get("verification") or {}).get("ok"):
                    print("update-db (offline): shipped corpus and "
                          "derived artifacts verified, no network "
                          "used.")
                else:
                    print("update-db (offline): shipped corpus found, "
                          "but the derived artifacts did not verify — "
                          "see the issues below.")
            else:
                print("update-db (%s): corpus refreshed and derived "
                      "artifacts rebuilt." % report["mode"])
        else:
            print("update-db: refresh FAILED — %s" % report.get("error"))
            if report.get("kept_old_corpus"):
                print("Kept the previous corpus and derived data "
                      "untouched.")
        print("  total records: %s" % counts.get("total", 0))
        print("  real CVE ids:  %s" % counts.get("cve_ids", 0))
        print("  tiers:         %s" % counts.get("tiers", {}))
        if counts.get("carried_wpvuln"):
            print("  WPVuln rows carried over: %s"
                  % counts["carried_wpvuln"])
        edb = report.get("exploitdb") or {}
        if edb:
            if edb.get("fetch_error"):
                print("  ExploitDB fetch FAILED (%s) — kept the previous "
                      "ExploitDB-derived data (%d rows carried over)."
                      % (edb["fetch_error"],
                         edb.get("carried_inserted", 0)
                         + edb.get("carried_merged", 0)))
            else:
                print("  ExploitDB: %d entries mined (%d enriched, %d new "
                      "CVE records, %d new EDB records; skipped: covered "
                      "%d, no technique %d, Metasploit %d, no PoC %d)"
                      % (edb.get("mined", 0), edb.get("enriched", 0),
                         edb.get("new_cve_records", 0),
                         edb.get("new_edb_records", 0),
                         edb.get("skipped_covered", 0),
                         edb.get("skipped_no_technique", 0),
                         edb.get("skipped_metasploit", 0),
                         edb.get("skipped_no_poc", 0)))
            if edb.get("carried_inserted") or edb.get("carried_merged"):
                print("  ExploitDB rows carried over: %d inserted, %d "
                      "merged"
                      % (edb.get("carried_inserted", 0),
                         edb.get("carried_merged", 0)))
        derived = report.get("derived") or report.get("after")
        before = report.get("before")
        if derived:
            if before:
                print("  derived artifacts (before -> after):")
                for key in ("probes", "payloads", "exploits",
                            "vectors"):
                    print("    %-9s %6d -> %d"
                          % (key + ":", before.get(key, 0),
                             derived.get(key, 0)))
            else:
                print("  derived artifacts: probes %d, payloads %d, "
                      "exploits %d, vectors %d"
                      % (derived.get("probes", 0),
                         derived.get("payloads", 0),
                         derived.get("exploits", 0),
                         derived.get("vectors", 0)))
        derivation = report.get("derivation") or {}
        if derivation:
            print("  derivation: %d new mined probes (%d unmappable "
                  "skipped), %d promoted Tier C -> B, %d new vectors"
                  % (derivation.get("mined_added", 0),
                     derivation.get("mined_skipped_unmappable", 0),
                     (derivation.get("promotion") or {}).get(
                         "promoted", 0),
                     len(derivation.get("new_vectors") or [])))
            if derivation.get("new_vectors"):
                print("    new vectors: %s"
                      % ", ".join(derivation["new_vectors"]))
            print("  controls overlay: %d entries"
                  % (derivation.get("controls") or {}).get("either", 0))
        edb_deriv = (report.get("derivation") or {}).get("exploitdb") or {}
        if edb_deriv and (edb_deriv.get("probes_total")
                          or edb_deriv.get("payloads_total")):
            print("  ExploitDB-derived (new this refresh, per class):")
            classes = sorted(
                set(edb_deriv.get("probes_by_class") or {})
                | set(edb_deriv.get("payloads_by_class") or {}))
            for cls in classes:
                print("    %-16s %d probes, %d payloads"
                      % (cls + ":",
                         (edb_deriv.get("probes_by_class") or {}).get(
                             cls, 0),
                         (edb_deriv.get("payloads_by_class") or {}).get(
                             cls, 0)))
        verification = report.get("verification") or {}
        vcounts = verification.get("counts") or {}
        if "exploitdb_records" in vcounts:
            print("  ExploitDB-derived in shipped snapshot: %d corpus "
                  "records (%d EDB-only), %d probes"
                  % (vcounts.get("exploitdb_records", 0),
                     vcounts.get("edb_only_records", 0),
                     vcounts.get("exploitdb_probes", 0)))
        verification = report.get("verification") or {}
        if verification and not verification.get("ok"):
            print("  verification issues:")
            for issue in verification.get("issues") or []:
                print("    - %s" % issue)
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
    try:
        from . import derive as derive_mod
    except ImportError:  # used as a loose module
        import derive as derive_mod
    try:
        derived = derive_mod.count_derived(_data_dir(data_dir))
        print("Derived artifacts: probes %d, payloads %d, exploits %d, "
              "vectors %d."
              % (derived["probes"], derived["payloads"],
                 derived["exploits"], derived["vectors"]))
    except Exception as exc:  # noqa: BLE001 - report, do not raise
        print("Derived artifacts: cannot be counted (%s)." % exc)
    return 0


if __name__ == "__main__":
    _result = check_freshness()
    print("check_freshness: %d files, %d stale"
          % (len(_result["files"]), len(_result["stale_files"])))
    print("update_db() is real now — use `wp-audit updatedb --refresh`.")
