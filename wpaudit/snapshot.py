"""snapshot.py — snapshot & restore the local WordPress lab (P1, real implementation).

Purpose: before running dynamic probes that can damage lab state
(e.g. changing options, deleting posts, messing up users), save the
lab state first — database dump + uploads archive + active plugin list —
so the lab can be restored exactly as it was.

LAB-ONLY: lab_url must be localhost (config.LOCAL_HOSTS). Functions here
never touch live sites.

What is saved:
  - db.sql           — database dump via `mysqldump` (not a fake dump:
                       when mysqldump is not on PATH, the snapshot FAILS
                       with a clear RuntimeError).
  - uploads.tar.gz   — wp-content/uploads archive (when that directory exists).
  - manifest.json    — date, lab_url, WP version, active plugins, file list.

DB credentials are read from wp-config.php in wp_dir with a simple regex
parser — NEVER hardcode a password anywhere. The password is passed to
mysqldump/mysql via the MYSQL_PWD environment variable (not a command-line
argument, so it does not leak into the process list / ps).

TODO (not tested yet): a snapshot against a real MariaDB has never
been run — so far only tested with stub mysqldump/mysql on the VM.
Before using it on the user's real lab, run it once with real
mysqldump and check the db.sql contents.
"""

import datetime
import json
import os
import re
import shutil
import subprocess
import tarfile
import urllib.parse

# LOCAL_HOSTS from config.py when present; local fallback so this module
# can still be imported/tested standalone.
try:
    from .config import LOCAL_HOSTS
except Exception:  # pragma: no cover - config not written yet
    LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}

try:
    from .utils import http_get
except Exception:  # pragma: no cover - utils not written yet
    http_get = None


# ---------------------------------------------------------------------------
# Validation & reader of wp-config.php
# ---------------------------------------------------------------------------

def _require_local(lab_url):
    """Refuse a lab_url whose host is not localhost. Return the base URL."""
    parsed = urllib.parse.urlparse(lab_url)
    host = (parsed.hostname or "").lower()
    if host not in LOCAL_HOSTS:
        raise ValueError(
            "lab_url must be localhost (127.0.0.1/localhost/::1), "
            "not %r — snapshots are only for the local lab" % host)
    if parsed.scheme not in ("http", "https"):
        raise ValueError("lab_url must be http(s), not %r" % parsed.scheme)
    return lab_url.rstrip("/")


# Pattern for define('DB_NAME', '...') — single or double quotes.
_DEFINE_TEMPLATE = (
    r"define\(\s*['\"](%s)['\"]\s*,\s*['\"]([^'\"]*)['\"]\s*\)")


def parse_wp_config(wp_dir):
    """Read DB credentials from wp-config.php.

    Return {"name", "user", "password", "host", "port"}.
    Raise FileNotFoundError when wp-config.php is missing, ValueError when
    DB_NAME/DB_USER are not found. The password may be empty (a lab without a password).
    """
    path = os.path.join(wp_dir, "wp-config.php")
    if not os.path.isfile(path):
        raise FileNotFoundError(
            "wp-config.php not found in %s — wp_dir is not the WordPress "
            "root?" % wp_dir)
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        text = handle.read()
    values = {}
    for key in ("DB_NAME", "DB_USER", "DB_PASSWORD", "DB_HOST"):
        found = re.search(_DEFINE_TEMPLATE % key, text)
        values[key] = found.group(2) if found else ""
    if not values["DB_NAME"] or not values["DB_USER"]:
        raise ValueError(
            "wp-config.php in %s does not contain a readable DB_NAME/DB_USER "
            "— check the define() format in that file" % wp_dir)
    # DB_HOST can be "localhost", "127.0.0.1:3306", or "localhost:/path/socket".
    host_raw = values["DB_HOST"] or "localhost"
    host, port = host_raw, 3306
    if ":" in host_raw:
        host_part, port_part = host_raw.rsplit(":", 1)
        host = host_part or "localhost"
        try:
            port = int(port_part)
        except ValueError:
            # The "localhost:/path/mysql.sock" form — a socket, not a port.
            # mysqldump/mysql accept --socket; keep it raw.
            host, port = host_raw, None
    return {"name": values["DB_NAME"], "user": values["DB_USER"],
            "password": values["DB_PASSWORD"], "host": host, "port": port,
            "host_raw": host_raw}


def _db_env(password):
    """Environment for mysqldump/mysql — password via MYSQL_PWD only."""
    env = dict(os.environ)
    if password:
        env["MYSQL_PWD"] = password
    else:
        env.pop("MYSQL_PWD", None)
    return env


def _db_base_args(creds, binary):
    """Base mysqldump/mysql arguments (no password in argv)."""
    args = [binary, "--host=%s" % creds["host"]]
    if creds.get("port"):
        args.append("--port=%d" % creds["port"])
    args.append("--user=%s" % creds["user"])
    return args


# ---------------------------------------------------------------------------
# Reader of WP version & active plugins
# ---------------------------------------------------------------------------

def _wp_version(wp_dir, lab_url):
    """Read the WP version from wp-includes/version.php (local first).

    Fallback: GET {lab_url}/wp-json/ then look for "generator" — when both
    fail, return None (not a fake version).
    """
    version_file = os.path.join(wp_dir, "wp-includes", "version.php")
    if os.path.isfile(version_file):
        with open(version_file, "r", encoding="utf-8",
                  errors="replace") as handle:
            match = re.search(r"\$wp_version\s*=\s*'([^']+)'",
                              handle.read())
        if match:
            return match.group(1)
    if http_get is not None:
        try:
            _status, body = http_get(lab_url.rstrip("/") + "/wp-json/",
                                     timeout=10)
            data = json.loads(body)
            if isinstance(data, dict):
                generator = data.get("generator") or ""
                match = re.search(r"WordPress\s+([0-9.]+)", generator)
                if match:
                    return match.group(1)
        except Exception:
            pass
    return None


def _plugin_dirs(wp_dir):
    """List directories in wp-content/plugins (alphabetical)."""
    plugins_dir = os.path.join(wp_dir, "wp-content", "plugins")
    if not os.path.isdir(plugins_dir):
        return []
    return sorted(name for name in os.listdir(plugins_dir)
                  if os.path.isdir(os.path.join(plugins_dir, name)))


def _active_plugins_from_db(creds):
    """Try reading the active_plugins option from the DB via `mysql`.

    That option value is serialized PHP, e.g. a:1:{i:0;s:19:"akismet/akismet.php";}
    — only the ".../*.php" strings inside it are taken. When mysql is missing
    / the query fails, return None (the caller uses the directory-list fallback).
    Do NOT raise here: the directory list is enough.
    """
    mysql = shutil.which("mysql")
    if mysql is None:
        return None
    query = ("SELECT option_value FROM wp_options "
             "WHERE option_name='active_plugins' LIMIT 1")
    try:
        proc = subprocess.run(
            _db_base_args(creds, mysql) + ["--batch", "--skip-column-names",
                                           "-e", query, creds["name"]],
            capture_output=True, text=True, timeout=30,
            env=_db_env(creds["password"]))
    except Exception:
        return None
    if proc.returncode != 0 or not proc.stdout.strip():
        return None
    # Take all "slug/file.php" strings from the serialized string.
    found = re.findall(r'"([A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+\.php)"',
                       proc.stdout)
    return sorted(set(found)) if found else None


# ---------------------------------------------------------------------------
# snapshot()
# ---------------------------------------------------------------------------

def snapshot(lab_url, wp_dir, out_dir):
    """Create a lab snapshot in out_dir. Return a summary + manifest dict.

    Steps: (a) dump the DB via mysqldump, (b) tar wp-content/uploads,
    (c) record active plugins, (d) write manifest.json.

    Raise RuntimeError when mysqldump is not on PATH (not a fake
    dump), FileNotFoundError/ValueError when wp_dir/wp-config is invalid.
    """
    lab_url = _require_local(lab_url)
    if not os.path.isdir(wp_dir):
        raise FileNotFoundError("wp_dir does not exist: %s" % wp_dir)
    mysqldump = shutil.which("mysqldump")
    if mysqldump is None:
        raise RuntimeError(
            "mysqldump not found on PATH — snapshot cancelled. "
            "Install the MariaDB client (mysqldump) on the lab machine first, "
            "then retry. A snapshot is NEVER created half-done without a DB dump.")
    creds = parse_wp_config(wp_dir)
    os.makedirs(out_dir, exist_ok=True)

    # (a) Dump database — stdout streamed straight into db.sql.
    db_path = os.path.join(out_dir, "db.sql")
    with open(db_path, "w", encoding="utf-8") as dump_file:
        proc = subprocess.run(
            _db_base_args(creds, mysqldump)
            + ["--single-transaction", "--quick", creds["name"]],
            stdout=dump_file, stderr=subprocess.PIPE, text=True, timeout=600,
            env=_db_env(creds["password"]))
    if proc.returncode != 0:
        # Dump failed — delete the half-finished file so it is not mistaken for valid.
        try:
            os.remove(db_path)
        except OSError:
            pass
        raise RuntimeError(
            "mysqldump failed (exit %d) for database %r: %s"
            % (proc.returncode, creds["name"], proc.stderr.strip()))

    # (b) Uploads archive — only when that directory exists.
    uploads_dir = os.path.join(wp_dir, "wp-content", "uploads")
    uploads_tar = None
    uploads_count = 0
    if os.path.isdir(uploads_dir):
        uploads_tar = os.path.join(out_dir, "uploads.tar.gz")
        with tarfile.open(uploads_tar, "w:gz") as tar:
            for root, _dirs, files in os.walk(uploads_dir):
                for name in files:
                    full = os.path.join(root, name)
                    # arcname "uploads/..." so restore extracts it
                    # into wp-content/ (see restore()).
                    arc = os.path.join(
                        "uploads", os.path.relpath(full, uploads_dir))
                    tar.add(full, arcname=arc)
                    uploads_count += 1

    # (c) Active plugins — from the DB when possible, directory-list fallback.
    active_from_db = _active_plugins_from_db(creds)
    if active_from_db is not None:
        active_plugins = active_from_db
        active_source = "db:wp_options.active_plugins"
    else:
        active_plugins = _plugin_dirs(wp_dir)
        active_source = "directories:wp-content/plugins (DB cannot be read)"

    # (d) Manifest.
    manifest = {
        "created_at": datetime.datetime.now(
            datetime.timezone.utc).isoformat(),
        "lab_url": lab_url,
        "wp_version": _wp_version(wp_dir, lab_url),
        "db_name": creds["name"],
        "db_dump": "db.sql",
        "uploads_tar": "uploads.tar.gz" if uploads_tar else None,
        "uploads_files": uploads_count,
        "active_plugins": active_plugins,
        "active_plugins_source": active_source,
        "files": ["db.sql", "manifest.json"]
                 + (["uploads.tar.gz"] if uploads_tar else []),
    }
    with open(os.path.join(out_dir, "manifest.json"), "w",
              encoding="utf-8") as handle:
        json.dump(manifest, handle, indent=2, ensure_ascii=False)
    result = dict(manifest)
    result["snapshot_dir"] = os.path.abspath(out_dir)
    return result


# ---------------------------------------------------------------------------
# restore()
# ---------------------------------------------------------------------------

def _safe_extract(tar_path, dest_dir):
    """Extract a tar.gz safely: refuse absolute members / ".." traversal.

    Return the number of files extracted.
    """
    count = 0
    with tarfile.open(tar_path, "r:gz") as tar:
        for member in tar.getmembers():
            target = os.path.abspath(os.path.join(dest_dir, member.name))
            if not target.startswith(os.path.abspath(dest_dir) + os.sep):
                raise ValueError(
                    "unsafe tar member (outside dest): %r" % member.name)
            if member.isfile():
                count += 1
        tar.extractall(dest_dir)
    return count


def restore(lab_url, snapshot_dir, wp_dir):
    """Restore the lab from a snapshot. Return {restored, verified_http}.

    Steps: import db.sql via `mysql`, extract uploads.tar.gz (when present),
    then verify GET lab_url. Raise RuntimeError when mysql is missing
    or the import fails — do not claim restored when the import fails.
    """
    lab_url = _require_local(lab_url)
    if not os.path.isdir(snapshot_dir):
        raise FileNotFoundError("snapshot_dir does not exist: %s" % snapshot_dir)
    if not os.path.isdir(wp_dir):
        raise FileNotFoundError("wp_dir does not exist: %s" % wp_dir)
    manifest_path = os.path.join(snapshot_dir, "manifest.json")
    if not os.path.isfile(manifest_path):
        raise FileNotFoundError(
            "manifest.json not found in %s — not a wp-audit snapshot "
            "directory?" % snapshot_dir)
    with open(manifest_path, "r", encoding="utf-8") as handle:
        manifest = json.load(handle)
    mysql = shutil.which("mysql")
    if mysql is None:
        raise RuntimeError(
            "mysql client not found on PATH — restore cancelled. "
            "Install the MariaDB client first, then retry.")
    creds = parse_wp_config(wp_dir)
    db_path = os.path.join(snapshot_dir, manifest.get("db_dump", "db.sql"))
    if not os.path.isfile(db_path):
        raise FileNotFoundError("DB dump not found: %s" % db_path)

    # Import the dump — stdin from the file, password via MYSQL_PWD.
    with open(db_path, "r", encoding="utf-8") as dump_file:
        proc = subprocess.run(
            _db_base_args(creds, mysql) + [creds["name"]],
            stdin=dump_file, capture_output=True, text=True, timeout=600,
            env=_db_env(creds["password"]))
    if proc.returncode != 0:
        raise RuntimeError(
            "mysql import failed (exit %d) for database %r: %s"
            % (proc.returncode, creds["name"], proc.stderr.strip()))

    # Extract uploads (when the snapshot saved them).
    extracted = 0
    uploads_tar = manifest.get("uploads_tar")
    if uploads_tar:
        tar_path = os.path.join(snapshot_dir, uploads_tar)
        if os.path.isfile(tar_path):
            extracted = _safe_extract(
                tar_path, os.path.join(wp_dir, "wp-content"))

    # Verify: the lab must answer HTTP 200 on the front page.
    verified_http = 0
    if http_get is not None:
        verified_http, _body = http_get(lab_url, timeout=10)
    return {"restored": True, "verified_http": verified_http,
            "uploads_extracted": extracted,
            "snapshot_created_at": manifest.get("created_at"),
            "wp_version": manifest.get("wp_version")}


# ---------------------------------------------------------------------------
# CLI commands: `wp-audit lab snapshot` / `wp-audit lab restore`
# ---------------------------------------------------------------------------

def cmd_snapshot(args):
    """Handler `lab snapshot`. args: lab_url, wp_dir, out_dir. Return exit code."""
    try:
        result = snapshot(args.lab_url, args.wp_dir, args.out_dir)
    except Exception as exc:
        print("lab snapshot FAILED: %s" % exc)
        return 1
    print("Lab snapshot %s saved in %s" % (
        result["lab_url"], result["snapshot_dir"]))
    print("  database : %s (db %s)" % (result["db_dump"], result["db_name"]))
    print("  uploads  : %s (%d file)" % (
        result["uploads_tar"] or "none", result["uploads_files"]))
    print("  wp_version: %s" % (result["wp_version"] or "unknown"))
    print("  active plugins (%s): %s" % (
        result["active_plugins_source"], ", ".join(result["active_plugins"])
        or "(none)"))
    return 0


def cmd_restore(args):
    """Handler `lab restore`. args: lab_url, snapshot_dir, wp_dir. Return exit code."""
    try:
        result = restore(args.lab_url, args.snapshot_dir, args.wp_dir)
    except Exception as exc:
        print("lab restore FAILED: %s" % exc)
        return 1
    print("Restore done: restored=%s, lab HTTP check=%s"
          % (result["restored"], result["verified_http"]))
    if result["verified_http"] != 200:
        print("WARNING: lab does not answer HTTP 200 after restore — "
              "check lab-up.sh / PHP log before continuing the audit.")
        return 1
    return 0


# Argparse wiring snippet for cli.py (owner: fetch/cli subagent).
# Paste into build_lab_parser(): add "snapshot"/"restore" to the
# choices "up"/"status", plus the --wp-dir / --out / --snapshot-dir args;
# and into main(): dispatch to cmd_snapshot / cmd_restore from this module.
# This module does NOT edit cli.py itself (one owner per file).
WIRING_SNIPPET = '''
# --- in build_lab_parser() (cli.py) ---------------------------------------
# parser.add_argument("action",
#                     choices=["up", "status", "snapshot", "restore"],
#                     help="up = start the lab, status = check the lab, "
#                          "snapshot = save lab state, "
#                          "restore = restore lab state")
# parser.add_argument("--wp-dir", default=None,
#                     help="WordPress lab root (where wp-config.php lives)")
# parser.add_argument("--out", default=None,  # already exists in build_parser
#                     help="snapshot directory (default snapshots/<date>/)")
# parser.add_argument("--snapshot-dir", default=None,
#                     help="snapshot directory for the restore command")
#
# --- in main(), inside the `if command == "lab":` block -------------------------
# from . import snapshot as snapshot_mod
# if opts.action == "snapshot":
#     if not opts.wp_dir:
#         parser.error("lab snapshot needs --wp-dir <WordPress lab root>")
#     out = opts.out or os.path.join(
#         "snapshots", datetime.datetime.now().strftime("%Y%m%d-%H%M%S"))
#     return snapshot_mod.cmd_snapshot(argparse.Namespace(
#         lab_url=opts.lab_url, wp_dir=opts.wp_dir, out_dir=out))
# if opts.action == "restore":
#     if not opts.wp_dir or not opts.snapshot_dir:
#         parser.error("lab restore needs --wp-dir and --snapshot-dir")
#     return snapshot_mod.cmd_restore(argparse.Namespace(
#         lab_url=opts.lab_url, snapshot_dir=opts.snapshot_dir,
#         wp_dir=opts.wp_dir))
'''


if __name__ == "__main__":
    import sys
    import argparse as _argparse
    _parser = _argparse.ArgumentParser(
        description="Snapshot/restore the local WordPress lab (lab-only).")
    _parser.add_argument("action", choices=["snapshot", "restore"])
    _parser.add_argument("--lab-url", default="http://127.0.0.1:8080")
    _parser.add_argument("--wp-dir", required=True)
    _parser.add_argument("--out", dest="out_dir", default=None)
    _parser.add_argument("--snapshot-dir", default=None)
    _args = _parser.parse_args(sys.argv[1:])
    if _args.action == "snapshot":
        _args.out_dir = _args.out_dir or os.path.join(
            "snapshots", datetime.datetime.now().strftime("%Y%m%d-%H%M%S"))
        sys.exit(cmd_snapshot(_args))
    sys.exit(cmd_restore(_args))
