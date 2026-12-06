"""results_db.py — SQLite result database for mass probes (spec #10).

Thousands of probe results need a queryable home: runs + entries,
with DEDUP — an identical (kind, ref_id, target, payload_hash,
result) collapses into one row and increments a `count` column
instead of storing the same row a thousand times.

sqlite3 stdlib only. Unit tests use :memory: databases. All comments
in simple English. Python 3.8+ stdlib only.
"""

import hashlib
import os
import sqlite3
from datetime import datetime, timezone

# Default database path (relative to the audit workspace root).
DEFAULT_DB = os.path.join("audits", "results.db")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    slug       TEXT NOT NULL,
    version    TEXT NOT NULL DEFAULT '',
    started_at TEXT NOT NULL,
    kind       TEXT NOT NULL DEFAULT 'audit'
);
CREATE TABLE IF NOT EXISTS entries (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id       INTEGER NOT NULL REFERENCES runs(id),
    kind         TEXT NOT NULL,
    ref_id       TEXT NOT NULL DEFAULT '',
    target       TEXT NOT NULL DEFAULT '',
    payload_hash TEXT NOT NULL DEFAULT '',
    payload      TEXT NOT NULL DEFAULT '',
    result       TEXT NOT NULL DEFAULT '',
    status       INTEGER,
    interesting  INTEGER NOT NULL DEFAULT 0,
    count        INTEGER NOT NULL DEFAULT 1,
    ts           TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_entries_dedup
    ON entries(kind, ref_id, target, payload_hash, result);
CREATE INDEX IF NOT EXISTS idx_entries_interesting
    ON entries(run_id, interesting);
"""


def _connect(db):
    """Accept a path (str), a sqlite3 connection, or None (default DB).
    Returns (connection, close_when_done)."""
    if isinstance(db, sqlite3.Connection):
        return db, False
    if db is None:
        db = DEFAULT_DB
    directory = os.path.dirname(os.path.abspath(str(db)))
    os.makedirs(directory, exist_ok=True)
    conn = sqlite3.connect(str(db))
    conn.row_factory = sqlite3.Row
    return conn, True


def init_db(path=None):
    """Create (or open) the database and ensure the schema exists.
    Returns the connection (caller closes it)."""
    if path is None:
        path = DEFAULT_DB
    conn, _close = _connect(path)
    conn.executescript(_SCHEMA)
    conn.commit()
    return conn


def create_run(db, slug, version="", kind="audit"):
    """Insert a run row. Returns the run id (int)."""
    conn, close = _connect(db)
    try:
        cursor = conn.execute(
            "INSERT INTO runs (slug, version, started_at, kind) "
            "VALUES (?, ?, ?, ?)",
            (slug, version,
             datetime.now(timezone.utc).isoformat(), kind))
        conn.commit()
        return cursor.lastrowid
    finally:
        if close:
            conn.close()


def payload_hash_of(payload):
    """SHA-256 hex of a payload string (the dedup key)."""
    return hashlib.sha256(str(payload or "").encode("utf-8",
                                                   "replace")).hexdigest()


def record(db, run_id, kind, ref_id, target, payload, result,
           status=None, interesting=False):
    """Record one tactic/probe/exploit result.

    DEDUP: an identical (kind, ref_id, target, payload_hash, result)
    row is NOT inserted twice — its `count` is incremented and the
    existing row id is returned. Returns the row id (int).
    """
    payload = str(payload or "")
    digest = payload_hash_of(payload)
    result = str(result or "")
    conn, close = _connect(db)
    try:
        conn.executescript(_SCHEMA)
        cursor = conn.execute(
            "SELECT id, count FROM entries WHERE kind = ? AND ref_id = ? "
            "AND target = ? AND payload_hash = ? AND result = ?",
            (kind, ref_id, target, digest, result))
        row = cursor.fetchone()
        now = datetime.now(timezone.utc).isoformat()
        if row is not None:
            conn.execute("UPDATE entries SET count = count + 1, ts = ? "
                         "WHERE id = ?", (now, row["id"]))
            conn.commit()
            return row["id"]
        cursor = conn.execute(
            "INSERT INTO entries (run_id, kind, ref_id, target, "
            "payload_hash, payload, result, status, interesting, count, ts) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)",
            (run_id, kind, ref_id, target, digest, payload, result,
             status, 1 if interesting else 0, now))
        conn.commit()
        return cursor.lastrowid
    finally:
        if close:
            conn.close()


def query_interesting(db, run_id=None, slug=None):
    """Interesting rows (interesting=1), newest first.

    Filter by run_id and/or by slug (joins the runs table). Returns a
    list of dicts (payload included, count included).
    """
    conn, close = _connect(db)
    try:
        conn.executescript(_SCHEMA)
        sql = ("SELECT e.*, r.slug AS slug FROM entries e "
               "LEFT JOIN runs r ON r.id = e.run_id "
               "WHERE e.interesting = 1")
        params = []
        if run_id is not None:
            sql += " AND e.run_id = ?"
            params.append(run_id)
        if slug:
            sql += " AND r.slug = ?"
            params.append(slug)
        sql += " ORDER BY e.ts DESC, e.id DESC"
        rows = conn.execute(sql, params).fetchall()
        return [dict(row) for row in rows]
    finally:
        if close:
            conn.close()


def query_all(db, run_id=None, slug=None, limit=100):
    """All rows (any interesting flag), newest first, capped by limit."""
    conn, close = _connect(db)
    try:
        conn.executescript(_SCHEMA)
        sql = ("SELECT e.*, r.slug AS slug FROM entries e "
               "LEFT JOIN runs r ON r.id = e.run_id WHERE 1 = 1")
        params = []
        if run_id is not None:
            sql += " AND e.run_id = ?"
            params.append(run_id)
        if slug:
            sql += " AND r.slug = ?"
            params.append(slug)
        sql += " ORDER BY e.ts DESC, e.id DESC LIMIT ?"
        params.append(int(limit))
        rows = conn.execute(sql, params).fetchall()
        return [dict(row) for row in rows]
    finally:
        if close:
            conn.close()


def cmd_results(args):
    """Handler for `wp-audit results [--show interesting|all]
    [--slug X] [--db PATH]` (default DB: audits/results.db).

    Prints one line per row and returns an exit code (0 = ok,
    1 = database missing/empty). The coordinator wires this into
    cli.py; calling it directly works too.
    """
    db_path = getattr(args, "db", None) or DEFAULT_DB
    show = getattr(args, "show", None) or "interesting"
    slug = getattr(args, "slug", None)
    run_id = getattr(args, "run_id", None)
    limit = getattr(args, "limit", None) or 100
    if not os.path.exists(str(db_path)):
        print("no results database found at %s" % db_path)
        print("run an audit with mass probes first — results land in "
              "audits/results.db")
        return 1
    if show == "all":
        rows = query_all(db_path, run_id=run_id, slug=slug, limit=limit)
    elif show == "interesting":
        rows = query_interesting(db_path, run_id=run_id, slug=slug)
        rows = rows[:limit]
    else:
        print("unknown --show value %r (use interesting|all)" % (show,))
        return 2
    if not rows:
        print("no %s results%s." % (
            show, (" for slug %s" % slug) if slug else ""))
        return 0
    print("%d %s result(s)%s:" % (
        len(rows), show, (" for slug %s" % slug) if slug else ""))
    for row in rows:
        print("  #%d run=%s [%s] %s target=%s status=%s count=%d %s" % (
            row["id"], row.get("run_id"), row["kind"], row["ref_id"],
            row["target"], row["status"], row["count"], row["result"]))
    return 0


if __name__ == "__main__":
    conn = init_db(":memory:")
    run_id = create_run(conn, "demo-plugin", "1.0")
    record(conn, run_id, "probe", "P1", "/wp-json/x", "a=1",
           "closed", status=403, interesting=False)
    record(conn, run_id, "probe", "P1", "/wp-json/x", "a=1",
           "closed", status=403, interesting=False)
    print("interesting rows:", len(query_interesting(conn)))
    print("all rows:", len(query_all(conn)))
    conn.close()
