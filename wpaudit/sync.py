"""sync.py — multi-device sync (v1.1 STUB).

STATUS: v1.1 — NOT IMPLEMENTED YET. cmd_sync() prints that message
and returns exit code 2. Nothing in this module reads or writes any
state; do not treat it as a working sync.

FULL DESIGN (to implement in v1.1):

Goal
----
The user audits on a lab machine and coordinates on another machine.
Both sides keep hunt state, audit indexes, credits and notes. Sync
moves that state between devices without ever overwriting newer work
with older work.

What is synced (export set)
---------------------------
The SAME set as `wp-audit backup` (wpaudit/maintenance.py), MINUS
the audit dirs themselves (they are large and already live where the
audit ran):
- hunt/state.json (per-category shortlist state),
- audits index (the list of audit dirs + their verdicts — small JSON,
  rebuilt from audits/*/audit.json when missing),
- audits/credits.json (changelog credits),
- named audit sessions + notes (wpaudit/sessions.py state),
- config (~/.config/wp-audit/config.yaml — only non-secret settings;
  Telegram bot token / chat ID are NEVER exported).

What is NOT synced: audit dirs (fetch/static/dynamic/verdict/report),
results-<slug>/ folders, the evidence vault, downloaded zips, lab
data, secrets of any kind.

Format
------
One tarball (.tar.gz): wp-audit-sync-YYYYMMDD-HHMMSS.tar.gz with a
manifest.json at the top: {"exported_at", "device", "wp_audit_version",
"files": [{"path", "sha256", "mtime"}]}. The manifest is what makes
import safe: every file carries its mtime + hash.

Import rule — merge, never overwrite newer state
-------------------------------------------------
For each file in the tarball:
- missing locally -> copy in.
- present locally with an OLDER mtime than the exported copy -> copy
  in (the export is newer).
- present locally with a NEWER mtime -> keep the local copy, report
  it as "kept (local is newer)".
- same mtime but different hash -> conflict: keep BOTH (local file
  stays, imported file lands as <name>.imported-<timestamp>) and
  report it; the user resolves it by hand. Never silently pick a winner.
State JSON files (hunt/state.json, todo.json) merge per RECORD, not
per file: a record is keyed by slug (+ candidate id); the newer
record wins per key, and the merge result is written back.

Commands (planned)
------------------
- `wp-audit sync export <file>` — write the tarball + print manifest.
- `wp-audit sync import <file>` — merge per the rules above, print a
  per-file report (copied / kept / conflict), exit 1 when any
  conflict needs manual resolution.
- Transport is manual in v1.1 (copy the tarball via Telegram / USB /
  scp); no auto-sync daemon, no cloud account, no credentials.

Safety
------
- Import validates the tarball first (manifest hashes must match;
  paths must stay inside the wp-audit tree — no absolute paths, no
  ".." escapes).
- Never import a tarball that contains a secrets/config file with a
  token in it — export refuses to include those files in the first
  place, and import refuses them if present.
"""

__all__ = ["cmd_sync", "build_sync_parser"]


def build_sync_parser():
    """Argparse parser for `wp-audit sync ...` (stub — parses, then refuses)."""
    import argparse
    parser = argparse.ArgumentParser(prog="wp-audit sync")
    sub = parser.add_subparsers(dest="sync_action")
    export = sub.add_parser("export", help="(v1.1) export state tarball")
    export.add_argument("file")
    imp = sub.add_parser("import", help="(v1.1) import state tarball")
    imp.add_argument("file")
    return parser


def cmd_sync(args):
    """Handler CLI `wp-audit sync` (STUB — always returns 2).

    Multi-device sync genuinely needs a server to merge state
    between devices, and no such server exists — so this stays an
    honest stub. Use `wp-audit backup` to move state manually.
    """
    print("sync: v1.1 — not implemented yet.")
    print("  Multi-device sync needs a server to merge state between")
    print("  devices, and no sync server exists — sync is not")
    print("  implemented. Use `wp-audit backup` to move state")
    print("  manually. Design: export = tarball of hunt/state.json +")
    print("  audits index + credits + notes (same set as backup,")
    print("  minus audit dirs); import = merge, never overwrite newer")
    print("  state (per-record merge for state JSON, conflicts kept")
    print("  as *.imported-*). See the module docstring of")
    print("  wpaudit/sync.py.")
    return 2


# ---------------------------------------------------------------------------
# cli.py wiring snippet — sync command (for the coordinator, v1.1):
#
#   def _cmd_sync(rest, cfg):
#       try:
#           from . import sync as sync_mod
#       except ImportError:
#           print("sync: sync module not available yet.")
#           return 2
#       parser = sync_mod.build_sync_parser()
#       return sync_mod.cmd_sync(parser.parse_args(rest))
#
# And in _COMMAND_HANDLERS add:  "sync": _cmd_sync,
# ---------------------------------------------------------------------------


if __name__ == "__main__":
    raise SystemExit(cmd_sync(build_sync_parser().parse_args()))
