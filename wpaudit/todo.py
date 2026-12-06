"""todo.py — TODO queue / weak-candidate retest reminders (v1.1 STUB).

STATUS: v1.1 — NOT IMPLEMENTED YET. cmd_todo() prints that message
and returns exit code 2. Nothing in this module is wired into any
audit path; do not treat its output as a real queue.

FULL DESIGN (to implement in v1.1):

Goal
----
Weak candidates (W1–W5 style: static-only, below the strict gate, or
blocked in the lab) should not be forgotten. When a watched plugin
releases a new version — or when a retest date arrives — the user gets a
reminder to re-test the candidate against the new version.

Data
----
- Source of candidates: each audit's static.json / verdict.json
  "weak_candidates" list (id, title, cvss_score, reason) plus the
  ledger entries marked "revisit".
- Store: audits/todo.json — a JSON list of
  {"slug", "version_audited", "candidate_id", "title", "cvss",
   "added_on", "retest_on", "status": "open|done|dropped",
   "note": ""}.
- "retest_on" defaults: weak candidate -> +30 days; ledger revisit
  -> the date written in the ledger entry; a watched plugin's new
  release -> the release date itself (from the watchlist check).

Commands (planned)
------------------
- `wp-audit todo add <slug> <candidate-id> [--retest-on YYYY-MM-DD]`
  — add one candidate manually (normally added automatically at the
  end of an audit when weak candidates exist; that auto-add is part
  of the v1.1 audit flow, not of this stub).
- `wp-audit todo list [--due]` — list open items, soonest retest
  first; --due shows only items whose retest date has arrived.
- `wp-audit todo done <slug> <candidate-id>` — mark re-tested
  (prompts for the outcome: confirmed -> goes to the normal finding
  flow; still weak -> new retest date; dead -> dropped).
- `wp-audit todo drop <slug> <candidate-id>` — drop with a reason.

Reminders
---------
- Hook into the watchlist check (wpaudit/watchlist.py): when a
  watched plugin releases a new version, any open todo item for that
  slug is flagged "new version available — retest now" and included
  in the digest (wpaudit/digest.py daily summary).
- Telegram reminder (wpaudit/telegram.py, primary notifier): one
  message per due item, same lifecycle as other notifications
  (test/non-finding notices auto-disappear; a confirmed retest
  finding is permanent). System notification is best-effort fallback
  only.
- Never auto-submit or auto-disclose from a reminder — the reminder
  only says "retest this"; the user decides what happens next.

Why a stub in v1
----------------
The queue needs the watchlist + digest + telegram pieces to be
useful as reminders, and the audit flow needs a decision on whether
weak candidates auto-enter the queue. Those decisions belong to v1.1,
so v1 ships the design and the honest "not implemented yet" message
instead of a half-working queue.
"""

__all__ = ["cmd_todo", "build_todo_parser"]


def build_todo_parser():
    """Argparse parser for `wp-audit todo ...` (stub — parses, then refuses)."""
    import argparse
    parser = argparse.ArgumentParser(prog="wp-audit todo")
    sub = parser.add_subparsers(dest="todo_action")
    add = sub.add_parser("add", help="(v1.1) add a retest reminder")
    add.add_argument("slug")
    add.add_argument("candidate_id")
    add.add_argument("--retest-on", default=None)
    listing = sub.add_parser("list", help="(v1.1) list retest reminders")
    listing.add_argument("--due", action="store_true")
    done = sub.add_parser("done", help="(v1.1) mark a reminder re-tested")
    done.add_argument("slug")
    done.add_argument("candidate_id")
    drop = sub.add_parser("drop", help="(v1.1) drop a reminder")
    drop.add_argument("slug")
    drop.add_argument("candidate_id")
    return parser


def cmd_todo(args):
    """Handler CLI `wp-audit todo` (STUB — always returns 2)."""
    print("todo: v1.1 — not implemented yet.")
    print("  Design: auto-add W1-W5 style weak candidates with retest")
    print("  dates from the watchlist; Telegram reminder when a watched")
    print("  plugin releases a new version (hook into watchlist check +")
    print("  digest). See the module docstring of wpaudit/todo.py.")
    return 2


# ---------------------------------------------------------------------------
# cli.py wiring snippet — todo command (for the coordinator, v1.1):
#
#   def _cmd_todo(rest, cfg):
#       try:
#           from . import todo as todo_mod
#       except ImportError:
#           print("todo: todo module not available yet.")
#           return 2
#       parser = todo_mod.build_todo_parser()
#       return todo_mod.cmd_todo(parser.parse_args(rest))
#
# And in _COMMAND_HANDLERS add:  "todo": _cmd_todo,
# ---------------------------------------------------------------------------


if __name__ == "__main__":
    raise SystemExit(cmd_todo(build_todo_parser().parse_args()))
