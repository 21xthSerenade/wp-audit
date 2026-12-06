"""events.py — JSON Lines event log (spec #9, P1, real in v1).

Every important action appends ONE JSON line to
`audits/events.jsonl`:

    {"ts": "<iso8601 utc>", "action": "audit", "slug": "...", ...}

Rules (hard):
  - Logging must NEVER break an audit: every function here wraps
    everything in try/except and never raises. A failed write is
    silently dropped (best effort).
  - One line per event, valid JSON, UTF-8, no pretty printing.
  - The audits directory is created when needed.

Helpers:
  - log_event(action, **fields) -> bool
  - log_command(cmd, exit_code) -> bool  (action "command")

cli.py wiring: call log_command() in main() around the dispatch so
every dispatched command + its exit code is recorded (see the
snippet in the module docstring below — cli.py is owned by the
coordinator, this module only provides the functions).

Python 3.8+ stdlib only. Comments in simple English.
"""

import datetime
import json
import os

__all__ = ["log_event", "log_command", "events_path", "read_events"]

# Default event log location (relative to the working directory,
# same place the audits live).
DEFAULT_EVENTS_PATH = os.path.join("audits", "events.jsonl")


def events_path(path=None):
    """Resolve the event log path (explicit path wins, else default)."""
    return path or DEFAULT_EVENTS_PATH


def _utc_now_iso():
    """Current UTC time as ISO-8601 string."""
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def log_event(action, events_path=None, **fields):
    """Append one JSON line event. Never raises; returns True/False.

    - action: short verb, e.g. "audit", "hunt", "queue", "command".
    - fields: any extra JSON-serialisable key/values.
    - events_path: override the log file (default audits/events.jsonl).
    Non-serialisable field values are converted with str().
    """
    try:
        event = {"ts": _utc_now_iso(), "action": str(action)}
        for key, value in fields.items():
            try:
                json.dumps(value)
                event[str(key)] = value
            except (TypeError, ValueError):
                event[str(key)] = str(value)
        path = events_path or DEFAULT_EVENTS_PATH
        parent = os.path.dirname(os.path.abspath(path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        line = json.dumps(event, ensure_ascii=False)
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(line + "\n")
        return True
    except Exception:
        # Logging must never break an audit — drop the event silently.
        return False


def log_command(cmd, exit_code, events_path=None):
    """Log one dispatched CLI command + its exit code.

    cmd: the command name as typed, e.g. "audit" or "hunt".
    Returns True when the line was written, False otherwise.
    Never raises.
    """
    try:
        return log_event("command", events_path=events_path,
                         command=str(cmd),
                         exit_code=int(exit_code))
    except Exception:
        return False


def read_events(path=None, limit=None):
    """Read back events (newest last). Broken lines are skipped.

    Returns a list of dicts. `limit` keeps only the last N events.
    Never raises — returns [] on any error.
    """
    path = path or DEFAULT_EVENTS_PATH
    events = []
    try:
        with open(path, "r", encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    event = json.loads(line)
                except ValueError:
                    continue
                if isinstance(event, dict):
                    events.append(event)
    except OSError:
        return []
    if limit is not None:
        try:
            limit = int(limit)
        except (TypeError, ValueError):
            limit = None
        if limit is not None and limit >= 0:
            events = events[-limit:] if limit else []
    return events


# ---------------------------------------------------------------------------
# cli.py main()-wrapper snippet (for the coordinator — DO NOT paste this
# module's code into cli.py, only the snippet below):
#
#   def main(argv=None):
#       ...
#       cmd, rest = _split_command(argv)
#       ...
#       try:
#           if cmd is None or cmd == "audit":
#               code = _cmd_audit(rest, cfg)
#           else:
#               handler = _COMMAND_HANDLERS.get(cmd)
#               if handler is None:
#                   print("Perintah tidak dikenal: %s" % cmd)
#                   print("Jalankan `wp-audit --help` untuk daftar perintah.")
#                   code = 2
#               else:
#                   code = handler(rest, cfg)
#       except ValueError as exc:
#           print("Error: %s" % exc)
#           code = 1
#       except KeyboardInterrupt:
#           print("\nDibatalkan oleh pengguna.")
#           code = 130
#       # NEW (spec #9): log every dispatched command + exit code.
#       # Never let logging change the exit code.
#       try:
#           from . import events as _events_mod
#           _events_mod.log_command(cmd or "audit", code)
#       except Exception:
#           pass
#       return code
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    # Quick manual check: python3 -m wpaudit.events
    # Writes one test event, then prints the last 3 events.
    log_event("selftest", note="python3 -m wpaudit.events")
    for event in read_events(limit=3):
        print(json.dumps(event, ensure_ascii=False))
