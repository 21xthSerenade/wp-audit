"""wp-audit — audit sessions + notes (spec #11, P0).

Sessions group several targets plus personal notes into one named,
resumable unit of work — an audit run that spans days no longer
lives only in the operator's head. A session is:

    {name, created, targets: [slugs], notes: [{slug, ts, text}],
     status: "active" | "done"}

Storage (one JSON file, atomic writes, never raises on IO errors):
  - sessions: hunt/sessions.json  (chosen over audits/sessions.json
    because hunt/ already holds cross-audit state: hunt/state.json)
  - global notes (no active session): audits/notes.json
    {notes: [{slug, ts, text}]}

Notes attach to a target slug. add_note() stores the note in the
session named by the caller, else in the most recently created
active session, else in the global notes file.

NOTE: wpaudit/sessions.py already exists (per-role lab cookie jars)
— this module is audit_sessions.py and does not touch it.
"""

import argparse
import datetime
import json
import os

__all__ = [
    "SESSIONS_FILENAME",
    "NOTES_FILENAME",
    "start_session",
    "list_sessions",
    "resume_session",
    "end_session",
    "add_note",
    "list_notes",
    "cmd_session",
    "cmd_note",
    "register_parser",
]

SESSIONS_FILENAME = "sessions.json"
NOTES_FILENAME = "notes.json"


def _repo_root():
    """Repo root (parent of the wpaudit/ package dir)."""
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _sessions_path(base_dir=None):
    """Path of the sessions state file: <base>/hunt/sessions.json."""
    root = base_dir or _repo_root()
    return os.path.join(root, "hunt", SESSIONS_FILENAME)


def _notes_path(base_dir=None):
    """Path of the global notes file: <base>/audits/notes.json."""
    root = base_dir or _repo_root()
    return os.path.join(root, "audits", NOTES_FILENAME)


def _now_iso():
    return datetime.datetime.now().isoformat(timespec="seconds")


def _load_json(path, default):
    """Load a JSON file; `default` when missing / corrupt / wrong type."""
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
        if isinstance(data, type(default)):
            return data
        return default
    except (OSError, ValueError):
        return default


def _save_json(path, data):
    """Save JSON atomically (tmp + replace). False on failure."""
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2, ensure_ascii=False)
            handle.write("\n")
        os.replace(tmp, path)
        return True
    except OSError:
        return False


def _load_sessions(base_dir=None):
    """Sessions file as a list; [] when missing/corrupt."""
    data = _load_json(_sessions_path(base_dir), [])
    if isinstance(data, dict):
        # Tolerate an older/alternate shape: {"sessions": [...]}.
        sessions = data.get("sessions")
        return sessions if isinstance(sessions, list) else []
    return data if isinstance(data, list) else []


def _save_sessions(sessions, base_dir=None):
    return _save_json(_sessions_path(base_dir), sessions)


def _find_session(sessions, name):
    for session in sessions:
        if isinstance(session, dict) and session.get("name") == name:
            return session
    return None


def start_session(name, targets=None, base_dir=None):
    """Start a session and persist it.

    Returns the new session dict. Raises ValueError on an empty name
    or a name that already exists (resume it instead). Raises
    OSError only when the state file cannot be written at all.
    """
    name = (name or "").strip()
    if not name:
        raise ValueError("session name is required")
    sessions = _load_sessions(base_dir)
    if _find_session(sessions, name) is not None:
        raise ValueError("session %r already exists — resume it "
                         "instead" % name)
    session = {
        "name": name,
        "created": _now_iso(),
        "targets": list(targets or []),
        "notes": [],
        "status": "active",
    }
    sessions.append(session)
    if not _save_sessions(sessions, base_dir):
        raise OSError("could not write %s" % _sessions_path(base_dir))
    return session


def list_sessions(base_dir=None):
    """All sessions, oldest first (each a dict, see module docstring)."""
    return _load_sessions(base_dir)


def resume_session(name, base_dir=None):
    """Return the session dict to continue (targets + notes).

    Raises ValueError when no session with that name exists. A
    "done" session is still returned — the caller can see its targets
    and notes, but should start a new session to continue working.
    """
    sessions = _load_sessions(base_dir)
    session = _find_session(sessions, name)
    if session is None:
        raise ValueError("no session named %r" % name)
    return session


def end_session(name, base_dir=None):
    """Mark a session done and persist it. Returns the session dict.

    Raises ValueError when no session with that name exists.
    """
    sessions = _load_sessions(base_dir)
    session = _find_session(sessions, name)
    if session is None:
        raise ValueError("no session named %r" % name)
    session["status"] = "done"
    session["ended"] = _now_iso()
    if not _save_sessions(sessions, base_dir):
        raise OSError("could not write %s" % _sessions_path(base_dir))
    return session


def _active_session(sessions):
    """Most recently created session with status "active", or None."""
    active = [s for s in sessions
              if isinstance(s, dict) and s.get("status") == "active"]
    if not active:
        return None
    return sorted(active, key=lambda s: s.get("created", ""))[-1]


def add_note(slug, text, session=None, base_dir=None):
    """Attach a note to a target slug. Returns the note dict.

    Storage, in order:
      1. the session named by `session` (ValueError when it does not
         exist),
      2. the most recently created active session, when one exists,
      3. the global notes file audits/notes.json.
    Raises ValueError on an empty slug or empty text.
    """
    slug = (slug or "").strip()
    text = (text or "").strip()
    if not slug:
        raise ValueError("a slug is required for a note")
    if not text:
        raise ValueError("note text is required")
    note = {"slug": slug, "ts": _now_iso(), "text": text}
    sessions = _load_sessions(base_dir)
    target = None
    if session:
        target = _find_session(sessions, session)
        if target is None:
            raise ValueError("no session named %r" % session)
    else:
        target = _active_session(sessions)
    if target is not None:
        target.setdefault("notes", []).append(note)
        if not _save_sessions(sessions, base_dir):
            raise OSError("could not write %s" % _sessions_path(base_dir))
        return note
    notes = _load_json(_notes_path(base_dir), {"notes": []})
    if not isinstance(notes, dict):
        notes = {"notes": []}
    notes.setdefault("notes", []).append(note)
    if not _save_json(_notes_path(base_dir), notes):
        raise OSError("could not write %s" % _notes_path(base_dir))
    return note


def list_notes(slug=None, base_dir=None):
    """All notes, oldest first; filtered by slug when given.

    Each note is {slug, ts, text, session} where session is the
    session name or None (global notes file).
    """
    out = []
    for session in _load_sessions(base_dir):
        if not isinstance(session, dict):
            continue
        for note in session.get("notes") or []:
            if not isinstance(note, dict):
                continue
            if slug and note.get("slug") != slug:
                continue
            entry = dict(note)
            entry["session"] = session.get("name")
            out.append(entry)
    global_notes = _load_json(_notes_path(base_dir), {"notes": []})
    if isinstance(global_notes, dict):
        for note in global_notes.get("notes") or []:
            if not isinstance(note, dict):
                continue
            if slug and note.get("slug") != slug:
                continue
            entry = dict(note)
            entry["session"] = None
            out.append(entry)
    out.sort(key=lambda n: n.get("ts", ""))
    return out


# ---------------------------------------------------------------------------
# CLI entries (coordinator wires them into cli.py — see register_parser)
# ---------------------------------------------------------------------------

def cmd_session(args):
    """CLI entry: wp-audit session start|list|resume|end.

    Returns an exit code (0 = ok, 2 = usage / not found).
    """
    action = getattr(args, "action", None)
    base_dir = getattr(args, "base_dir", None)
    if action == "list":
        sessions = list_sessions(base_dir)
        if not sessions:
            print("No sessions yet. Start one: "
                  "wp-audit session start <name> [targets...]")
            return 0
        for session in sessions:
            print("  %-20s %-6s %s  targets: %s" % (
                session.get("name"), session.get("status"),
                session.get("created", ""),
                ", ".join(session.get("targets") or ["-"])))
        return 0
    if action == "start":
        try:
            session = start_session(
                getattr(args, "name", None),
                getattr(args, "targets", None), base_dir)
        except (ValueError, OSError) as exc:
            print("session start: %s" % exc)
            return 2
        print("Session %r started (%d targets)."
              % (session["name"], len(session["targets"])))
        return 0
    if action == "resume":
        try:
            session = resume_session(getattr(args, "name", None), base_dir)
        except ValueError as exc:
            print("session resume: %s" % exc)
            return 2
        print("Session %r (%s, created %s):"
              % (session["name"], session.get("status"),
                 session.get("created", "")))
        print("  targets: %s"
              % (", ".join(session.get("targets") or ["-"])))
        for note in session.get("notes") or []:
            print("  note [%s] %s: %s"
                  % (note.get("ts"), note.get("slug"), note.get("text")))
        if session.get("status") == "done":
            print("  (this session is done — start a new one to "
                  "continue working)")
        return 0
    if action == "end":
        try:
            session = end_session(getattr(args, "name", None), base_dir)
        except (ValueError, OSError) as exc:
            print("session end: %s" % exc)
            return 2
        print("Session %r ended." % session["name"])
        return 0
    print("Usage: wp-audit session start <name> [targets...] | list | "
          "resume <name> | end <name>")
    return 2


def cmd_note(args):
    """CLI entry: wp-audit note <slug> "text" | wp-audit note --list.

    Returns an exit code (0 = ok, 2 = usage / not found).
    """
    base_dir = getattr(args, "base_dir", None)
    if getattr(args, "list", False):
        # --slug filters the list; the positional slug is the note target.
        slug_filter = (getattr(args, "list_slug", None)
                       or getattr(args, "slug", None))
        notes = list_notes(slug_filter, base_dir)
        if not notes:
            print("No notes recorded.")
            return 0
        for note in notes:
            where = ("session %s" % note["session"]
                     if note.get("session") else "global")
            print("  [%s] %s (%s): %s" % (
                note.get("ts"), note.get("slug"), where,
                note.get("text")))
        return 0
    try:
        note = add_note(getattr(args, "slug", None),
                        getattr(args, "text", None),
                        session=getattr(args, "session", None),
                        base_dir=base_dir)
    except (ValueError, OSError) as exc:
        print("note: %s" % exc)
        return 2
    print("Note saved for %s." % note["slug"])
    return 0


def register_parser(subparsers):
    """Register the `session` and `note` subcommands.

    Wiring snippet for wpaudit/cli.py (do NOT edit cli.py here):
        sub = parser.add_subparsers(dest="command")
        from .audit_sessions import register_parser as _reg_sessions
        _reg_sessions(sub)
        ...
        if opts.command == "session":
            return audit_sessions_mod.cmd_session(opts)
        if opts.command == "note":
            return audit_sessions_mod.cmd_note(opts)
    """
    session_parser = subparsers.add_parser(
        "session", help="group targets + notes into a resumable session")
    session_sub = session_parser.add_subparsers(dest="action")
    start = session_sub.add_parser("start", help="start a session")
    start.add_argument("name", help="session name")
    start.add_argument("targets", nargs="*", help="target slugs")
    session_sub.add_parser("list", help="list sessions")
    resume = session_sub.add_parser("resume", help="resume a session")
    resume.add_argument("name", help="session name")
    end = session_sub.add_parser("end", help="end a session")
    end.add_argument("name", help="session name")
    session_parser.set_defaults(func=cmd_session)

    note_parser = subparsers.add_parser(
        "note", help="attach a note to a target slug")
    note_parser.add_argument("slug", nargs="?",
                             help="target slug")
    note_parser.add_argument("text", nargs="?",
                             help="note text")
    note_parser.add_argument("--list", action="store_true",
                             help="list notes")
    note_parser.add_argument("--slug", dest="list_slug", default=None,
                             help="with --list: only notes for this slug")
    note_parser.add_argument("--session", default=None,
                             help="store the note in this session")
    note_parser.set_defaults(func=cmd_note)
    return session_parser


if __name__ == "__main__":
    # Manual use:
    #   python -m wpaudit.audit_sessions session list
    #   python -m wpaudit.audit_sessions note <slug> "text"
    _parser = argparse.ArgumentParser(description=__doc__)
    _sub = _parser.add_subparsers(dest="command")
    register_parser(_sub)
    _args = _parser.parse_args()
    if getattr(_args, "command", None) == "session":
        raise SystemExit(cmd_session(_args))
    if getattr(_args, "command", None) == "note":
        # --slug filters --list; the positional slug is the note target.
        if _args.list and _args.list_slug:
            _args.slug = _args.list_slug
        raise SystemExit(cmd_note(_args))
    _parser.print_help()
    raise SystemExit(2)
