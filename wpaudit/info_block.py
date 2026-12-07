"""wp-audit — live info block under the banner (spec #13).

All counts are computed LIVE from the data files at startup — NEVER
hardcoded.  The expensive counts are cached in the UI cache
(``~/.cache/wp-audit/ui-cache.json``, NOT in the repo), keyed by the
mtimes of the files they come from, so a count is only recomputed
when its source file actually changes.  That matters most for
``count_tactics("all")`` (pure combinatorics, ~2.4s): it must never
run on every menu redraw.

Count definitions (each is recomputed from its source in the
self-test and compared — this is what catches hardcoded counts):

* Version — ``wpaudit.__version__`` (the CLI's version constant).
* Total external tools — ``len(data["tools"])`` in ``data/tools.json``.
* Total probes — ``len(data["probes"])`` in ``data/probe_library.json``.
* Total exploits — ``wpaudit.exploits.count_exploits()`` (template x
  context x parameter combinations; pure, no args = total).
* Total payloads — DISTINCT payload strings in (a) every context
  payload list in ``wpaudit.exploits.CONTEXT_PAYLOADS`` (context ->
  bug class -> [payload, ...]), counted ONCE per distinct string even
  when the same string appears in several contexts, PLUS (b) every
  string in the ``"payloads"`` lists of ``data/canaries.json``
  entries.  This is NOT ``count_payloads()`` (that sums per-context
  lists, so a string shared by two contexts counts twice) and NOT
  the exploit count (templates x contexts x params).  Distinct
  strings = distinct test inputs the tool can send.
* Total tactics — ``wpaudit.mutations.count_tactics("all")`` (exact
  unique-tactic count, pure combinatorics; slow — cached).
* Total attack vectors — ``len(data["vectors"])`` in
  ``data/attack_matrix.json``.

Live lines (same caching rules for the counts; the lines themselves
are re-read on every menu open, so they are never stale):

* Lab status — ``wpaudit.lab.lab_status()``: WordPress / MariaDB /
  PHP each ``OK!`` (green) or ``Not installed`` (red) / ``Not
  running`` / ``Unknown`` (yellow).  ``lab_status`` may be passed as
  a dict or a no-arg callable so the headless doctor test can pass a
  fake (no network in tests).  The live result is also held in an
  in-memory TTL cache (120s) so menu redraws do not re-probe the lab.
* Audits run + findings by severity — ``wpaudit.stats.scoreboard()``
  (pure file reads; it already skips ``results-*`` dirs — those are
  finding folders, not audits).
* Settings snapshot — ``wpaudit.settings`` loaders (language,
  severity focus label, no-rate-limit toggle).
* Telegram status — ``wpaudit.telegram.telegram_available()``:
  ``Connected`` (green) when bot token + chat ID are configured,
  ``Not configured`` (yellow) otherwise.  "Connected" here means
  CREDENTIALS CONFIGURED — the live check is
  ``wp-audit telegram test``.  Menu startup must never make a
  network call, so no API call happens here.
* Current session — most recently created ``active`` session from
  ``wpaudit.audit_sessions.list_sessions()``; the line is omitted
  when there is no active session.

``render_info_block(width, ...)`` is PURE apart from the (cached)
count reads: format is SINGLE COLUMN ONLY, one item per line (spec
#15 — the two-column fallback from spec #14 is cancelled).  Every
line is ``"  "`` + key padded to the longest key + ``" : "`` +
value, so all ``:`` separators align vertically in exactly one
column; a long value is TRUNCATED with an ellipsis so the item
stays on exactly one line — it never wraps mid-value onto column 0
on a narrow terminal.  Every line fits within ``width``, and colours
are only added when ``color=True`` (the cached/plain form used by
tests never contains escape codes).
"""

import json
import os
import re
import time

from . import __version__
from .ui import (GREEN, RED, RESET, TEAL, YELLOW, format_kv_lines)

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_DIR = os.path.join(REPO_ROOT, "data")

AUTHOR = "21xthSerenade"
REPO_URL = "github.com/21xthSerenade/wp-audit"

CACHE_DIR = os.path.join(os.path.expanduser("~"), ".cache", "wp-audit")
CACHE_FILE = os.path.join(CACHE_DIR, "ui-cache.json")

# Files whose mtime decides whether the cached counts are still valid:
# the data files the counts come from, plus the modules that compute
# the exploit / tactic / payload counts and the version constant.
COUNT_SOURCE_FILES = [
    os.path.join(DATA_DIR, "tools.json"),
    os.path.join(DATA_DIR, "probe_library.json"),
    os.path.join(DATA_DIR, "canaries.json"),
    os.path.join(DATA_DIR, "attack_matrix.json"),
    os.path.join(REPO_ROOT, "wpaudit", "exploits.py"),
    os.path.join(REPO_ROOT, "wpaudit", "mutations.py"),
    os.path.join(REPO_ROOT, "wpaudit", "__init__.py"),
]

# Lab status is re-probed at most this often (in-memory only).
LAB_TTL_SECONDS = 120

_LAB_CACHE = {"at": 0.0, "status": None}


def cache_path():
    """Path of the UI cache file (outside the repo)."""
    return CACHE_FILE


def clear_ui_cache():
    """Delete the cached counts (best-effort); next render recomputes."""
    try:
        os.remove(CACHE_FILE)
        return True
    except OSError:
        return False


# ---------------------------------------------------------------------------
# Counting (live, from the source files)
# ---------------------------------------------------------------------------

def _read_json_list(path, key):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        items = data.get(key) if isinstance(data, dict) else None
        return list(items) if isinstance(items, list) else []
    except (OSError, ValueError):
        return []


def count_distinct_payloads():
    """Distinct payload strings: see the module docstring for the
    exact definition (CONTEXT_PAYLOADS union canaries.json)."""
    from . import exploits as exploits_mod
    payloads = set()
    table = getattr(exploits_mod, "CONTEXT_PAYLOADS", {}) or {}
    for _context, by_class in table.items():
        if not isinstance(by_class, dict):
            continue
        for _bug_class, items in by_class.items():
            for payload in items or []:
                if isinstance(payload, str):
                    payloads.add(payload)
    for entry in _read_json_list(
            os.path.join(DATA_DIR, "canaries.json"), "canaries"):
        if isinstance(entry, dict):
            for payload in entry.get("payloads") or []:
                if isinstance(payload, str):
                    payloads.add(payload)
        elif isinstance(entry, str):
            payloads.add(entry)
    return len(payloads)


def compute_counts():
    """Compute every count live from its source (no cache).

    This is the slow path: ``count_tactics("all")`` takes ~2.4s.
    Callers that render repeatedly should use ``get_cached_counts()``.
    """
    from . import exploits as exploits_mod
    from . import mutations as mutations_mod
    from . import probes as probes_mod
    # The plain probe library is generated from the snapshot on
    # first use and deleted by every refresh — unpack it first or
    # the probe count below reads as zero.
    probes_mod.ensure_library()
    return {
        "version": __version__,
        "tools": len(_read_json_list(
            os.path.join(DATA_DIR, "tools.json"), "tools")),
        "probes": len(_read_json_list(
            os.path.join(DATA_DIR, "probe_library.json"), "probes")),
        "exploits": exploits_mod.count_exploits(),
        "payloads": count_distinct_payloads(),
        "tactics": mutations_mod.count_tactics("all"),
        "vectors": len(_read_json_list(
            os.path.join(DATA_DIR, "attack_matrix.json"), "vectors")),
    }


def _source_mtimes():
    """{path: mtime-or-None} for every count source file."""
    mtimes = {}
    for path in COUNT_SOURCE_FILES:
        try:
            mtimes[path] = os.path.getmtime(path)
        except OSError:
            mtimes[path] = None
    return mtimes


def _load_cache():
    try:
        with open(CACHE_FILE, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        if not isinstance(data, dict):
            return None
        if not isinstance(data.get("counts"), dict):
            return None
        return data
    except (OSError, ValueError):
        return None


def _save_cache(counts, mtimes):
    try:
        os.makedirs(CACHE_DIR, exist_ok=True)
        tmp = "%s.tmp-%d" % (CACHE_FILE, os.getpid())
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump({"mtimes": mtimes, "counts": counts,
                       "computed_at": time.time()}, fh)
        os.replace(tmp, CACHE_FILE)
        return True
    except OSError:
        return False


def get_cached_counts():
    """Return ``(counts, from_cache)``.

    The cached counts are used only when every source file's mtime
    still matches the mtimes recorded when the cache was written;
    any change (or a missing/corrupt cache) recomputes live and
    rewrites the cache.  Cache I/O failures never raise — the worst
    case is a recompute.
    """
    # A refresh deletes the plain probe library (it is regenerated
    # from the snapshot on first use), so make sure it exists before
    # its mtime is read — otherwise a missing file records mtime
    # None and a stale zero-probe count can be cached and reused.
    from . import probes as probes_mod
    probes_mod.ensure_library()
    mtimes = _source_mtimes()
    cached = _load_cache()
    if cached is not None and cached.get("mtimes") == mtimes:
        counts = cached.get("counts") or {}
        if isinstance(counts.get("tactics"), int):
            return dict(counts), True
    counts = compute_counts()
    _save_cache(counts, mtimes)
    return counts, False


# ---------------------------------------------------------------------------
# Live lines
# ---------------------------------------------------------------------------

def _resolve_lab_status(lab_status):
    """Normalise the ``lab_status`` argument to a status dict.

    ``None`` -> live ``lab.lab_status()`` (in-memory TTL cache);
    callable -> call it (the doctor test passes a fake);
    dict -> use as-is.  Any failure -> all-unknown dict (never raise).
    """
    if isinstance(lab_status, dict):
        return lab_status
    if callable(lab_status):
        try:
            result = lab_status()
            return result if isinstance(result, dict) else {}
        except Exception:
            return {}
    now = time.time()
    if (_LAB_CACHE["status"] is not None
            and now - _LAB_CACHE["at"] < LAB_TTL_SECONDS):
        return _LAB_CACHE["status"]
    status = {}
    try:
        from . import config as config_mod
        from . import lab as lab_mod
        status = lab_mod.lab_status(config_mod.LAB_URL) or {}
    except Exception:
        status = {}
    _LAB_CACHE["at"] = now
    _LAB_CACHE["status"] = status
    return status


def _lab_state_text(name, value):
    """One ``Name state`` fragment.  ``value`` True -> OK!,
    False -> Not installed / Not running, None/missing -> Unknown."""
    if value is True:
        return "%s OK!" % name
    if value is False:
        return "%s %s" % (name, "Not running" if name == "WordPress"
                          else "Not installed")
    return "%s Unknown" % name


def _lab_pair(lab_status):
    status = _resolve_lab_status(lab_status)
    return ("Lab", "%s \u2022 %s \u2022 %s" % (
        _lab_state_text("WordPress", status.get("wordpress")),
        _lab_state_text("MariaDB", status.get("mariadb")),
        _lab_state_text("PHP", status.get("php"))))


_SEVERITY_ORDER = [("critical", "Critical"), ("high", "High"),
                   ("medium", "Medium"), ("low", "Low"),
                   ("zero-day", "Zero Day")]


def _audit_pair(audits_dir="audits"):
    """("Audits", "12 • 3 findings (1 Medium, 2 Low)") — one line.

    The value contains NO ":" (a second colon would break the
    vertical colon alignment the doctor test asserts).
    """
    try:
        from . import stats as stats_mod
        board = stats_mod.scoreboard(audits_dir)
        total = board.get("audits_total", 0)
        findings = board.get("findings_total", 0)
        by_severity = board.get("findings_by_severity") or {}
    except Exception:
        return ("Audits", "n/a")
    if not findings:
        return ("Audits", "%d • 0 findings" % total)
    parts = []
    for key, label in _SEVERITY_ORDER:
        count = by_severity.get(key, 0)
        if count:
            parts.append("%d %s" % (count, label))
    unknown = by_severity.get("unknown", 0)
    if unknown:
        parts.append("%d Unknown" % unknown)
    return ("Audits", "%d • %d findings (%s)"
            % (total, findings, ", ".join(parts)))


def _focus_pair(config=None):
    """("Focus", "Medium+ • EN • Rate limit OFF") — settings snapshot
    on ONE line, colon-free (see _audit_pair)."""
    try:
        from . import settings as settings_mod
        language = settings_mod.load_language(config).upper()
        focus = settings_mod.focus_label(
            settings_mod.load_focus(config))
        no_rate_limit = settings_mod.load_no_rate_limit(config)
        return ("Focus", "%s • %s • Rate limit %s"
                % (focus, language, "OFF" if no_rate_limit else "ON"))
    except Exception:
        return ("Focus", "n/a")


def _telegram_pair():
    try:
        from . import telegram as telegram_mod
        available = telegram_mod.telegram_available()
    except Exception:
        available = False
    # "Connected" = credentials configured (token + chat ID).  The
    # LIVE check is `wp-audit telegram test`; menu startup never
    # makes a network call.
    return ("Telegram", "Connected" if available else "Not configured")


def _session_pair():
    try:
        from . import audit_sessions as sessions_mod
        sessions = sessions_mod.list_sessions() or []
        active = [s for s in sessions
                  if isinstance(s, dict) and s.get("status") == "active"]
        if not active:
            return None
        latest = sorted(active, key=lambda s: s.get("created", ""))[-1]
        name = latest.get("name")
        return ("Session", name) if name else None
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------

_STATUS_COLORS = [
    (re.compile(r"\bOK!\b"), GREEN),
    (re.compile(r"\bConnected\b"), GREEN),
    (re.compile(r"\bNot configured\b"), YELLOW),
    (re.compile(r"\bNot running\b"), YELLOW),
    (re.compile(r"\bUnknown\b"), YELLOW),
    (re.compile(r"\bNot installed\b"), RED),
    (re.compile(r"\bn/a\b"), YELLOW),
]


def _colorize_line(line):
    """Colour one plain info line (teal ``Key :`` prefix + status
    colours).  Visible length is unchanged — ANSI codes do not count."""
    out = line
    # Teal key: a leading "  Key :" token (2-space indent, spec #15).
    match = re.match(r"^(  [A-Za-z ]+ : )", out)
    if match:
        out = "%s%s%s%s" % (TEAL, match.group(0), RESET,
                            out[match.end():])
    for pattern, colour in _STATUS_COLORS:
        out = pattern.sub(lambda m: "%s%s%s" % (colour, m.group(0),
                                                RESET), out)
    return out


def render_info_block(width=80, color=False, lab_status=None,
                      audits_dir="audits", config=None, compact=False):
    """Render the info block as a string (headless-testable).

    Format (spec #15, FINAL): SINGLE COLUMN ONLY, one item per line —
    the two-column fallback from spec #14 is cancelled.  Every line
    is ``"  " + key padded to the longest key + " : " + value``, so
    all ``:`` separators align vertically in exactly one column.
    Groups, in order: identity (Version, Author, Repo) → counts
    (Tools, Probes, Exploits, Payloads, Tactics, Vectors) → Lab →
    Audits → Focus (settings snapshot) → Telegram → Session (only
    when an active session exists).  Values never contain ``":"`` —
    a second colon would break the alignment.  Counts use thousands
    separators (``181,731``).

    ``compact=True`` keeps only the four lines that matter for the
    next action (Version, Lab, Audits, Focus) — used by the main
    menu on short terminals, where the full 13-line block would
    leave almost no rows for the menu itself.

    ``lab_status``: dict / no-arg callable / None (live probe, TTL
    cached).  Every line fits within ``width``: a long value is
    truncated with an ellipsis (``overflow="truncate"``) so each
    item stays on exactly one line — nothing wraps mid-value onto
    column 0.  Colours are added only when ``color=True``; the
    default plain form contains no escape codes.
    """
    width = max(10, int(width))
    counts, _from_cache = get_cached_counts()
    pairs = [
        ("Version", "v%s" % (counts.get("version") or __version__)),
        ("Author", AUTHOR),
        ("Repo", REPO_URL),
        ("Tools", "%s external tools" % format(counts.get("tools", 0),
                                               ",")),
        ("Probes", format(counts.get("probes", 0), ",")),
        ("Exploits", format(counts.get("exploits", 0), ",")),
        ("Payloads", format(counts.get("payloads", 0), ",")),
        ("Tactics", format(counts.get("tactics", 0), ",")),
        ("Vectors", format(counts.get("vectors", 0), ",")),
        _lab_pair(lab_status),
        _audit_pair(audits_dir),
        _focus_pair(config),
        _telegram_pair(),
    ]
    session = _session_pair()
    if session and not compact:
        pairs.append(session)
    if compact:
        pairs = [p for p in pairs
                 if p[0] in ("Version", "Lab", "Audits", "Focus")]
    lines = []
    for plain in format_kv_lines(pairs, width, overflow="truncate"):
        lines.append(_colorize_line(plain) if color else plain)
    return "\n".join(lines)
