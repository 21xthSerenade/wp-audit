"""sync.py — multi-device sync via file-based export/import (v1.2).

STATUS: v1.2 — IMPLEMENTED as serverless, file-based sync. There is
no sync server and no network sync: a state bundle is exported to a
tarball, carried to the other device by hand (Telegram / USB / scp),
and imported there. The import merges — it never overwrites newer
work with older work.

What is synced (export set)
---------------------------
The SAME set as `wp-audit backup` (wpaudit/maintenance.py), MINUS
the audit dirs themselves (they are large and already live where the
audit ran):
- every file under hunt/ (hunt/state.json, hunt/watchlist.json,
  hunt/sessions.json, per-category shortlist/status files),
- audits/credits.json (changelog credits),
- audits/notes.json (global notes),
- audits/todo.json (weak-candidate retest reminders),
- audits-index.json (list of audit dirs + their verdicts — small
  JSON, rebuilt from audits/*/audit.json at export time),
- config (~/.config/wp-audit/config.yaml — only non-secret settings;
  Telegram bot token / chat ID and the WPScan token are NEVER
  exported; they are stripped and the manifest records that).

What is NOT synced: audit dirs (fetch/static/dynamic/verdict/report),
results-<slug>/ folders, the evidence vault, downloaded zips, lab
data, secrets of any kind. telegram.conf is never exported.

Format
------
One tarball (.tar.gz): wp-audit-sync-YYYYMMDD-HHMMSS.tar.gz with a
manifest.json at the top: {"exported_at", "device",
"wp_audit_version", "secrets_excluded", "excluded_secret_keys",
"files": [{"path", "sha256", "mtime"}]}. The manifest is what makes
import safe: every file carries its mtime + hash. The tarball is
mode 0600.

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
  report it; the user resolves it by hand. Never silently pick a
  winner. Same mtime and same hash -> unchanged.
State JSON files merge PER RECORD, not per file:
- hunt/state.json: records keyed by slug (state["slugs"]); the newer
  record wins per key (by last_evaluated, then updated); the
  top-level "shortlists" lists are unioned (deduped).
- audits/todo.json: records keyed by (slug, candidate_id); the newer
  record wins per key (by retest_on / added_on).
- hunt/sessions.json: sessions keyed by name; the newer session wins
  per key (by created), with notes unioned (deduped by slug+ts+text).
- audits/notes.json: notes unioned (deduped by slug+ts+text).
- hunt/watchlist.json: entries keyed by slug; the newer entry wins
  per key (by last_checked / added).
- audits/credits.json: entries keyed by (plugin, version); the newer
  entry wins per key (by date).
A record tie (same timestamp) keeps the local record. The merged
result is written back atomically.
audits-index.json is NOT written on import: the index is derived
from audits/*/audit.json, and audit dirs are not synced, so an
imported index would describe audits that do not exist here. It is
validated like every other member and reported as skipped.

Commands
--------
- `wp-audit sync export [file]` — write the tarball + print a
  summary. Default name: wp-audit-sync-YYYYMMDD-HHMMSS.tar.gz.
- `wp-audit sync import <file>` — merge per the rules above, print a
  per-file report (copied / merged / kept / unchanged / skipped /
  conflict), exit 1 when any conflict needs manual resolution.
- `wp-audit sync` (no subcommand) — print help/status.
Transport is manual (copy the tarball via Telegram / USB / scp);
no auto-sync daemon, no cloud account, no credentials. Network /
server sync stays out of scope: it needs a server, and none exists.

Safety
------
- Import validates the tarball FIRST (manifest present, hashes
  match, every member listed in the manifest, paths stay inside
  the wp-audit tree — no absolute paths, no ".." escapes, only
  arcnames in the export set) and applies NOTHING until the whole
  bundle passes. A corrupt/tampered bundle fails cleanly with an
  error, never half-applied.
- Import refuses a bundle that contains a secrets file
  (telegram.conf) or a config file carrying a token / chat ID.
- Export never writes a secret into the bundle; the manifest
  records which secret keys were stripped (key names only, never
  values). Secrets are never printed or logged.
"""

import argparse
import hashlib
import io
import json
import os
import socket
import tarfile
import tempfile
from datetime import datetime, timezone

try:  # used as a package
    from . import __version__ as _TOOL_VERSION
except ImportError:  # used as a standalone module
    _TOOL_VERSION = "unknown"

try:  # used as a package
    from . import i18n as _i18n
except ImportError:  # used as a standalone module
    _i18n = None


def _t(key, default):
    """Localised user-facing string; English `default` when i18n is absent.

    The catalog entry is used when present; otherwise the English
    default is returned unchanged (output stays identical).
    """
    if _i18n is not None:
        try:
            if key in _i18n.STRINGS:
                return _i18n.t(key)
        except Exception:
            pass
    return default


__all__ = [
    "cmd_sync",
    "build_sync_parser",
    "export_bundle",
    "import_bundle",
    "strip_config_secrets",
    "SECRET_KEY_NAMES",
    "MERGE_FILES",
    "SyncError",
]

# Arcname of the sanitised tool config inside the bundle.
CONFIG_ARCNAME = "config/config.yaml"

# Arcname of the derived audits index inside the bundle.
INDEX_ARCNAME = "audits-index.json"

# Manifest member name.
MANIFEST_NAME = "manifest.json"

# Files merged per record (arcname -> merge kind). Every other
# exported file follows the plain mtime rules.
MERGE_FILES = {
    "hunt/state.json": "hunt_state",
    "audits/todo.json": "todo",
    "hunt/sessions.json": "sessions",
    "audits/notes.json": "notes",
    "hunt/watchlist.json": "watchlist",
    "audits/credits.json": "credits",
}

# Config keys that are secrets and are NEVER exported. Matching is
# case-insensitive and also matches any key whose name contains one
# of these fragments (token, secret, password, chat_id, api_key).
SECRET_KEY_NAMES = (
    "wpscan_token",
    "telegram_token",
    "bot_token",
    "telegram_bot_token",
    "chat_id",
    "telegram_chat_id",
)

_SECRET_FRAGMENTS = ("token", "secret", "password", "passwd", "chat_id",
                     "api_key", "apikey", "bot_token", "private_key")


class SyncError(ValueError):
    """Invalid bundle / unusable input (import exit code 2)."""


# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------

def _repo_root():
    """Repo root (parent of the wpaudit/ package dir)."""
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _default_config_path():
    """Default tool config path (~/.config/wp-audit/config.yaml)."""
    try:
        from .toolconfig import CONFIG_PATH
        return CONFIG_PATH
    except Exception:
        return os.path.expanduser("~/.config/wp-audit/config.yaml")


def _utc_now():
    return datetime.now(timezone.utc)


def _stamp(dt=None):
    """Compact timestamp YYYYMMDD-HHMMSS (UTC)."""
    return (dt or _utc_now()).strftime("%Y%m%d-%H%M%S")


def _sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


# ---------------------------------------------------------------------------
# Config secret stripping
# ---------------------------------------------------------------------------

def _is_secret_key(key):
    """True when a config key name holds a secret (never exported)."""
    name = str(key or "").strip().lower()
    if name in SECRET_KEY_NAMES:
        return True
    return any(fragment in name for fragment in _SECRET_FRAGMENTS)


def _parse_yaml_key(line):
    """Return (indent, key, value) for a simple `key: value` YAML line.

    Returns None for blank lines, comments, list items and lines
    without a colon. The key is the text before the first colon.
    """
    if not line.strip() or line.lstrip().startswith("#"):
        return None
    stripped = line.lstrip()
    if stripped.startswith("- "):
        return None
    if ":" not in stripped:
        return None
    indent = len(line) - len(stripped)
    key, _, value = stripped.partition(":")
    key = key.strip().strip("\"'")
    if not key or " " in key:
        return None
    return indent, key, value.strip()


def strip_config_secrets(text):
    """Strip secret keys from simple YAML config text.

    Returns (cleaned_text, stripped_key_names). Only key NAMES are
    returned — values are never exposed. A secret mapping key with
    an empty value also drops its nested block (deeper-indented
    lines) so no secret survives under a secret parent key.
    """
    stripped = []
    kept = []
    skip_indent = None
    for line in str(text or "").splitlines():
        if skip_indent is not None:
            parsed = _parse_yaml_key(line)
            blank = not line.strip()
            if blank:
                kept.append(line)
                continue
            indent = len(line) - len(line.lstrip())
            if parsed is not None and indent <= skip_indent:
                skip_indent = None
            else:
                # Still inside the dropped secret block.
                if indent > skip_indent:
                    continue
                skip_indent = None
        parsed = _parse_yaml_key(line)
        if parsed is None:
            kept.append(line)
            continue
        indent, key, value = parsed
        if _is_secret_key(key):
            if key not in stripped:
                stripped.append(key)
            if not value:
                # Mapping key: drop its nested block too.
                skip_indent = indent
            continue
        kept.append(line)
    return "\n".join(kept).rstrip("\n") + "\n", stripped


def _config_has_secret(config_text):
    """True when config text carries a non-empty secret value.

    Used by import validation: a bundle whose config still holds a
    token / chat ID is refused outright.
    """
    for line in str(config_text or "").splitlines():
        parsed = _parse_yaml_key(line)
        if parsed is None:
            continue
        _indent, key, value = parsed
        if not _is_secret_key(key):
            continue
        value = value.strip().strip("\"'").strip()
        if value:
            return True
    return False


# ---------------------------------------------------------------------------
# Export set
# ---------------------------------------------------------------------------

def _build_audits_index(base_dir):
    """Rebuild the audits index from audits/*/audit.json (like backup).

    Returns a list of {dir, slug, version, verdict, generated_at}.
    """
    audits_dir = os.path.join(base_dir, "audits")
    index = []
    try:
        names = sorted(os.listdir(audits_dir))
    except OSError:
        names = []
    for name in names:
        audit_json = os.path.join(audits_dir, name, "audit.json")
        try:
            with open(audit_json, "r", encoding="utf-8") as handle:
                data = json.load(handle)
            plugin = data.get("plugin") or {}
            verdict = data.get("verdict") or {}
            index.append({
                "dir": name,
                "slug": plugin.get("slug"),
                "version": plugin.get("version"),
                "verdict": verdict.get("decision"),
                "generated_at": data.get("generated_at"),
            })
        except (OSError, ValueError):
            continue
    return index


def _collect_export_members(base_dir, config_path):
    """Collect the export set.

    Returns (members, stripped_keys) where members is a list of
    (arcname, data_bytes, mtime_int). Files that do not exist are
    skipped; the audits index and the sanitised config are always
    generated. The hunt/ tree is walked whole (same as backup),
    skipping temp files.
    """
    members = []
    hunt_dir = os.path.join(base_dir, "hunt")
    for root, dirs, files in os.walk(hunt_dir):
        dirs[:] = sorted(d for d in dirs if d != "__pycache__")
        for name in sorted(files):
            if name.endswith(".tmp"):
                continue
            path = os.path.join(root, name)
            arcname = os.path.relpath(path, base_dir).replace(os.sep, "/")
            try:
                with open(path, "rb") as handle:
                    data = handle.read()
            except OSError:
                continue
            members.append((arcname, data, int(os.path.getmtime(path))))
    # Named audit state files (outside hunt/).
    for arcname in ("audits/credits.json", "audits/notes.json",
                    "audits/todo.json"):
        path = os.path.join(base_dir, arcname)
        if not os.path.isfile(path):
            continue
        try:
            with open(path, "rb") as handle:
                data = handle.read()
        except OSError:
            continue
        members.append((arcname, data, int(os.path.getmtime(path))))
    # Audits index (derived, always generated).
    index = _build_audits_index(base_dir)
    index_data = json.dumps(
        {"generated_at": _utc_now().date().isoformat(),
         "audits": index},
        indent=2, ensure_ascii=False).encode("utf-8") + b"\n"
    members.append((INDEX_ARCNAME, index_data,
                    int(_utc_now().timestamp())))
    # Sanitised tool config (secrets stripped, never exported).
    stripped_keys = []
    if config_path and os.path.isfile(config_path):
        try:
            with open(config_path, "r", encoding="utf-8",
                      errors="replace") as handle:
                raw = handle.read()
            cleaned, stripped_keys = strip_config_secrets(raw)
            members.append((CONFIG_ARCNAME,
                            cleaned.encode("utf-8"),
                            int(os.path.getmtime(config_path))))
        except OSError:
            pass
    members.sort(key=lambda item: item[0])
    return members, stripped_keys


def export_bundle(out_path=None, base_dir=None, config_path=None,
                  device=None):
    """Write a state bundle tarball; return (tar_path, manifest).

    out_path None -> wp-audit-sync-YYYYMMDD-HHMMSS.tar.gz in the
    current directory. The tarball is mode 0600.
    """
    base_dir = base_dir or _repo_root()
    config_path = config_path if config_path is not None \
        else _default_config_path()
    now = _utc_now()
    if out_path is None:
        out_path = "wp-audit-sync-%s.tar.gz" % _stamp(now)
    members, stripped_keys = _collect_export_members(base_dir,
                                                     config_path)
    manifest = {
        "exported_at": now.isoformat(timespec="seconds"),
        "device": device or socket.gethostname(),
        "wp_audit_version": _TOOL_VERSION,
        "secrets_excluded": bool(stripped_keys),
        "excluded_secret_keys": stripped_keys,
        "files": [
            {"path": arcname, "sha256": _sha256_bytes(data),
             "mtime": mtime}
            for arcname, data, mtime in members
        ],
    }
    manifest_bytes = json.dumps(manifest, indent=2,
                                ensure_ascii=False).encode("utf-8") + b"\n"
    parent = os.path.dirname(os.path.abspath(out_path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    with tarfile.open(out_path, "w:gz") as tar:
        info = tarfile.TarInfo(MANIFEST_NAME)
        info.size = len(manifest_bytes)
        info.mtime = int(now.timestamp())
        tar.addfile(info, io.BytesIO(manifest_bytes))
        for arcname, data, mtime in members:
            info = tarfile.TarInfo(arcname)
            info.size = len(data)
            info.mtime = mtime
            tar.addfile(info, io.BytesIO(data))
    try:
        os.chmod(out_path, 0o600)
    except OSError:
        pass
    return out_path, manifest


# ---------------------------------------------------------------------------
# Bundle validation (import applies NOTHING until this passes)
# ---------------------------------------------------------------------------

def _is_safe_member_path(path):
    """True when a tar member path stays inside the state tree."""
    if not path or path != path.strip():
        return False
    if path.startswith("/") or path.startswith("\\"):
        return False
    # Windows drive / UNC prefixes.
    if len(path) >= 2 and path[1] == ":":
        return False
    parts = path.replace("\\", "/").split("/")
    if any(part in ("", ".", "..") for part in parts):
        return False
    return True


def _is_allowed_arcname(path):
    """True when the path belongs to the export set."""
    if path == INDEX_ARCNAME or path == CONFIG_ARCNAME:
        return True
    if path.startswith("hunt/"):
        return True
    return path in ("audits/credits.json", "audits/notes.json",
                    "audits/todo.json")


def _validate_bundle(tar_path):
    """Validate a bundle fully; return (manifest, {arcname: bytes}).

    Raises SyncError on any problem: missing/unreadable file, not a
    tarball, manifest missing or malformed, hash mismatch, unsafe or
    out-of-set member path, member missing from (or extra to) the
    manifest, secrets file present, config carrying a secret, or a
    per-record merge file that is not valid JSON of the expected
    shape. Nothing is written by this function.
    """
    if not os.path.isfile(tar_path):
        raise SyncError(_t("sync_file_not_found",
                           "sync: file not found: %s") % tar_path)
    try:
        tar = tarfile.open(tar_path, "r:gz")
    except (tarfile.TarError, OSError, EOFError) as exc:
        raise SyncError("not a readable .tar.gz bundle: %s" % exc)
    with tar:
        try:
            members = tar.getmembers()
        except (tarfile.TarError, EOFError) as exc:
            raise SyncError("cannot list bundle members: %s" % exc)
        by_name = {}
        for member in members:
            if member.isdir():
                continue
            if not member.isfile():
                raise SyncError("unsupported member %r (not a file)"
                                % member.name)
            if not _is_safe_member_path(member.name):
                raise SyncError("unsafe member path %r (escapes the "
                                "state tree)" % member.name)
            if member.name in by_name:
                raise SyncError("duplicate member %r" % member.name)
            by_name[member.name] = member
        if MANIFEST_NAME not in by_name:
            raise SyncError("manifest.json is missing")
        try:
            raw_manifest = tar.extractfile(by_name[MANIFEST_NAME]).read()
            manifest = json.loads(raw_manifest.decode("utf-8"))
        except (ValueError, UnicodeDecodeError, AttributeError) as exc:
            raise SyncError("manifest.json is not valid JSON: %s" % exc)
        if not isinstance(manifest, dict):
            raise SyncError("manifest.json is not a JSON object")
        for field in ("exported_at", "device", "wp_audit_version",
                      "files"):
            if field not in manifest:
                raise SyncError("manifest.json is missing %r" % field)
        if not isinstance(manifest["files"], list):
            raise SyncError("manifest 'files' is not a list")
        expected = {}
        for entry in manifest["files"]:
            if not isinstance(entry, dict):
                raise SyncError("manifest file entry is not an object")
            for field in ("path", "sha256", "mtime"):
                if field not in entry:
                    raise SyncError("manifest file entry is missing %r"
                                    % field)
            if not _is_safe_member_path(entry["path"]):
                raise SyncError("unsafe manifest path %r"
                                % entry["path"])
            if entry["path"] in expected:
                raise SyncError("duplicate manifest path %r"
                                % entry["path"])
            expected[entry["path"]] = entry
        data_by_name = {}
        for name, member in by_name.items():
            if name == MANIFEST_NAME:
                continue
            if name not in expected:
                raise SyncError("member %r is not listed in the "
                                "manifest" % name)
            if not _is_allowed_arcname(name):
                raise SyncError("member %r is outside the sync export "
                                "set" % name)
            if name == "telegram.conf" or name.endswith("/telegram.conf"):
                raise SyncError("bundle contains telegram.conf "
                                "(secrets are never synced)")
            try:
                data = tar.extractfile(member).read()
            except (tarfile.TarError, EOFError) as exc:
                raise SyncError("cannot read member %r: %s"
                                % (name, exc))
            if _sha256_bytes(data) != expected[name]["sha256"]:
                raise SyncError("hash mismatch for %r (tampered or "
                                "corrupt bundle)" % name)
            data_by_name[name] = data
        for path in expected:
            if path not in data_by_name:
                raise SyncError("manifest lists %r but the bundle does "
                                "not contain it" % path)
        # A config that still carries a secret is refused outright.
        if CONFIG_ARCNAME in data_by_name:
            try:
                config_text = data_by_name[CONFIG_ARCNAME].decode("utf-8")
            except UnicodeDecodeError as exc:
                raise SyncError("config in bundle is not valid text: %s"
                                % exc)
            if _config_has_secret(config_text):
                raise SyncError("bundle config carries a secret "
                                "(token / chat ID) — refused")
        # Per-record merge files must parse as the expected shape.
        for arcname, kind in MERGE_FILES.items():
            if arcname not in data_by_name:
                continue
            try:
                parsed = json.loads(
                    data_by_name[arcname].decode("utf-8"))
            except (ValueError, UnicodeDecodeError) as exc:
                raise SyncError("%s is not valid JSON: %s"
                                % (arcname, exc))
            _check_merge_shape(arcname, kind, parsed)
    return manifest, data_by_name


def _check_merge_shape(arcname, kind, parsed):
    """Raise SyncError when imported merge data has the wrong shape."""
    if kind == "hunt_state":
        if not isinstance(parsed, dict) \
                or not isinstance(parsed.get("slugs", {}), dict):
            raise SyncError("%s must be an object with a 'slugs' "
                            "object" % arcname)
    elif kind in ("todo", "sessions", "credits"):
        if isinstance(parsed, dict):
            inner = parsed.get("items") or parsed.get("sessions") \
                or parsed.get("credits") or parsed.get("entries")
            if not isinstance(inner, list):
                raise SyncError("%s must be a JSON list" % arcname)
        elif not isinstance(parsed, list):
            raise SyncError("%s must be a JSON list" % arcname)
    elif kind == "notes":
        if not isinstance(parsed, dict) \
                or not isinstance(parsed.get("notes", []), list):
            raise SyncError("%s must be an object with a 'notes' list"
                            % arcname)
    elif kind == "watchlist":
        if isinstance(parsed, dict):
            if not isinstance(parsed.get("entries", []), list):
                raise SyncError("%s 'entries' must be a list" % arcname)
        elif not isinstance(parsed, list):
            raise SyncError("%s must be an object or a list" % arcname)


# ---------------------------------------------------------------------------
# Per-record merge
# ---------------------------------------------------------------------------

def _record_ts(record, fields):
    """Newest timestamp string found in a record ("" when none).

    ISO dates / datetimes sort correctly as plain strings.
    """
    best = ""
    if isinstance(record, dict):
        for field in fields:
            value = record.get(field)
            if isinstance(value, str) and value > best:
                best = value
    return best


def _canonical(value):
    """Canonical JSON string for dedup (sorted keys)."""
    return json.dumps(value, sort_keys=True, ensure_ascii=False)


def _merge_hunt_state(local, imported):
    """Merge hunt/state.json per slug record; union top shortlists.

    Returns (merged, added, updated) record counts.
    """
    merged = dict(local) if isinstance(local, dict) else {}
    imported = imported if isinstance(imported, dict) else {}
    slugs = dict(merged.get("slugs") or {})
    added = 0
    updated = 0
    for slug, record in (imported.get("slugs") or {}).items():
        if not isinstance(record, dict):
            continue
        current = slugs.get(slug)
        if current is None:
            slugs[slug] = record
            added += 1
            continue
        if not isinstance(current, dict):
            slugs[slug] = record
            updated += 1
            continue
        new_ts = _record_ts(record, ("last_evaluated", "updated",
                                     "last_shortlist", "first_seen"))
        old_ts = _record_ts(current, ("last_evaluated", "updated",
                                      "last_shortlist", "first_seen"))
        if new_ts > old_ts:
            # Keep the local shortlist history inside the record.
            history = current.get("shortlists") or []
            for item in record.get("shortlists") or []:
                if item not in history:
                    history.append(item)
            record = dict(record)
            record["shortlists"] = history
            slugs[slug] = record
            updated += 1
    merged["slugs"] = slugs
    seen = {_canonical(item) for item in merged.get("shortlists") or []}
    combined = list(merged.get("shortlists") or [])
    for item in imported.get("shortlists") or []:
        if _canonical(item) not in seen:
            seen.add(_canonical(item))
            combined.append(item)
    merged["shortlists"] = combined
    merged["version"] = max(local.get("version") or 1,
                            imported.get("version") or 1)
    merged["updated"] = max(str(local.get("updated") or ""),
                            str(imported.get("updated") or ""))
    return merged, added, updated


def _merge_record_list(local_list, imported_list, key_fields, ts_fields):
    """Merge two record lists per key; newer record wins, ties keep local.

    Returns (merged_list, added, updated) counts. Order: local order
    first, then newly added imported records in imported order.
    """
    merged = []
    index = {}

    def key_of(record):
        return tuple(str(record.get(field) or "") for field in key_fields)

    for record in local_list or []:
        if not isinstance(record, dict):
            continue
        merged.append(record)
        index[key_of(record)] = len(merged) - 1
    added = 0
    updated = 0
    for record in imported_list or []:
        if not isinstance(record, dict):
            continue
        key = key_of(record)
        if key not in index:
            index[key] = len(merged)
            merged.append(record)
            added += 1
            continue
        current = merged[index[key]]
        if _record_ts(record, ts_fields) > _record_ts(current, ts_fields):
            merged[index[key]] = record
            updated += 1
    return merged, added, updated


def _merge_sessions(local, imported):
    """Merge hunt/sessions.json per session name; notes are unioned."""
    local_list = local if isinstance(local, list) else \
        (local.get("sessions") if isinstance(local, dict) else []) or []
    imported_list = imported if isinstance(imported, list) else \
        (imported.get("sessions") if isinstance(imported, dict)
         else []) or []
    merged, added, updated = _merge_record_list(
        local_list, imported_list, ("name",), ("created", "updated"))
    # Union notes from BOTH sides of each surviving session (dedup
    # slug+ts+text), so no note is lost whichever side won the record.
    def by_name(records):
        out = {}
        for session in records:
            if isinstance(session, dict) and session.get("name"):
                out.setdefault(session["name"], session)
        return out

    local_by_name = by_name(local_list)
    imported_by_name = by_name(imported_list)
    for session in merged:
        name = session.get("name")
        notes = []
        seen = set()
        for side in (local_by_name.get(name), imported_by_name.get(name)):
            if side is None:
                continue
            for note in side.get("notes") or []:
                if not isinstance(note, dict):
                    continue
                ident = (note.get("slug"), note.get("ts"),
                         note.get("text"))
                if ident not in seen:
                    seen.add(ident)
                    notes.append(note)
        notes.sort(key=lambda n: str(n.get("ts") or ""))
        session["notes"] = notes
    return merged, added, updated


def _merge_notes(local, imported):
    """Merge audits/notes.json: union of notes, deduped."""
    local_notes = (local.get("notes") or []) \
        if isinstance(local, dict) else []
    imported_notes = (imported.get("notes") or []) \
        if isinstance(imported, dict) else []
    seen = {(n.get("slug"), n.get("ts"), n.get("text"))
            for n in local_notes if isinstance(n, dict)}
    merged = [n for n in local_notes if isinstance(n, dict)]
    added = 0
    for note in imported_notes:
        if not isinstance(note, dict):
            continue
        ident = (note.get("slug"), note.get("ts"), note.get("text"))
        if ident not in seen:
            seen.add(ident)
            merged.append(note)
            added += 1
    merged.sort(key=lambda n: str(n.get("ts") or ""))
    return {"notes": merged}, added


def _merge_watchlist(local, imported):
    """Merge hunt/watchlist.json per slug; newer entry wins."""
    def entries(data):
        if isinstance(data, dict):
            return data.get("entries") or []
        return data if isinstance(data, list) else []

    merged, added, updated = _merge_record_list(
        entries(local), entries(imported), ("slug",),
        ("last_checked", "added", "updated"))
    out = {"version": 1,
           "updated": max(str((local or {}).get("updated") or "")
                          if isinstance(local, dict) else "",
                          str((imported or {}).get("updated") or "")
                          if isinstance(imported, dict) else ""),
           "entries": merged}
    return out, added, updated


def _merge_credits(local, imported):
    """Merge audits/credits.json per (plugin, version); newer wins."""
    def entries(data):
        if isinstance(data, list):
            return data
        if isinstance(data, dict):
            return data.get("credits") or data.get("items") or []
        return []

    merged, added, updated = _merge_record_list(
        entries(local), entries(imported), ("plugin", "version"),
        ("date", "updated"))
    return merged, added, updated


def _merge_file(kind, local_data, imported_data):
    """Merge one per-record file; return (merged_data, added, updated)."""
    if kind == "hunt_state":
        merged, added, updated = _merge_hunt_state(
            local_data or {}, imported_data or {})
        return merged, added, updated
    if kind == "todo":
        local_list = local_data if isinstance(local_data, list) else []
        imported_list = imported_data \
            if isinstance(imported_data, list) else []
        merged, added, updated = _merge_record_list(
            local_list, imported_list, ("slug", "candidate_id"),
            ("retest_on", "added_on", "updated"))
        return merged, added, updated
    if kind == "sessions":
        merged, added, updated = _merge_sessions(local_data,
                                                 imported_data)
        return merged, added, updated
    if kind == "notes":
        merged, added = _merge_notes(local_data or {}, imported_data
                                     or {})
        return merged, added, 0
    if kind == "watchlist":
        merged, added, updated = _merge_watchlist(local_data,
                                                  imported_data)
        return merged, added, updated
    if kind == "credits":
        merged, added, updated = _merge_credits(local_data,
                                                imported_data)
        return merged, added, updated
    raise SyncError("unknown merge kind %r" % kind)


# ---------------------------------------------------------------------------
# Import
# ---------------------------------------------------------------------------

def _local_path_for(base_dir, config_path, arcname):
    """Local filesystem path an arcname maps to on import."""
    if arcname == CONFIG_ARCNAME:
        return config_path
    return os.path.join(base_dir, *arcname.split("/"))


def _write_bytes_atomic(path, data, mtime=None):
    """Write bytes atomically (temp file + rename), best-effort chmod."""
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "wb") as handle:
        handle.write(data)
    if mtime is not None:
        try:
            os.utime(tmp, (mtime, mtime))
        except OSError:
            pass
    os.replace(tmp, path)
    return path


def _write_json_atomic(path, data):
    """Write JSON atomically (temp file + rename)."""
    text = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
    return _write_bytes_atomic(path, text.encode("utf-8"))


def import_bundle(tar_path, base_dir=None, config_path=None):
    """Import a bundle per the merge rules.

    Returns a report dict: {"results": [(arcname, action, detail)],
    "conflicts": int, "exit_code": int, "manifest": manifest}.
    Actions: copied / merged / kept / unchanged / skipped /
    conflict. Raises SyncError (exit 2) for an invalid bundle; the
    bundle is fully validated before anything is written.
    """
    base_dir = base_dir or _repo_root()
    config_path = config_path if config_path is not None \
        else _default_config_path()
    manifest, data_by_name = _validate_bundle(tar_path)
    entries = {entry["path"]: entry
               for entry in manifest["files"]}
    stamp = _stamp()
    try:
        exported_stamp = datetime.fromisoformat(
            manifest["exported_at"]).strftime("%Y%m%d-%H%M%S")
    except (ValueError, TypeError):
        exported_stamp = stamp
    # Preflight: every local target must be a regular file or absent,
    # so a half-applied import cannot happen mid-way.
    for arcname in data_by_name:
        if arcname == INDEX_ARCNAME:
            continue
        local_path = _local_path_for(base_dir, config_path, arcname)
        if os.path.exists(local_path) and not os.path.isfile(local_path):
            raise SyncError("local path %s is not a regular file"
                            % local_path)
    results = []
    conflicts = 0
    for arcname in sorted(data_by_name):
        entry = entries[arcname]
        imported_mtime = int(entry["mtime"])
        imported_data = data_by_name[arcname]
        if arcname == INDEX_ARCNAME:
            results.append((arcname, "skipped",
                            "index is rebuilt locally from "
                            "audits/*/audit.json"))
            continue
        local_path = _local_path_for(base_dir, config_path, arcname)
        kind = MERGE_FILES.get(arcname)
        if kind is not None:
            if not os.path.isfile(local_path):
                _write_bytes_atomic(local_path, imported_data,
                                    mtime=imported_mtime)
                results.append((arcname, "copied",
                                "missing locally"))
                continue
            try:
                with open(local_path, "r", encoding="utf-8") as handle:
                    local_data = json.load(handle)
            except (OSError, ValueError):
                _write_bytes_atomic(local_path, imported_data,
                                    mtime=imported_mtime)
                results.append((arcname, "copied",
                                "local copy was unreadable"))
                continue
            try:
                imported_json = json.loads(
                    imported_data.decode("utf-8"))
            except (ValueError, UnicodeDecodeError) as exc:
                raise SyncError("%s is not valid JSON: %s"
                                % (arcname, exc))
            merged, added, updated = _merge_file(kind, local_data,
                                                 imported_json)
            _write_json_atomic(local_path, merged)
            results.append((arcname, "merged",
                            "%d record(s) added, %d updated"
                            % (added, updated)))
            continue
        # Plain file: mtime rules.
        if not os.path.isfile(local_path):
            _write_bytes_atomic(local_path, imported_data,
                                mtime=imported_mtime)
            if arcname == CONFIG_ARCNAME:
                try:
                    os.chmod(local_path, 0o600)
                except OSError:
                    pass
            results.append((arcname, "copied", "missing locally"))
            continue
        local_mtime = int(os.path.getmtime(local_path))
        with open(local_path, "rb") as handle:
            local_data = handle.read()
        if _sha256_bytes(local_data) == entry["sha256"]:
            results.append((arcname, "unchanged",
                            "identical to the export"))
            continue
        if local_mtime < imported_mtime:
            _write_bytes_atomic(local_path, imported_data,
                                mtime=imported_mtime)
            if arcname == CONFIG_ARCNAME:
                try:
                    os.chmod(local_path, 0o600)
                except OSError:
                    pass
            results.append((arcname, "copied",
                            "export is newer"))
            continue
        if local_mtime > imported_mtime:
            results.append((arcname, "kept",
                            "local is newer"))
            continue
        # Same mtime, different hash: conflict — keep both.
        base, ext = os.path.splitext(local_path)
        conflict_path = "%s.imported-%s%s" % (base, exported_stamp, ext)
        n = 2
        while os.path.exists(conflict_path):
            conflict_path = "%s.imported-%s-%d%s" % (
                base, exported_stamp, n, ext)
            n += 1
        _write_bytes_atomic(conflict_path, imported_data,
                            mtime=imported_mtime)
        conflicts += 1
        results.append((arcname, "conflict",
                        "same mtime, different content — imported "
                        "copy saved as %s"
                        % os.path.basename(conflict_path)))
    report = {"results": results, "conflicts": conflicts,
              "exit_code": 1 if conflicts else 0,
              "manifest": manifest}
    return report


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_sync_parser():
    """Argparse parser for `wp-audit sync ...`."""
    parser = argparse.ArgumentParser(
        prog="wp-audit sync",
        description="File-based sync: export state to a tarball on "
                    "one device, import it on another. No server, "
                    "no network — network/server sync is out of scope.")
    parser.add_argument("--base-dir", default=None,
                        help="repo root holding hunt/ + audits/ "
                             "(default: the wp-audit repo)")
    parser.add_argument("--config-path", default=None,
                        help="tool config file to sync (default: "
                             "~/.config/wp-audit/config.yaml)")
    sub = parser.add_subparsers(dest="sync_action")
    export = sub.add_parser(
        "export", help="export state to a tarball (.tar.gz)")
    export.add_argument("file", nargs="?", default=None,
                        help="output tarball (default: "
                             "wp-audit-sync-YYYYMMDD-HHMMSS.tar.gz)")
    imp = sub.add_parser("import", help="import + merge a tarball")
    imp.add_argument("file", help="bundle tarball to import")
    return parser


def _print_sync_help():
    """Status/help for bare `wp-audit sync` (honest about scope)."""
    print("wp-audit sync — move hunt/audit state between devices.")
    print(_t("sync_status_file_based",
             "sync: file-based export/import only — no server, "
             "no network."))
    print("  wp-audit sync export [file]   write a state bundle "
          "(.tar.gz) to carry to the other device")
    print("  wp-audit sync import <file>   merge a bundle in (never "
          "overwrites newer local state)")
    print("  Transport is manual: copy the tarball via Telegram / "
          "USB / scp.")
    print("  Network/server sync stays out of scope: it needs a "
          "server, and no sync server exists.")
    print("  Synced: hunt state, watchlist, sessions + notes, "
          "credits, todo list, audits index, non-secret config.")
    print("  Never synced: audit dirs, results folders, evidence "
          "vault, downloaded zips, lab data, secrets (tokens, "
          "chat IDs).")


def cmd_sync(args):
    """Handler CLI `wp-audit sync` (return exit code).

    export -> 0 on success, 2 on error. import -> 0 when clean,
    1 when conflicts need manual resolution, 2 on an invalid
    bundle / usage error. No subcommand -> help/status, 0.
    """
    action = getattr(args, "sync_action", None)
    base_dir = getattr(args, "base_dir", None) or _repo_root()
    config_path = getattr(args, "config_path", None)
    if action is None:
        _print_sync_help()
        return 0
    if action == "export":
        try:
            tar_path, manifest = export_bundle(
                out_path=getattr(args, "file", None),
                base_dir=base_dir, config_path=config_path)
        except (OSError, ValueError) as exc:
            print(_t("sync_export_failed", "sync export failed: %s")
                  % exc)
            return 2
        print(_t("sync_export_created",
                 "sync export: created %s (%d files).")
              % (tar_path, len(manifest["files"])))
        for entry in manifest["files"]:
            print("  %s" % entry["path"])
        if manifest.get("secrets_excluded"):
            print(_t("sync_export_secrets_excluded",
                     "Secrets excluded from the export: %s (never "
                     "exported).")
                  % ", ".join(manifest["excluded_secret_keys"]))
        else:
            print(_t("sync_export_no_secrets",
                     "No secrets found in the config — nothing "
                     "stripped."))
        print("  Manifest: exported_at %s, device %s, wp-audit %s."
              % (manifest["exported_at"], manifest["device"],
                 manifest["wp_audit_version"]))
        return 0
    if action == "import":
        tar_path = getattr(args, "file", None)
        if not tar_path:
            print(_t("sync_usage_import_needs_file",
                     "sync import: a bundle file is required "
                     "(wp-audit sync import <file>)."))
            return 2
        try:
            report = import_bundle(tar_path, base_dir=base_dir,
                                   config_path=config_path)
        except SyncError as exc:
            print(_t("sync_invalid_bundle",
                     "sync import: invalid bundle: %s") % exc)
            return 2
        except (OSError, ValueError) as exc:
            print(_t("sync_import_failed", "sync import failed: %s")
                  % exc)
            return 2
        counts = {"copied": 0, "merged": 0, "kept": 0,
                  "unchanged": 0, "skipped": 0, "conflict": 0}
        for arcname, action_name, detail in report["results"]:
            counts[action_name] = counts.get(action_name, 0) + 1
            print("  %-10s %s (%s)" % (action_name, arcname, detail))
        print(_t("sync_import_summary",
                 "sync import: %d copied, %d merged, %d kept, "
                 "%d unchanged, %d skipped, %d conflicts.")
              % (counts["copied"], counts["merged"], counts["kept"],
                 counts["unchanged"], counts["skipped"],
                 counts["conflict"]))
        if report["conflicts"]:
            print(_t("sync_import_conflicts_need_manual",
                     "sync import: %d conflict(s) need manual "
                     "resolution — imported copies are saved as "
                     "*.imported-*.")
                  % report["conflicts"])
        return report["exit_code"]
    print("sync: unknown action %r (use: export | import)" % action)
    return 2


if __name__ == "__main__":
    raise SystemExit(cmd_sync(build_sync_parser().parse_args()))
