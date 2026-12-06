"""wp-audit — maintenance: `wp-audit clean` + `wp-audit backup` (spec #8).

clean: delete old audit artifacts + downloaded zips to free
  local storage (limited). ALWAYS show what will be deleted +
  how many MB will be freed, then ask for confirmation (type YES)
  unless --yes. NEVER deletes hunt/state.json, config,
  or watchlist.
backup: tarball of state + config + results index (the lab machine can die;
  state is valuable). Tarball mode 0600; contains tokens when configured
  (stated clearly when created).
"""

import json
import os
import tarfile
import time
from datetime import datetime, timezone


def _today_str():
    return datetime.now(timezone.utc).date().isoformat()


def _dir_size_mb(path):
    """Directory size (MB, 1 decimal) — 0 when missing."""
    total = 0
    for root, _dirs, files in os.walk(path):
        for name in files:
            try:
                total += os.path.getsize(os.path.join(root, name))
            except OSError:
                pass
    return round(total / (1024 * 1024), 1)


def _file_age_days(path):
    """File/dir age in days (from mtime)."""
    try:
        return (time.time() - os.path.getmtime(path)) / 86400.0
    except OSError:
        return 0.0


def cmd_clean(args):
    """Handler CLI `wp-audit clean` (return exit code).

    Delete candidates: audits/<slug>-<version>/ directories older
    than --older-than days (default 30), *.zip files in the repo root +
    audits/, __pycache__. --dry-run only shows them. Confirmation: type
    YES unless --yes.
    """
    import sys
    audits_dir = getattr(args, "audits_dir", None) or "audits"
    older_than = getattr(args, "older_than", 30)
    try:
        older_than = int(older_than)
    except (TypeError, ValueError):
        older_than = 30
    dry_run = bool(getattr(args, "dry_run", False))
    yes = bool(getattr(args, "yes", False))

    candidates = []  # (path, size_mb, age_days, kind)
    try:
        names = sorted(os.listdir(audits_dir))
    except OSError:
        names = []
    for name in names:
        path = os.path.join(audits_dir, name)
        if not os.path.isdir(path):
            continue
        age = _file_age_days(path)
        if age >= older_than:
            candidates.append((path, _dir_size_mb(path), age, "audit"))
    # Stray zips (only when old) + cache (safe to delete any time).
    for root, dirs, files in os.walk("."):
        if root.startswith("./.git"):
            continue
        dirs[:] = [d for d in dirs if d not in (".git", "hunt")]
        for name in files:
            if name.endswith(".zip"):
                path = os.path.join(root, name)
                age = _file_age_days(path)
                if age < older_than:
                    continue
                candidates.append((path, round(
                    os.path.getsize(path) / (1024 * 1024), 1),
                    age, "zip"))
        if root.count(os.sep) > 3:
            dirs[:] = []
    # __pycache__ directories.
    for root, dirs, _files in os.walk("."):
        if "__pycache__" in dirs and root.count(os.sep) <= 3:
            path = os.path.join(root, "__pycache__")
            candidates.append((path, _dir_size_mb(path),
                               _file_age_days(path), "cache"))

    total_mb = round(sum(c[1] for c in candidates), 1)
    if not candidates:
        print("wp-audit clean: no old artifacts (> %d days) — "
              "nothing deleted." % older_than)
        return 0
    print("wp-audit clean: %d candidates (audit > %d days + cache), "
          "total %.1f MB to be freed:" % (len(candidates), older_than,
                                         total_mb))
    for path, size, age, kind in candidates:
        print("  %-6s %6.1f MB  %5.0f days  %s" % (kind, size, age, path))
    print("NOT deleted: hunt/state.json, config, watchlist.")
    if dry_run:
        print("(dry-run — nothing deleted.)")
        return 0
    if not yes:
        if not sys.stdin.isatty():
            print("Confirmation needs a terminal — use --yes for "
                  "non-interactive mode, or --dry-run to preview.")
            return 2
        answer = input("Delete all of the above? Type YES to continue: "
                       ).strip()
        if answer.upper() != "YES":
            print("Cancelled — nothing deleted.")
            return 1
    freed = 0.0
    removed = 0
    for path, size, _age, _kind in candidates:
        try:
            if os.path.isdir(path):
                import shutil
                shutil.rmtree(path)
            else:
                os.remove(path)
            freed += size
            removed += 1
        except OSError as exc:
            print("  failed to delete %s: %s" % (path, exc))
    print("wp-audit clean: %d deleted, %.1f MB freed."
          % (removed, round(freed, 1)))
    return 0


def cmd_backup(args):
    """Handler CLI `wp-audit backup` (return exit code).

    Tarball: hunt/state.json + hunt/*/status.md + hunt/watchlist.json
    + ~/.config/wp-audit/config.yaml + telegram.conf + results index
    (audits-index.json — built from each audit's audit.json, NOT a
    full copy of the report). Output: backups/wp-audit-backup-<ts>.tar.gz
    mode 0600. Tokens (WPScan/Telegram) are included when
    configured — stated clearly.
    """
    import shutil
    out_dir = getattr(args, "out_dir", None) or "backups"
    audits_dir = getattr(args, "audits_dir", None) or "audits"
    hunt_dir = getattr(args, "hunt_dir", None) or "hunt"
    os.makedirs(out_dir, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d-%H%M%S")
    tar_path = os.path.join(out_dir,
                            "wp-audit-backup-%s.tar.gz" % stamp)

    # Results index (lightweight): one line per audit from audit.json.
    index = []
    try:
        names = sorted(os.listdir(audits_dir))
    except OSError:
        names = []
    for name in names:
        audit_json = os.path.join(audits_dir, name, "audit.json")
        try:
            with open(audit_json, "r", encoding="utf-8") as fh:
                data = json.load(fh)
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
    index_path = os.path.join(out_dir, "audits-index.json")
    with open(index_path, "w", encoding="utf-8") as fh:
        json.dump({"generated_at": _today_str(), "audits": index},
                  fh, indent=2, ensure_ascii=False)

    from .toolconfig import CONFIG_PATH
    from . import telegram as tg_mod
    members = []
    has_token = False
    # hunt state + ledger + watchlist.
    for root, _dirs, files in os.walk(hunt_dir):
        for name in files:
            members.append(os.path.join(root, name))
    # tool config (may contain wpscan_token).
    if os.path.isfile(CONFIG_PATH):
        members.append(CONFIG_PATH)
        try:
            with open(CONFIG_PATH, "r", encoding="utf-8") as fh:
                cfg_text = fh.read()
            # A token is set when there is a non-empty value (not "").
            for line in cfg_text.splitlines():
                text = line.strip()
                if text.startswith("wpscan_token:"):
                    value = text.split(":", 1)[1].strip().strip("\"'")
                    if value:
                        has_token = True
        except OSError:
            pass
    # telegram.conf (contains the bot token).
    try:
        tg_path = tg_mod.config_path()
        if os.path.isfile(tg_path):
            members.append(tg_path)
            has_token = True
    except Exception:
        pass
    members.append(index_path)

    with tarfile.open(tar_path, "w:gz") as tar:
        for path in members:
            arcname = os.path.relpath(path, ".")
            try:
                tar.add(path, arcname=arcname)
            except OSError as exc:
                print("  skipping %s: %s" % (path, exc))
    try:
        os.chmod(tar_path, 0o600)
    except OSError:
        pass
    size_mb = round(os.path.getsize(tar_path) / (1024 * 1024), 2)
    print("Backup created: %s (%.2f MB, mode 0600)" % (tar_path, size_mb))
    print("Contents: %d files (hunt state + ledger + watchlist + config + "
          "index of %d audits)." % (len(members), len(index)))
    if has_token:
        print("WARNING: this backup CONTAINS TOKENS (WPScan/Telegram) — "
              "store it somewhere safe, do not share it.")
    else:
        print("No tokens in this backup.")
    return 0
