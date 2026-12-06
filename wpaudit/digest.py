"""digest.py — `wp-audit digest` (spec #9, P1, real in v1).

Daily digest: hunt progress + recent audits, sent as ONE transient
Telegram message (auto-deletes — a digest is a non-finding
notification, never permanent). When Telegram is not configured,
print only and exit 0 — a missing bot must never fail the digest.

Sources:
  - hunt/state.json (via hunt.load_state): per category, slug records
    with status candidate / shortlisted / queued / audited / clean /
    finding (+ severity on finding records).
  - audits/*/audit.json: audits from the last 7 days (slug, version,
    verdict, findings count). Date from audit.json (date/audited_at/
    created_at/timestamp) or directory mtime as fallback.

Python 3.8+ stdlib only. Comments in simple English.
"""

import argparse
import datetime
import glob
import json
import os

__all__ = ["build_digest", "cmd_digest", "build_digest_parser"]

# Categories in the order hunt.py defines them.
CATEGORY_ORDER = ("low", "medium", "high", "critical")

# How far back "recent" audits reach.
RECENT_DAYS = 7


def _load_json_file(path):
    """Load JSON; None when missing or broken (never raises)."""
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return None


def _audit_date(audit_dir, data):
    """Audit date (YYYY-MM-DD): audit.json field, else dir mtime."""
    if isinstance(data, dict):
        for key in ("date", "audited_at", "created_at", "timestamp"):
            value = data.get(key)
            if value:
                return str(value)[:10]
    try:
        mtime = os.path.getmtime(audit_dir)
        return datetime.datetime.fromtimestamp(mtime).strftime("%Y-%m-%d")
    except OSError:
        return "?"


def _parse_day(text):
    """Parse a YYYY-MM-DD string to a date, or None."""
    try:
        return datetime.datetime.strptime(str(text)[:10],
                                          "%Y-%m-%d").date()
    except (TypeError, ValueError):
        return None


def _hunt_progress(hunt_dir):
    """Per-category progress from hunt/state.json.

    Returns {category: {"queued": n, "shortlisted": n, "audited": n,
    "clean": n, "finding": n, "severity": {level: n}, "total": n}}.
    Missing/broken state -> all zeros (digest still works).
    """
    progress = {cat: {"queued": 0, "shortlisted": 0, "audited": 0,
                      "clean": 0, "finding": 0, "severity": {},
                      "total": 0}
                for cat in CATEGORY_ORDER}
    try:
        from . import hunt as hunt_mod
        state = hunt_mod.load_state(hunt_dir)
    except Exception:
        return progress
    slugs = state.get("slugs") or {}
    for _slug, record in slugs.items():
        if not isinstance(record, dict):
            continue
        category = record.get("category")
        if category not in progress:
            continue
        status = str(record.get("status") or "")
        bucket = progress[category]
        bucket["total"] += 1
        if status in ("queued", "shortlisted"):
            bucket["queued" if status == "queued"
                   else "shortlisted"] += 1
        elif status == "audited":
            bucket["audited"] += 1
        elif status == "clean":
            bucket["clean"] += 1
            bucket["audited"] += 1
        elif status == "finding":
            bucket["finding"] += 1
            bucket["audited"] += 1
            level = str(record.get("severity") or "unknown").lower()
            sev = bucket["severity"]
            sev[level] = sev.get(level, 0) + 1
    return progress


def _recent_audits(audits_dir, days=RECENT_DAYS):
    """Audits from the last `days` days, newest first.

    Each item: {"slug", "version", "date", "verdict", "findings"}.
    """
    cutoff = datetime.date.today() - datetime.timedelta(days=days)
    found = []
    try:
        audit_dirs = sorted(
            d for d in glob.glob(os.path.join(audits_dir, "*"))
            if os.path.isdir(d))
    except OSError:
        return found
    for audit_dir in audit_dirs:
        data = _load_json_file(os.path.join(audit_dir, "audit.json"))
        slug = None
        version = "?"
        verdict = "?"
        findings_n = 0
        if isinstance(data, dict):
            plugin = data.get("plugin") or {}
            if isinstance(plugin, dict):
                slug = plugin.get("slug")
                version = plugin.get("version") or "?"
            verdict_data = data.get("verdict") or {}
            if isinstance(verdict_data, dict):
                verdict = verdict_data.get("decision") or "?"
            elif isinstance(verdict_data, str):
                verdict = verdict_data
            findings = data.get("findings")
            if isinstance(findings, list):
                findings_n = len(findings)
        if not slug:
            slug = os.path.basename(audit_dir)
        date = _audit_date(audit_dir, data)
        day = _parse_day(date)
        if day is not None and day < cutoff:
            continue  # older than the window
        found.append({"slug": slug, "version": str(version),
                      "date": date, "verdict": str(verdict),
                      "findings": findings_n})
    found.sort(key=lambda item: item["date"], reverse=True)
    return found


def build_digest(hunt_dir="hunt", audits_dir="audits",
                 days=RECENT_DAYS):
    """Build the digest text (no sending, no printing)."""
    today = datetime.date.today().isoformat()
    progress = _hunt_progress(hunt_dir)
    recent = _recent_audits(audits_dir, days=days)
    lines = ["wp-audit daily digest — %s" % today, ""]
    lines.append("Hunt progress:")
    any_hunt = False
    for category in CATEGORY_ORDER:
        bucket = progress[category]
        if bucket["total"] == 0:
            continue
        any_hunt = True
        sev = bucket["severity"]
        sev_text = (", ".join("%s: %d" % (level, sev[level])
                              for level in sorted(sev))
                    if sev else "-")
        lines.append(
            "  %s: %d tracked | queued/shortlisted: %d | audited: %d "
            "| clean: %d | finding: %d | severity: %s"
            % (category, bucket["total"],
               bucket["queued"] + bucket["shortlisted"],
               bucket["audited"], bucket["clean"], bucket["finding"],
               sev_text))
    if not any_hunt:
        lines.append("  (no hunt state yet — run `wp-audit hunt` first)")
    lines.append("")
    lines.append("Recent audits (last %d days):" % days)
    if not recent:
        lines.append("  (none)")
    else:
        for item in recent:
            lines.append("  %s %s — %s (%d finding(s)) [%s]"
                         % (item["slug"], item["version"],
                            item["verdict"], item["findings"],
                            item["date"]))
    return "\n".join(lines)


def _notify_transient(text):
    """Send a transient Telegram message; print-only when Telegram
    is not configured. Never raises. Returns True when sent."""
    try:
        from . import telegram as _tg
        notify = getattr(_tg, "notify_transient", None)
        if callable(notify):
            return bool(notify(text))
        if _tg.telegram_available():
            return bool(_tg.send_message(text))
    except Exception:
        pass
    print(text)
    return False


def build_digest_parser():
    """Argparse parser for `wp-audit digest`."""
    parser = argparse.ArgumentParser(prog="wp-audit digest")
    parser.add_argument("--hunt-dir", default="hunt")
    parser.add_argument("--audits-dir", default="audits")
    parser.add_argument("--no-telegram", action="store_true",
                        help="print only, do not send to Telegram")
    return parser


def cmd_digest(args):
    """Handler CLI `wp-audit digest` (return exit code).

    `args` is either an argparse namespace (as cli.py passes it) or
    a list of argv strings (parsed here). Always exits 0 — a digest
    is informational; missing hunt state or missing Telegram config
    is printed, never an error.
    """
    if isinstance(args, (list, tuple)):
        args = build_digest_parser().parse_args(list(args))
    hunt_dir = getattr(args, "hunt_dir", None) or "hunt"
    audits_dir = getattr(args, "audits_dir", None) or "audits"
    text = build_digest(hunt_dir=hunt_dir, audits_dir=audits_dir)
    if getattr(args, "no_telegram", False):
        print(text)
        return 0
    sent = _notify_transient(text)
    if not sent:
        # Telegram not configured: _notify_transient already printed
        # the text as fallback — nothing more to do.
        pass
    return 0


if __name__ == "__main__":
    # Manual run: python3 -m wpaudit.digest [--hunt-dir hunt]
    #   [--no-telegram]
    import sys
    raise SystemExit(cmd_digest(sys.argv[1:]))
