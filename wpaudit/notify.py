"""wp-audit — notification (Telegram primary, system-notification fallback).

Used by the coordinator when a Medium+ finding is already lab-confirmed:
vibration + notification on the device so the user knows directly without watching the log.

Main path: the Telegram bot (wpaudit/telegram.py). System notifications
from a container/proot session are unreliable — so the system-notification
command is only a BEST-EFFORT fallback if Telegram is not configured /
sending fails.

- `notify_available()` — check whether `termux-notification` exists in PATH.
- `notify_finding(title, body)` — send a system notification + vibration 500ms
  if termux-api available; if absent, silently return False.
- `notify_confirmed_finding(slug, version, finding, finding_dir,
  log_excerpt=None)` — Telegram first, fallback system notification; return
  "telegram" | "termux" | None.
- `notify_queue_done(rows)` — queue summary; Telegram first,
  fallback system notification; return "telegram" | "termux" | None.
- `cmd_notify(args)` — handler command CLI `notify` (test manual).

Principle: function this NEVER crashes and NEVER prints an error
hard. Without termux-api and without Telegram config it only
return False/None — audit still running. Notification that supplement,
not part critical pipeline.

Python 3.8+ stdlib only. Comments in English.
"""

import shutil
import subprocess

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


def notify_available():
    """True if `termux-notification` exists in PATH (termux-api installed)."""
    return shutil.which("termux-notification") is not None


def _vibrate_available():
    """True if `termux-vibrate` exists in PATH."""
    return shutil.which("termux-vibrate") is not None


def notify_finding(title, body):
    """Send a system notification + vibration if termux-api is available.

    - Runs `termux-notification --title <title> --content <body>`
      then `termux-vibrate -d 500` if `termux-vibrate` exists.
    - Return True if the notification was successfully sent, False if
      termux-api is not present or delivery failed.
    - NEVER raises: all error swallowed silently (return False).
      Reason: notification is only a supplement; its failure must not
      fail the audit or flood the log with errors.
    """
    if not notify_available():
        return False
    try:
        proc = subprocess.run(
            ["termux-notification", "--title", str(title),
             "--content", str(body)],
            capture_output=True, text=True, timeout=15)
        if proc.returncode != 0:
            return False
    except Exception:
        return False
    # Vibration 500ms — optional, its failure not cancel notification.
    if _vibrate_available():
        try:
            subprocess.run(["termux-vibrate", "-d", "500"],
                           capture_output=True, text=True, timeout=10)
        except Exception:
            pass
    return True


def cmd_notify(args):
    """Handler command CLI `notify` (for test manual + wiring).

    `args` is namespace argparse with attribute `title` and `body`,
    plus optional `telegram` (bool). If `args.telegram` is True, test
    Telegram via telegram.cmd_telegram (action "test"); if False /
    absent, the old behavior (test system notification).
    Print a short result, return the exit code (0 = sent,
    1 = not available / failed).
    """
    # Test Telegram if requested — lazy import so that notify.py can still
    # be imported if telegram.py is not yet present.
    if getattr(args, "telegram", False):
        try:
            from . import telegram as telegram_mod
        except Exception:
            print(_t("notify_telegram_module_not_available", 'notify: telegram module not available'))
            return 1
        import argparse as _argparse
        test_args = _argparse.Namespace(action="test")
        return telegram_mod.cmd_telegram(test_args)
    title = getattr(args, "title", None) or "wp-audit"
    body = getattr(args, "body", None) or ""
    if notify_finding(title, body):
        print(_t("notify_sent_s", 'notify: sent — %s') % title)
        return 0
    print(_t("notify_system_notification_command_not_a", "notify: system-notification command not available — skipped"))
    return 1


def notify_confirmed_finding(slug, version, finding, finding_dir,
                             log_excerpt=None):
    """Send a notification for a Medium+ lab-confirmed finding.

    Try Telegram first (telegram.notify_finding); if it fails or is not
    configured, fallback to the system-notification notify_finding(title, body)
    with title "wp-audit: <slug>" and body
    "<level> CVSS <score> — <title>".

    Return "telegram" if sent via Telegram, "termux" if
    sent via the system notification, None if both failed/not available.
    NEVER raises.
    """
    try:
        from . import telegram as telegram_mod
    except Exception:
        telegram_mod = None
    if telegram_mod is not None:
        try:
            if telegram_mod.notify_finding(slug, version, finding,
                                           finding_dir,
                                           log_excerpt=log_excerpt):
                return "telegram"
        except Exception:
            pass
    # Fallback best-effort: system notification (not reliable from proot,
    # but tried if available).
    try:
        level = "?"
        score = finding.get("cvss_score") if isinstance(finding, dict) else None
        if isinstance(finding, dict):
            if finding.get("zero_day"):
                level = "Zero Day"
            elif score is not None:
                try:
                    score = float(score)
                    if score >= 9.0:
                        level = "Critical"
                    elif score >= 7.0:
                        level = "High"
                    elif score >= 4.0:
                        level = "Medium"
                    elif score > 0:
                        level = "Low"
                    else:
                        level = "None"
                except (TypeError, ValueError):
                    level = "?"
        title = finding.get("title") if isinstance(finding, dict) else None
        title = title or (finding.get("kind") if isinstance(finding, dict)
                          else None) or "finding"
        body = "%s CVSS %s — %s" % (level, score, title)
        if notify_finding("wp-audit: %s" % slug, body):
            return "termux"
    except Exception:
        pass
    return None


def notify_queue_done(rows):
    """Send the audit queue completion summary.

    Telegram first (telegram.notify_queue_summary); if it fails/not
    configured, fallback to the system notification with a one-line summary.

    `rows` = list dict {slug, version, verdict,
    findings_by_level: {low: n, medium: n, ...}}.
    Return "telegram" | "termux" | None. NEVER raises.
    """
    try:
        from . import telegram as telegram_mod
    except Exception:
        telegram_mod = None
    if telegram_mod is not None:
        try:
            if telegram_mod.notify_queue_summary(rows):
                return "telegram"
        except Exception:
            pass
    try:
        rows = list(rows or [])
        clean = 0
        totals = {}
        for row in rows:
            if str(row.get("verdict") or "").lower() in (
                    "clean", "no finding", "no-finding"):
                clean += 1
            for level, count in (row.get("findings_by_level") or {}).items():
                try:
                    totals[level] = totals.get(level, 0) + int(count)
                except (TypeError, ValueError):
                    continue
        summary = ", ".join("%s: %d" % (level, totals[level])
                            for level in sorted(totals)) or "without finding"
        body = "Queue finished: %d target, %d clean, %s" % (
            len(rows), clean, summary)
        if notify_finding("wp-audit: queue finished", body):
            return "termux"
    except Exception:
        pass
    return None


# ---------------------------------------------------------------------------
# Snippet wiring argparse for coordinator (cli.py)
# ---------------------------------------------------------------------------
# 1) In _split_command() (cli.py), add "notify" to the command token:
#        if tok in ("lab", "theme", "notify"):
#    so that `wp-audit notify --title ... --body ...` not swallowed
#    as slug plugin.
#
# 2) In main(), after the `if command == "lab":` block, add:
#
#        if command == "notify":
#            from . import notify as notify_mod
#            parser = argparse.ArgumentParser(
#                prog="wp-audit notify",
#                description="Send a notification (manual test).")
#            parser.add_argument("--title", default="wp-audit",
#                                help="notification title")
#            parser.add_argument("--body", default="",
#                                help="notification contents")
#            parser.add_argument("--telegram", action="store_true",
#                                help="test Telegram, not the system notification")
#            notify_opts = parser.parse_args(rest)
#            return notify_mod.cmd_notify(notify_opts)
#
# 2b) Command `wp-audit telegram test` (handler telegram.cmd_telegram):
#
#        if command == "telegram":
#            from . import telegram as telegram_mod
#            parser = argparse.ArgumentParser(
#                prog="wp-audit telegram",
#                description="Notification Telegram (test manual).")
#            parser.add_argument("action", choices=["test"], default="test",
#                                nargs="?")
#            tg_opts = parser.parse_args(rest)
#            return telegram_mod.cmd_telegram(tg_opts)
#    ("telegram" also need plus to token command in
#    _split_command() together "notify".)
#
# 3) Usage from coordinator when finding Medium+ lab-confirmed
#    (in run_full_audit, after verdict find decision
#    SUBMIT-CANDIDATE with cvss >= 6.5):
#
#        from . import notify as notify_mod
#        channel = notify_mod.notify_confirmed_finding(
#            slug, version, finding, finding_dir,
#            log_excerpt=log_tail)
#        # channel: "telegram" | "termux" | None
#
#    Queue completion summary (in end queue):
#
#        channel = notify_mod.notify_queue_done(rows)
#        # rows = [{"slug": ..., "version": ..., "verdict": ...,
#        #          "findings_by_level": {"low": 0, "medium": 1, ...}}, ...]


if __name__ == "__main__":
    import sys
    # Test fast manual: python3 -m wpaudit.notify "Title" "Contents"
    title = sys.argv[1] if len(sys.argv) > 1 else "wp-audit"
    body = sys.argv[2] if len(sys.argv) > 2 else "test notification"
    ok = notify_finding(title, body)
    print("notify_finding -> %s (termux-api: %s)"
          % (ok, "exists" if notify_available() else "not present"))
