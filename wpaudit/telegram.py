"""wp-audit — Telegram notifications (the PRIMARY notification channel).

The tool runs on Linux; system notifications from container/proot
sessions are unreliable — so the Telegram
bot is the primary notification channel, and the system-notification
fallback is best-effort only (see wpaudit/notify.py).

- `load_config(path=None)` — read the bot token + chat id.
- `telegram_available(config=None)` — True when token+chat id exist.
- `send_message(text, config=None)` — send a text message (cut at 4096).
- `send_document(path, caption=None, config=None)` — send a file.
- `notify_finding(slug, version, finding, finding_dir, log_excerpt=None,
  config=None)` — finding message + upload the finding files.
- `notify_queue_summary(rows, config=None)` — queue-completion summary.
- `cmd_telegram(args)` — CLI handler for `wp-audit telegram test`.

Token security (MUST be read before touching this file):
- Bot token + chat id are NEVER hardcoded, NEVER enter the repo,
  and are NEVER printed to log/stdout/stderr — not even partially.
- Config sources: env WP_AUDIT_TG_TOKEN / WP_AUDIT_TG_CHAT_ID, or the
  file ~/.config/wp-audit/telegram.conf (mode 0600) holding lines
  BOT_TOKEN=... and CHAT_ID=....
- All sending functions NEVER raise: any error -> return False
  (plus one log line to stderr WITHOUT the token).

Respected Bot API limits: messages max 4096 characters, documents max
50 MB, one retry for transient failures (URLError / HTTP 5xx / 429;
on 429, respect the Retry-After header when present, max wait 60 s).

Python 3.8+ stdlib only (urllib). Comments in English.
"""

import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

# Telegram Bot API limits.
MAX_MESSAGE_LEN = 4096
MAX_DOCUMENT_BYTES = 50 * 1024 * 1024  # 50 MB
MAX_RETRY_AFTER = 60  # seconds — never wait longer than this

# Test message for the CLI (auto-deletes — it is a non-finding notice).
TEST_MESSAGE = "wp-audit: Telegram notifications working \u2705"

# Order of finding files uploaded by notify_finding().
FINDING_DOCS = ("poc.md", "documentation.md", "manual-test.md",
                "technique.md")


def config_path():
    """Default Telegram config file path: ~/.config/wp-audit/telegram.conf."""
    return os.path.join(os.path.expanduser("~"), ".config", "wp-audit",
                        "telegram.conf")


def load_config(path=None):
    """Read the Telegram bot token + chat id.

    Priority order:
      (a) env WP_AUDIT_TG_TOKEN / WP_AUDIT_TG_CHAT_ID;
      (b) config file (default ~/.config/wp-audit/telegram.conf) holding
          lines `BOT_TOKEN=...` and `CHAT_ID=...` (`#` comment lines
          and spaces are ignored).

    Returns (token, chat_id) — each None when missing. When the config
    file exists but its permissions are loose (>0600), the file is
    still read and a warning is written to stderr (without the token
    value).

    NEVER prints or returns the token to a log. NEVER raises: every
    read error -> (None, None) for the failing source.
    """
    token = os.environ.get("WP_AUDIT_TG_TOKEN") or None
    chat_id = os.environ.get("WP_AUDIT_TG_CHAT_ID") or None
    if token and chat_id:
        return token, chat_id

    cfg = path or config_path()
    try:
        if os.path.exists(cfg):
            # Warning when the file is loose — the token should be mode 0600.
            try:
                mode = os.stat(cfg).st_mode & 0o777
                if mode & 0o077:
                    sys.stderr.write(
                        "telegram: warning: %s permission %o, "
                        "should be 0600\n" % (cfg, mode))
            except OSError:
                pass
            with open(cfg, "r", encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    if "=" not in line:
                        continue
                    key, _, value = line.partition("=")
                    key = key.strip()
                    value = value.strip().strip('"').strip("'")
                    if key == "BOT_TOKEN" and not token and value:
                        token = value
                    elif key == "CHAT_ID" and not chat_id and value:
                        chat_id = value
    except OSError as exc:
        # File cannot be read — not fatal, return what is available.
        sys.stderr.write("telegram: cannot read %s: %s\n"
                         % (cfg, exc))
    return token, chat_id


def telegram_available(config=None):
    """True when the bot token + chat id are available (env or config file)."""
    if config is not None:
        token = config.get("token") if isinstance(config, dict) else None
        chat_id = config.get("chat_id") if isinstance(config, dict) else None
        if token is None or chat_id is None:
            token, chat_id = load_config()
    else:
        token, chat_id = load_config()
    return bool(token and chat_id)


def _resolve_config(config):
    """Normalise the config argument -> (token, chat_id).

    `config` may be a dict {"token": ..., "chat_id": ...} or None
    (read from env/file). Returns (None, None) when incomplete.
    """
    if config is not None:
        token = config.get("token") if isinstance(config, dict) else None
        chat_id = config.get("chat_id") if isinstance(config, dict) else None
        if token and chat_id:
            return token, chat_id
    return load_config()


def _api_url(token, method):
    """Bot API endpoint URL for one method (the token is never logged)."""
    return "https://api.telegram.org/bot%s/%s" % (token, method)


def _retry_after_seconds(error):
    """Take Retry-After from an HTTP 429 response (seconds, clamped to 0..60)."""
    try:
        raw = error.headers.get("Retry-After") if error.headers else None
        if raw is None:
            return 0
        return max(0, min(MAX_RETRY_AFTER, int(raw)))
    except (TypeError, ValueError):
        return 0


def _post_json(url, body, content_type, timeout=30):
    """One POST to the Bot API, with ONE retry for transient failures.

    Returns the response JSON dict when HTTP 200 and the "ok" field is
    true, or None on failure. URLError / HTTP 5xx / 429 are retried
    once (429 waits for Retry-After when present, max 60 s). Other
    HTTP 4xx (e.g. 401 wrong token) are NOT retried. NEVER raises.
    """
    req = urllib.request.Request(url, data=body,
                                 headers={"Content-Type": content_type},
                                 method="POST")
    for attempt in (0, 1):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                payload = json.loads(resp.read().decode("utf-8", "replace"))
                return payload if payload.get("ok") else None
        except urllib.error.HTTPError as exc:
            # Read enough of the error body for the log message (no token).
            try:
                detail = exc.read().decode("utf-8", "replace")[:200]
            except Exception:
                detail = ""
            if exc.code == 429 and attempt == 0:
                wait = _retry_after_seconds(exc)
                if wait:
                    time.sleep(wait)
                continue
            if exc.code >= 500 and attempt == 0:
                continue
            sys.stderr.write("telegram: HTTP %s: %s\n" % (exc.code, detail))
            return None
        except urllib.error.URLError as exc:
            # Network failure — transient, retry once.
            if attempt == 0:
                continue
            sys.stderr.write("telegram: network failure: %s\n" % exc.reason)
            return None
        except Exception as exc:  # broken JSON, timeout, etc.
            sys.stderr.write("telegram: error: %s\n" % exc)
            return None
    return None


def _post(url, body, content_type, timeout=30):
    """POST to the Bot API — True when the response is ok (_post_json wrapper)."""
    return _post_json(url, body, content_type, timeout=timeout) is not None


def send_message(text, config=None):
    """Send a text message to the configured chat.

    The message is cut to 4096 characters (Bot API limit). Returns True
    when sent, False when not configured or on failure.
    NEVER raises.
    """
    return send_message_full(text, config=config) is not None


def send_message_full(text, config=None):
    """Send a text message; return the message_id (int) or None.

    Same as send_message, but returns the message_id from the Bot API
    response — used by notify_transient for auto-delete.
    """
    token, chat_id = _resolve_config(config)
    if not token or not chat_id:
        return None
    text = str(text or "")
    if not text:
        return None
    if len(text) > MAX_MESSAGE_LEN:
        text = text[:MAX_MESSAGE_LEN]
    data = urllib.parse.urlencode({
        "chat_id": str(chat_id),
        "text": text,
    }).encode("utf-8")
    payload = _post_json(_api_url(token, "sendMessage"), data,
                         "application/x-www-form-urlencoded")
    if not payload:
        return None
    try:
        return int((payload.get("result") or {}).get("message_id"))
    except (TypeError, ValueError):
        return None


def delete_message(message_id, config=None):
    """Delete one message via the Bot API deleteMessage (spec #9 lifecycle).

    Returns True when deleted, False on failure / when not
    configured. NEVER raises — failures are only logged.
    """
    token, chat_id = _resolve_config(config)
    if not token or not chat_id or not message_id:
        return False
    data = urllib.parse.urlencode({
        "chat_id": str(chat_id),
        "message_id": str(message_id),
    }).encode("utf-8")
    return _post(_api_url(token, "deleteMessage"), data,
                 "application/x-www-form-urlencoded")


def _delete_later(message_id, delay_seconds):
    """Delete worker: sleep `delay_seconds`, then delete the message.

    Runs as a separate process (`python3 -m wpaudit.telegram
    delete-later ...`) so the sender is not blocked for 60 seconds.
    """
    try:
        delay = max(0, int(delay_seconds))
    except (TypeError, ValueError):
        delay = 0
    if delay:
        time.sleep(delay)
    if not delete_message(message_id):
        sys.stderr.write("telegram: auto-delete failed for message %s "
                         "(message left in place)\n" % message_id)
    return 0


def _autodelete_seconds(config=None):
    """Auto-delete delay for non-finding notifications (seconds, default 60)."""
    try:
        from . import settings as _settings_mod
        cfg = None
        if isinstance(config, dict):
            cfg = {"telegram_autodelete_seconds":
                   config.get("telegram_autodelete_seconds")}
        return _settings_mod.load_autodelete_seconds(cfg)
    except Exception:
        return 60


def notify_transient(text, delay=None, config=None):
    """Send a NON-FINDING notification that auto-disappears (spec #9).

    Used for: test messages, queue summaries, digests, "audit all"
    notices. The message is sent, then a background process deletes it
    via deleteMessage after `delay` seconds (default from settings
    `telegram_autodelete_seconds`, 60 s; 0 = do not delete).
    Findings NEVER go through here — findings are PERMANENT.

    Returns True when the message was sent (deletion scheduled),
    False when not configured / on failure. NEVER raises and NEVER
    blocks the caller for the delay.
    """
    try:
        message_id = send_message_full(text, config=config)
        if message_id is None:
            return False
        seconds = (_autodelete_seconds(config) if delay is None
                   else int(delay))
        if seconds <= 0:
            return True
        # Separate process: sleep then deleteMessage. start_new_session
        # so this process lives on even after the parent process ends.
        import subprocess
        repo_root = os.path.dirname(os.path.dirname(
            os.path.abspath(__file__)))
        env = dict(os.environ)
        env["PYTHONPATH"] = (repo_root + os.pathsep
                             + env.get("PYTHONPATH", ""))
        try:
            subprocess.Popen(
                [sys.executable, "-m", "wpaudit.telegram", "delete-later",
                 "--message-id", str(message_id),
                 "--after", str(seconds)],
                cwd=repo_root, env=env, start_new_session=True,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except Exception as exc:
            sys.stderr.write("telegram: failed to schedule auto-delete: "
                             "%s (message left in place)\n" % exc)
        return True
    except Exception as exc:
        sys.stderr.write("telegram: notify_transient error: %s\n" % exc)
        return False


def _build_multipart(fields, file_field, filename, file_bytes):
    """Build a multipart/form-data body manually (stdlib only).

    `fields` = dict of text fields, `file_field` = file field name,
    `filename` = file name, `file_bytes` = file contents.
    Returns (content_type, body_bytes).
    """
    boundary = "----wpaudit-%d" % int(time.time() * 1000)
    parts = []
    for key, value in fields.items():
        parts.append(
            ("--%s\r\nContent-Disposition: form-data; name=\"%s\"\r\n\r\n%s\r\n"
             % (boundary, key, value)).encode("utf-8"))
    parts.append(
        ("--%s\r\nContent-Disposition: form-data; name=\"%s\"; "
         "filename=\"%s\"\r\nContent-Type: application/octet-stream\r\n\r\n"
         % (boundary, file_field, filename)).encode("utf-8"))
    parts.append(file_bytes)
    parts.append(("\r\n--%s--\r\n" % boundary).encode("utf-8"))
    body = b"".join(parts)
    return ("multipart/form-data; boundary=%s" % boundary), body


def send_document(path, caption=None, config=None):
    """Send one file as a document to the configured chat.

    Files > 50 MB are refused (return False, Bot API limit). Captions
    are cut to 1024 characters (Bot API caption limit). Returns True
    when sent, False when not configured / file missing / too large /
    on failure. NEVER raises.
    """
    token, chat_id = _resolve_config(config)
    if not token or not chat_id:
        return False
    try:
        size = os.path.getsize(path)
    except OSError as exc:
        sys.stderr.write("telegram: file missing: %s: %s\n" % (path, exc))
        return False
    if size > MAX_DOCUMENT_BYTES:
        sys.stderr.write("telegram: file too large (>50 MB): %s\n" % path)
        return False
    try:
        with open(path, "rb") as fh:
            file_bytes = fh.read()
    except OSError as exc:
        sys.stderr.write("telegram: cannot read %s: %s\n"
                         % (path, exc))
        return False
    fields = {"chat_id": str(chat_id)}
    if caption:
        fields["caption"] = str(caption)[:1024]
    content_type, body = _build_multipart(
        fields, "document", os.path.basename(path), file_bytes)
    return _post(_api_url(token, "sendDocument"), body, content_type,
                 timeout=60)


def _severity_label(finding):
    """Severity label for a finding: Zero Day / Critical / High / Medium / Low."""
    if finding.get("zero_day"):
        return "Zero Day"
    score = finding.get("cvss_score")
    try:
        score = float(score) if score is not None else None
    except (TypeError, ValueError):
        score = None
    if score is None:
        return "Not rated yet"
    if score >= 9.0:
        return "Critical"
    if score >= 7.0:
        return "High"
    if score >= 4.0:
        return "Medium"
    if score > 0:
        return "Low"
    return "None"


def _finding_message(slug, version, finding):
    """NEAT template for the finding message (spec #9 — fixed sections).

    Sections: target, version, finding title, severity + CVSS, impact
    line, strict-gate decision, confidence, file locations (file names
    in the finding folder). No messy dump. All English.
    """
    title = finding.get("title") or finding.get("kind") or "finding"
    level = _severity_label(finding)
    score = finding.get("cvss_score")
    vector = finding.get("cvss_vector") or ""
    impact = (finding.get("impact") or finding.get("hypothesis")
              or finding.get("description") or "")
    decision = finding.get("decision")
    confidence = finding.get("confidence")
    finding_id = finding.get("id") or ""
    lines = [
        "🔍 wp-audit finding — %s %s" % (slug, version),
        "────────────────",
        "Finding: %s%s" % (title, (" [%s]" % finding_id) if finding_id
                           else ""),
        "Severity: %s" % level,
    ]
    if score is not None:
        cvss = "CVSS: %s" % score
        if vector:
            cvss += " (%s)" % vector
        lines.append(cvss)
    if impact:
        first = str(impact).strip().splitlines()[0][:300]
        lines.append("Impact: %s" % first)
    if decision:
        lines.append("Decision: %s" % decision)
    if confidence:
        lines.append("Confidence: %s" % confidence)
    lines.append("Files (in the finding folder):")
    for name in FINDING_DOCS:
        lines.append("  • %s" % name)
    return "\n".join(lines)


def notify_finding(slug, version, finding, finding_dir, log_excerpt=None,
                   config=None):
    """Send a lab-confirmed finding notification via Telegram (PERMANENT).

    The main message uses the neat `_finding_message` template (target,
    version, title, severity + CVSS, impact, decision, confidence,
    file list). Then upload from `finding_dir`, one by one when the
    file exists: poc.md, documentation.md, manual-test.md, technique.md
    (caption = file name). When `log_excerpt` is present, it is sent as
    a second message (cut at 4096).

    The finding + its files are PERMANENT — never auto-deleted.

    Returns True when the main message was sent (a partly failed
    document upload still returns True, but is logged to stderr).
    NEVER raises.
    """
    try:
        message = _finding_message(slug, version, finding)
        if not send_message(message, config=config):
            return False
        # Upload finding documents one by one (failures are only logged).
        if finding_dir:
            for name in FINDING_DOCS:
                doc_path = os.path.join(str(finding_dir), name)
                if os.path.isfile(doc_path):
                    if not send_document(doc_path, caption=name,
                                         config=config):
                        sys.stderr.write(
                            "telegram: failed to upload %s for %s\n"
                            % (name, slug))
        # Verbose log as a second message.
        if log_excerpt:
            excerpt = str(log_excerpt).strip()
            if excerpt:
                if not send_message(excerpt, config=config):
                    sys.stderr.write(
                        "telegram: failed to send log excerpt for %s\n"
                        % slug)
        return True
    except Exception as exc:
        sys.stderr.write("telegram: notify_finding error: %s\n" % exc)
        return False


def notify_queue_summary(rows, config=None):
    """Send a queue-completion summary via Telegram (TRANSIENT).

    Non-finding notification — auto-deleted after the settings delay
    (spec #9 lifecycle). `rows` = list of dicts {slug, version,
    verdict, findings_by_level: {low: n, medium: n, ...}}.
    Short message (English): target count, how many clean, findings
    per level, target list + verdict per row. Cut at 4096 characters.
    Returns True when sent, False on failure.
    NEVER raises.
    """
    try:
        rows = list(rows or [])
        total = len(rows)
        clean = 0
        totals = {}
        lines = ["✅ wp-audit: queue done — %d target%s"
                 % (total, "" if total == 1 else "s")]
        for row in rows:
            verdict = str(row.get("verdict") or "?")
            if verdict.lower() in ("clean", "no finding", "no-finding"):
                clean += 1
            levels = row.get("findings_by_level") or {}
            for level, count in levels.items():
                try:
                    totals[level] = totals.get(level, 0) + int(count)
                except (TypeError, ValueError):
                    continue
            lines.append("%s %s — %s" % (row.get("slug"),
                                         row.get("version") or "", verdict))
        lines.append("Clean: %d/%d" % (clean, total))
        if totals:
            summary = ", ".join(
                "%s: %d" % (level, totals[level])
                for level in sorted(totals))
            lines.append("Findings: %s" % summary)
        else:
            lines.append("Findings: none")
        message = "\n".join(lines)
        return notify_transient(message, config=config)
    except Exception as exc:
        sys.stderr.write("telegram: notify_queue_summary error: %s\n" % exc)
        return False


def cmd_telegram(args):
    """CLI handler for `wp-audit telegram test`.

    `args` is an argparse namespace with an `action` attribute
    ("test"). When configured: send a test message (TRANSIENT —
    auto-deleted after the settings delay, spec #9) and return 0 when
    sent, 1 on failure. When not configured yet: print a short setup
    guide and return 1.
    """
    action = getattr(args, "action", "test")
    if action != "test":
        print("telegram: unknown action: %s" % action)
        return 1
    if not telegram_available():
        print("telegram: not configured.")
        print("Quick setup:")
        print("  1. Create a bot via @BotFather on Telegram, copy the token.")
        print("  2. Send one message to that bot.")
        print("  3. Open https://api.telegram.org/bot<TOKEN>/getUpdates")
        print("     and note the chat id from message.chat.id.")
        print("  4. Write to %s (mode 0600):" % config_path())
        print("       BOT_TOKEN=<bot token>")
        print("       CHAT_ID=<chat id>")
        print("     Or set env WP_AUDIT_TG_TOKEN / WP_AUDIT_TG_CHAT_ID.")
        return 1
    if notify_transient(TEST_MESSAGE):
        print("telegram: test message sent ✅ (auto-deletes after %d "
              "seconds — non-finding notices disappear, findings stay)"
              % _autodelete_seconds())
        return 0
    print("telegram: failed to send test message — check token/chat id")
    return 1


if __name__ == "__main__":
    # Subcommand delete-later: auto-delete worker (called by a
    # background process from notify_transient — do not call manually
    # except for tests).
    #   python3 -m wpaudit.telegram delete-later --message-id N --after S
    _argv = sys.argv[1:]
    if _argv and _argv[0] == "delete-later":
        import argparse
        _parser = argparse.ArgumentParser(prog="wpaudit.telegram "
                                               "delete-later")
        _parser.add_argument("--message-id", required=True)
        _parser.add_argument("--after", type=int, default=60)
        _opts = _parser.parse_args(_argv[1:])
        sys.exit(_delete_later(_opts.message_id, _opts.after))
    # Light self-test: python3 -m wpaudit.telegram
    # Only prints availability status + config path, WITHOUT the token.
    token, chat_id = load_config()
    print("telegram_available: %s" % telegram_available())
    print("config_path: %s" % config_path())
    print("bot token set: %s" % ("yes" if token else "no"))
    print("chat id set: %s" % ("yes" if chat_id else "no"))
