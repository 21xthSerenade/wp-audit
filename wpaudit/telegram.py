"""wp-audit — notifikasi Telegram (notifikasi UTAMA).

Runtime utama sekarang Ubuntu via proot-distro di HP Arief, dan
`termux-notification` dari proot tidak andal — jadi bot Telegram adalah
jalur notifikasi utama, dan termux-notification hanya fallback
best-effort (lihat wpaudit/notify.py).

- `load_config(path=None)` — baca token bot + chat id.
- `telegram_available(config=None)` — True bila token+chat id ada.
- `send_message(text, config=None)` — kirim pesan teks (potong 4096).
- `send_document(path, caption=None, config=None)` — kirim file.
- `notify_finding(slug, version, finding, finding_dir, log_excerpt=None,
  config=None)` — pesan finding + upload file-file finding.
- `notify_queue_summary(rows, config=None)` — ringkasan selesai antrean.
- `cmd_telegram(args)` — handler CLI `wp-audit telegram test`.

Keamanan token (WAJIB dibaca sebelum menyentuh file ini):
- Token bot + chat id TIDAK PERNAH hardcoded, TIDAK PERNAH masuk repo,
  dan TIDAK PERNAH dicetak ke log/stdout/stderr — bahkan sebagian.
- Sumber config: env WP_AUDIT_TG_TOKEN / WP_AUDIT_TG_CHAT_ID, atau file
  ~/.config/wp-audit/telegram.conf (mode 0600) berisi baris
  BOT_TOKEN=... dan CHAT_ID=....
- Semua fungsi pengirim TIDAK PERNAH raise: error apa pun -> return False
  (plus satu baris log ke stderr TANPA token).

Batas Bot API yang dihormati: pesan maks 4096 karakter, dokumen maks
50 MB, retry sekali untuk kegagalan transient (URLError / HTTP 5xx /
429; bila 429, hormati header Retry-After bila ada, maks tunggu 60 dtk).

Python 3.8+ stdlib saja (urllib). Komentar Bahasa Indonesia.
"""

import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

# Batas Bot API Telegram.
MAX_MESSAGE_LEN = 4096
MAX_DOCUMENT_BYTES = 50 * 1024 * 1024  # 50 MB
MAX_RETRY_AFTER = 60  # detik — jangan tunggu lebih lama dari ini

# Test message for the CLI (auto-deletes — it is a non-finding notice).
TEST_MESSAGE = "wp-audit: Telegram notifications working \u2705"

# Urutan file finding yang diupload oleh notify_finding().
FINDING_DOCS = ("poc.md", "documentation.md", "manual-test.md",
                "technique.md")


def config_path():
    """Path default file config Telegram: ~/.config/wp-audit/telegram.conf."""
    return os.path.join(os.path.expanduser("~"), ".config", "wp-audit",
                        "telegram.conf")


def load_config(path=None):
    """Baca token bot + chat id Telegram.

    Urutan prioritas:
      (a) env WP_AUDIT_TG_TOKEN / WP_AUDIT_TG_CHAT_ID;
      (b) file config (default ~/.config/wp-audit/telegram.conf) berisi
          baris `BOT_TOKEN=...` dan `CHAT_ID=...` (baris `#` komentar
          dan spasi diabaikan).

    Mengembalikan (token, chat_id) — masing-masing None bila tidak ada.
    Bila file config ada tapi permission-nya longgar (>0600), file tetap
    dibaca dan peringatan ditulis ke stderr (tanpa nilai token).

    TIDAK PERNAH mencetak atau mengembalikan token ke log. TIDAK PERNAH
    raise: semua error baca -> (None, None) untuk sumber yang gagal.
    """
    token = os.environ.get("WP_AUDIT_TG_TOKEN") or None
    chat_id = os.environ.get("WP_AUDIT_TG_CHAT_ID") or None
    if token and chat_id:
        return token, chat_id

    cfg = path or config_path()
    try:
        if os.path.exists(cfg):
            # Peringatan bila file longgar — token sebaiknya mode 0600.
            try:
                mode = os.stat(cfg).st_mode & 0o777
                if mode & 0o077:
                    sys.stderr.write(
                        "telegram: peringatan: %s permission %o, "
                        "sebaiknya 0600\n" % (cfg, mode))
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
        # File tidak bisa dibaca — bukan fatal, kembalikan apa yang ada.
        sys.stderr.write("telegram: tidak bisa membaca %s: %s\n"
                         % (cfg, exc))
    return token, chat_id


def telegram_available(config=None):
    """True bila token bot + chat id tersedia (env atau file config)."""
    if config is not None:
        token = config.get("token") if isinstance(config, dict) else None
        chat_id = config.get("chat_id") if isinstance(config, dict) else None
        if token is None or chat_id is None:
            token, chat_id = load_config()
    else:
        token, chat_id = load_config()
    return bool(token and chat_id)


def _resolve_config(config):
    """Normalisasi argumen config -> (token, chat_id).

    `config` boleh berupa dict {"token": ..., "chat_id": ...} atau None
    (baca dari env/file). Mengembalikan (None, None) bila tidak lengkap.
    """
    if config is not None:
        token = config.get("token") if isinstance(config, dict) else None
        chat_id = config.get("chat_id") if isinstance(config, dict) else None
        if token and chat_id:
            return token, chat_id
    return load_config()


def _api_url(token, method):
    """URL endpoint Bot API untuk satu method (token tidak pernah dilog)."""
    return "https://api.telegram.org/bot%s/%s" % (token, method)


def _retry_after_seconds(error):
    """Ambil Retry-After dari respons HTTP 429 (detik, dibatasi 0..60)."""
    try:
        raw = error.headers.get("Retry-After") if error.headers else None
        if raw is None:
            return 0
        return max(0, min(MAX_RETRY_AFTER, int(raw)))
    except (TypeError, ValueError):
        return 0


def _post_json(url, body, content_type, timeout=30):
    """POST sekali ke Bot API, dengan SATU retry untuk gagal transient.

    Mengembalikan dict JSON respons bila HTTP 200 dan field "ok" true,
    atau None bila gagal. URLError / HTTP 5xx / 429 di-retry sekali
    (429 menunggu Retry-After bila ada, maks 60 dtk). HTTP 4xx lain
    (mis. 401 token salah) TIDAK di-retry. TIDAK PERNAH raise.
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
            # Baca body error secukupnya untuk pesan log (tanpa token).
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
            # Gagal jaringan — transient, retry sekali.
            if attempt == 0:
                continue
            sys.stderr.write("telegram: gagal jaringan: %s\n" % exc.reason)
            return None
        except Exception as exc:  # JSON rusak, timeout, dsb.
            sys.stderr.write("telegram: error: %s\n" % exc)
            return None
    return None


def _post(url, body, content_type, timeout=30):
    """POST ke Bot API — True bila respons ok (wrapper _post_json)."""
    return _post_json(url, body, content_type, timeout=timeout) is not None


def send_message(text, config=None):
    """Kirim pesan teks ke chat yang dikonfigurasi.

    Pesan dipotong ke 4096 karakter (batas Bot API). Mengembalikan True
    bila terkirim, False bila tidak terkonfigurasi atau gagal.
    TIDAK PERNAH raise.
    """
    return send_message_full(text, config=config) is not None


def send_message_full(text, config=None):
    """Kirim pesan teks; kembalikan message_id (int) atau None.

    Sama seperti send_message, tapi mengembalikan message_id dari
    respons Bot API — dipakai notify_transient untuk auto-delete.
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
    """Hapus satu pesan via Bot API deleteMessage (spec #9 lifecycle).

    Mengembalikan True bila terhapus, False bila gagal/tidak
    terkonfigurasi. TIDAK PERNAH raise — kegagalan hanya dicatat.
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
    """Worker delete: tidur `delay_seconds`, lalu hapus pesan.

    Dijalankan sebagai proses terpisah (`python3 -m wpaudit.telegram
    delete-later ...`) supaya pengirim tidak diblokir 60 detik.
    """
    try:
        delay = max(0, int(delay_seconds))
    except (TypeError, ValueError):
        delay = 0
    if delay:
        time.sleep(delay)
    if not delete_message(message_id):
        sys.stderr.write("telegram: auto-delete gagal untuk message %s "
                         "(pesan dibiarkan)\n" % message_id)
    return 0


def _autodelete_seconds(config=None):
    """Delay auto-delete notifikasi non-finding (detik, default 60)."""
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
    """Kirim notifikasi NON-FINDING yang auto-hilang (spec #9).

    Dipakai untuk: pesan tes, ringkasan antrean, digest, notice
    "audit all". Pesan dikirim, lalu proses latar belakang menghapusnya
    via deleteMessage setelah `delay` detik (default dari settings
    `telegram_autodelete_seconds`, 60 dtk; 0 = jangan hapus).
    Finding TIDAK PERNAH lewat sini — finding PERMANEN.

    Mengembalikan True bila pesan terkirim (penghapusan dijadwalkan),
    False bila tidak terkonfigurasi/gagal. TIDAK PERNAH raise dan
    TIDAK PERNAH memblokir pemanggil selama delay.
    """
    try:
        message_id = send_message_full(text, config=config)
        if message_id is None:
            return False
        seconds = (_autodelete_seconds(config) if delay is None
                   else int(delay))
        if seconds <= 0:
            return True
        # Proses terpisah: tidur lalu deleteMessage. start_new_session
        # supaya proses ini hidup walau proses induk selesai.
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
            sys.stderr.write("telegram: gagal menjadwalkan auto-delete: "
                             "%s (pesan dibiarkan)\n" % exc)
        return True
    except Exception as exc:
        sys.stderr.write("telegram: notify_transient error: %s\n" % exc)
        return False


def _build_multipart(fields, file_field, filename, file_bytes):
    """Bangun body multipart/form-data manual (stdlib saja).

    `fields` = dict field teks, `file_field` = nama field file,
    `filename` = nama file, `file_bytes` = isi file.
    Mengembalikan (content_type, body_bytes).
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
    """Kirim satu file sebagai dokumen ke chat yang dikonfigurasi.

    File > 50 MB ditolak (return False, batas Bot API). Caption
    dipotong ke 1024 karakter (batas caption Bot API). Mengembalikan
    True bila terkirim, False bila tidak terkonfigurasi / file tidak
    ada / terlalu besar / gagal. TIDAK PERNAH raise.
    """
    token, chat_id = _resolve_config(config)
    if not token or not chat_id:
        return False
    try:
        size = os.path.getsize(path)
    except OSError as exc:
        sys.stderr.write("telegram: file tidak ada: %s: %s\n" % (path, exc))
        return False
    if size > MAX_DOCUMENT_BYTES:
        sys.stderr.write("telegram: file terlalu besar (>50 MB): %s\n" % path)
        return False
    try:
        with open(path, "rb") as fh:
            file_bytes = fh.read()
    except OSError as exc:
        sys.stderr.write("telegram: tidak bisa membaca %s: %s\n"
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
    """Label severity dari finding: Zero Day / Critical / High / Medium / Low."""
    if finding.get("zero_day"):
        return "Zero Day"
    score = finding.get("cvss_score")
    try:
        score = float(score) if score is not None else None
    except (TypeError, ValueError):
        score = None
    if score is None:
        return "Belum dinilai"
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
    """Template RAPI untuk pesan finding (spec #9 — fixed sections).

    Sections: target, version, finding title, severity + CVSS, impact
    line, strict-gate decision, confidence, file locations (nama file
    di folder finding). Tidak ada dump berantakan. Semua English.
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
    """Kirim notifikasi finding lab-confirmed via Telegram (PERMANENT).

    Pesan utama memakai template rapi `_finding_message` (target,
    versi, judul, severity + CVSS, impact, decision, confidence,
    daftar file). Lalu upload dari `finding_dir`, satu per satu bila
    file ada: poc.md, documentation.md, manual-test.md, technique.md
    (caption = nama file). Bila `log_excerpt` ada, dikirim sebagai
    pesan kedua (potong 4096).

    Finding + file-file-nya PERMANEN — tidak pernah auto-hapus.

    Mengembalikan True bila pesan utama terkirim (upload dokumen yang
    gagal sebagian tetap True, tapi dicatat ke stderr).
    TIDAK PERNAH raise.
    """
    try:
        message = _finding_message(slug, version, finding)
        if not send_message(message, config=config):
            return False
        # Upload dokumen finding satu per satu (kegagalan dicatat saja).
        if finding_dir:
            for name in FINDING_DOCS:
                doc_path = os.path.join(str(finding_dir), name)
                if os.path.isfile(doc_path):
                    if not send_document(doc_path, caption=name,
                                         config=config):
                        sys.stderr.write(
                            "telegram: gagal upload %s untuk %s\n"
                            % (name, slug))
        # Log verbose sebagai pesan kedua.
        if log_excerpt:
            excerpt = str(log_excerpt).strip()
            if excerpt:
                if not send_message(excerpt, config=config):
                    sys.stderr.write(
                        "telegram: gagal kirim log excerpt untuk %s\n"
                        % slug)
        return True
    except Exception as exc:
        sys.stderr.write("telegram: notify_finding error: %s\n" % exc)
        return False


def notify_queue_summary(rows, config=None):
    """Kirim ringkasan selesai antrean audit via Telegram (TRANSIENT).

    Non-finding notification — auto-hapus setelah delay settings
    (spec #9 lifecycle). `rows` = list dict {slug, version, verdict,
    findings_by_level: {low: n, medium: n, ...}}.
    Pesan ringkas (English): jumlah target, berapa clean, temuan per
    level, daftar target + verdict per baris. Potong 4096 karakter.
    Mengembalikan True bila terkirim, False bila gagal.
    TIDAK PERNAH raise.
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
    """Handler perintah CLI `wp-audit telegram test`.

    `args` adalah namespace argparse dengan atribut `action` ("test").
    Bila terkonfigurasi: kirim pesan tes (TRANSIENT — auto-hapus
    setelah delay settings, spec #9) dan return 0 bila terkirim,
    1 bila gagal. Bila belum terkonfigurasi: cetak petunjuk setup
    singkat dan return 1.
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
    # Subcommand delete-later: worker auto-delete (dipanggil proses
    # latar oleh notify_transient — jangan panggil manual kecuali tes).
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
    # Self-test ringan: python3 -m wpaudit.telegram
    # Hanya mencetak status ketersediaan + path config, TANPA token.
    token, chat_id = load_config()
    print("telegram_available: %s" % telegram_available())
    print("config_path: %s" % config_path())
    print("bot token set: %s" % ("yes" if token else "no"))
    print("chat id set: %s" % ("yes" if chat_id else "no"))
