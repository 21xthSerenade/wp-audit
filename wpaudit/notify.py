"""wp-audit — notifikasi (Telegram UTAMA, Termux fallback).

Dipakai koordinator saat sebuah finding Medium+ sudah lab-confirmed:
getar + notifikasi di HP supaya Arief langsung tahu tanpa menatap log.

Jalur utama: bot Telegram (wpaudit/telegram.py). Runtime utama sekarang
Ubuntu via proot-distro di HP Arief, dan `termux-notification` dari
proot TIDAK ANDAL — jadi termux-notification hanya BEST-EFFORT
fallback bila Telegram tidak terkonfigurasi / gagal kirim.

- `notify_available()` — cek apakah `termux-notification` ada di PATH.
- `notify_finding(title, body)` — kirim notifikasi Termux + getar 500ms
  bila termux-api tersedia; bila tidak ada, diam-diam return False.
- `notify_confirmed_finding(slug, version, finding, finding_dir,
  log_excerpt=None)` — Telegram dulu, fallback Termux; return
  "telegram" | "termux" | None.
- `notify_queue_done(rows)` — ringkasan antrean; Telegram dulu,
  fallback Termux; return "telegram" | "termux" | None.
- `cmd_notify(args)` — handler perintah CLI `notify` (test manual).

Prinsip: fungsi ini TIDAK PERNAH crash dan TIDAK PERNAH print error
keras. Di VM (tanpa termux-api dan tanpa config Telegram) ia hanya
return False/None — audit tetap jalan. Notifikasi itu pelengkap,
bukan bagian kritis pipeline.

Python 3.8+ stdlib saja. Komentar Bahasa Indonesia.
"""

import shutil
import subprocess


def notify_available():
    """True bila `termux-notification` ada di PATH (termux-api terpasang)."""
    return shutil.which("termux-notification") is not None


def _vibrate_available():
    """True bila `termux-vibrate` ada di PATH."""
    return shutil.which("termux-vibrate") is not None


def notify_finding(title, body):
    """Kirim notifikasi Termux + getar bila termux-api tersedia.

    - Menjalankan `termux-notification --title <title> --content <body>`
      lalu `termux-vibrate -d 500` bila `termux-vibrate` ada.
    - Mengembalikan True bila notifikasi berhasil dikirim, False bila
      termux-api tidak ada atau pengiriman gagal.
    - TIDAK PERNAH raise: semua error ditelan diam-diam (return False).
      Alasan: notifikasi hanya pelengkap; kegagalannya tidak boleh
      menggagalkan audit atau membanjiri log dengan error.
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
    # Getar 500ms — opsional, kegagalannya tidak membatalkan notifikasi.
    if _vibrate_available():
        try:
            subprocess.run(["termux-vibrate", "-d", "500"],
                           capture_output=True, text=True, timeout=10)
        except Exception:
            pass
    return True


def cmd_notify(args):
    """Handler perintah CLI `notify` (untuk test manual + wiring).

    `args` adalah namespace argparse dengan atribut `title` dan `body`,
    plus opsional `telegram` (bool). Bila `args.telegram` True, tes
    Telegram via telegram.cmd_telegram (action "test"); bila False /
    absen, perilaku lama (tes termux).
    Mencetak hasil singkat, mengembalikan kode keluar (0 = terkirim,
    1 = tidak tersedia / gagal).
    """
    # Tes Telegram bila diminta — import lazy supaya notify.py tetap
    # bisa diimpor bila telegram.py belum ada.
    if getattr(args, "telegram", False):
        try:
            from . import telegram as telegram_mod
        except Exception:
            print("notify: modul telegram tidak tersedia")
            return 1
        import argparse as _argparse
        test_args = _argparse.Namespace(action="test")
        return telegram_mod.cmd_telegram(test_args)
    title = getattr(args, "title", None) or "wp-audit"
    body = getattr(args, "body", None) or ""
    if notify_finding(title, body):
        print("notify: terkirim — %s" % title)
        return 0
    print("notify: termux-api tidak tersedia (bukan Termux?) — dilewati")
    return 1


def notify_confirmed_finding(slug, version, finding, finding_dir,
                             log_excerpt=None):
    """Kirim notifikasi finding Medium+ lab-confirmed.

    Coba Telegram dulu (telegram.notify_finding); bila gagal atau tidak
    terkonfigurasi, fallback ke termux notify_finding(title, body)
    dengan title "wp-audit: <slug>" dan body
    "<level> CVSS <skor> — <judul>".

    Mengembalikan "telegram" bila terkirim via Telegram, "termux" bila
    terkirim via Termux, None bila keduanya gagal/tidak tersedia.
    TIDAK PERNAH raise.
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
    # Fallback best-effort: Termux (tidak andal dari proot, tapi gratis
    # dicoba bila tersedia).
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
    """Kirim ringkasan selesai antrean audit.

    Telegram dulu (telegram.notify_queue_summary); bila gagal/tidak
    terkonfigurasi, fallback ke termux dengan ringkasan satu baris.

    `rows` = list dict {slug, version, verdict,
    findings_by_level: {low: n, medium: n, ...}}.
    Mengembalikan "telegram" | "termux" | None. TIDAK PERNAH raise.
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
                            for level in sorted(totals)) or "tanpa temuan"
        body = "Antrean selesai: %d target, %d clean, %s" % (
            len(rows), clean, summary)
        if notify_finding("wp-audit: antrean selesai", body):
            return "termux"
    except Exception:
        pass
    return None


# ---------------------------------------------------------------------------
# Snippet wiring argparse untuk koordinator (cli.py)
# ---------------------------------------------------------------------------
# 1) Di _split_command() (cli.py), tambah "notify" ke token perintah:
#        if tok in ("lab", "theme", "notify"):
#    supaya `wp-audit notify --title ... --body ...` tidak ditelan
#    sebagai slug plugin.
#
# 2) Di main(), setelah blok `if command == "lab":`, tambah:
#
#        if command == "notify":
#            from . import notify as notify_mod
#            parser = argparse.ArgumentParser(
#                prog="wp-audit notify",
#                description="Kirim notifikasi (test manual).")
#            parser.add_argument("--title", default="wp-audit",
#                                help="judul notifikasi (Termux)")
#            parser.add_argument("--body", default="",
#                                help="isi notifikasi (Termux)")
#            parser.add_argument("--telegram", action="store_true",
#                                help="tes Telegram, bukan Termux")
#            notify_opts = parser.parse_args(rest)
#            return notify_mod.cmd_notify(notify_opts)
#
# 2b) Perintah `wp-audit telegram test` (handler telegram.cmd_telegram):
#
#        if command == "telegram":
#            from . import telegram as telegram_mod
#            parser = argparse.ArgumentParser(
#                prog="wp-audit telegram",
#                description="Notifikasi Telegram (test manual).")
#            parser.add_argument("action", choices=["test"], default="test",
#                                nargs="?")
#            tg_opts = parser.parse_args(rest)
#            return telegram_mod.cmd_telegram(tg_opts)
#    ("telegram" juga perlu ditambah ke token perintah di
#    _split_command() bersama "notify".)
#
# 3) Pemakaian dari koordinator saat finding Medium+ lab-confirmed
#    (di run_full_audit, setelah verdict menemukan keputusan
#    SUBMIT-CANDIDATE dengan cvss >= 6.5):
#
#        from . import notify as notify_mod
#        channel = notify_mod.notify_confirmed_finding(
#            slug, version, finding, finding_dir,
#            log_excerpt=log_tail)
#        # channel: "telegram" | "termux" | None
#
#    Ringkasan selesai antrean (di akhir queue):
#
#        channel = notify_mod.notify_queue_done(rows)
#        # rows = [{"slug": ..., "version": ..., "verdict": ...,
#        #          "findings_by_level": {"low": 0, "medium": 1, ...}}, ...]


if __name__ == "__main__":
    import sys
    # Tes cepat manual: python3 -m wpaudit.notify "Judul" "Isi"
    title = sys.argv[1] if len(sys.argv) > 1 else "wp-audit"
    body = sys.argv[2] if len(sys.argv) > 2 else "test notifikasi"
    ok = notify_finding(title, body)
    print("notify_finding -> %s (termux-api: %s)"
          % (ok, "ada" if notify_available() else "tidak ada"))
