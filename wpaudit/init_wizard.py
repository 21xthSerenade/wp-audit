"""wp-audit — first-run wizard `wp-audit init` (spec update #8).

Setup interaktif sekali jalan (bisa diulang kapan saja):
  1. lab path / lab URL (default http://127.0.0.1:8080)
  2. Telegram (opsional): token bot + chat ID -> telegram.conf (0600)
  3. severity toggles (default Arief: Low OFF, Medium+ ON)
  4. WPScan token (opsional) -> config.yaml (0600)
  5. install-tools check (tampilkan status, beri perintah install)

Juga dipakai otomatis saat pertama kali menjalankan perintah audit
tanpa config (main() memanggil maybe_first_run_wizard): bila stdin
bukan tty, hanya cetak petunjuk (tidak pernah memblokir).
"""

import os


def _ask(prompt, default=""):
    """input() dengan default (Enter kosong -> default)."""
    suffix = " [%s]" % default if default else ""
    answer = input(prompt + suffix + ": ").strip()
    return answer if answer else default


def _ask_yes_no(prompt, default=True):
    """Tanya ya/tidak; default True -> [Y/n], False -> [y/N]."""
    hint = "Y/n" if default else "y/N"
    answer = input("%s [%s]: " % (prompt, hint)).strip().lower()
    if not answer:
        return default
    return answer in ("y", "ya", "yes", "1", "on")


def run_wizard():
    """Jalankan wizard; kembalikan 0 bila selesai, 2 bila dibatalkan."""
    import sys
    if not sys.stdin.isatty():
        print("wp-audit init: butuh terminal interaktif.")
        return 2
    print("wp-audit init — setup pertama (bisa diulang kapan saja).")
    print("Semua langkah opsional kecuali lab URL — Enter saja untuk "
          "memakai default.")
    print("")

    from .toolconfig import load_tool_config, CONFIG_PATH
    from . import settings as settings_mod
    config = load_tool_config()

    # 1. Lab URL.
    lab_url = _ask("Lab URL WordPress lokal",
                   config.get("lab_url") or "http://127.0.0.1:8080")
    config["lab_url"] = lab_url

    # 2. Telegram (opsional).
    print("")
    print("Telegram (opsional — notifikasi finding + ringkasan queue).")
    print("Buat bot via @BotFather, kirim pesan ke bot, lalu ambil chat ID")
    print("lewat getUpdates. Kosongkan bila belum mau setup.")
    tg_token = _ask("Bot token Telegram (kosong = lewati)", "")
    tg_chat = ""
    if tg_token:
        tg_chat = _ask("Chat ID Telegram", "")
    if tg_token and tg_chat:
        try:
            from . import telegram as tg_mod
            path = tg_mod.config_path()
            parent = os.path.dirname(path)
            if parent:
                os.makedirs(parent, exist_ok=True)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("WP_AUDIT_TG_TOKEN=%s\n" % tg_token)
                fh.write("WP_AUDIT_TG_CHAT_ID=%s\n" % tg_chat)
            os.chmod(path, 0o600)
            print("Telegram config disimpan: %s (mode 0600)" % path)
        except Exception as exc:
            print("Telegram config GAGAL disimpan: %s" % exc)
    else:
        print("Telegram dilewati — bisa diatur nanti (`wp-audit init` "
              "lagi atau isi ~/.config/wp-audit/telegram.conf).")

    # 3. Severity toggles.
    print("")
    print("Fokus severity (default Arief: Low OFF, Medium+ ON).")
    focus = settings_mod.normalize_focus(config.get("severity_focus"))
    for key in settings_mod.SEVERITIES:
        state = "ON" if focus.get(key) else "OFF"
        want = _ask_yes_no("  %s [%s] — aktifkan fokus?"
                           % (key.capitalize(), state),
                           default=bool(focus.get(key)))
        focus[key] = want
    config["severity_focus"] = focus

    # 4. WPScan token (opsional).
    print("")
    print("WPScan token (opsional — gratis 25 req/hari, daftar di "
          "wpscan.com). Tanpa token, Stage 3 melewati WPScan dengan "
          "satu baris catatan.")
    token = _ask("WPScan API token (kosong = lewati)", "")
    if token:
        config["wpscan_token"] = token
        print("WPScan token disimpan di config (mode 0600).")
    else:
        print("WPScan dilewati — Stage 3 akan mencatat skip satu baris.")

    # 5. Bahasa verbose.
    print("")
    lang = _ask("Bahasa verbose (id/en)", config.get("lang") or "id")
    config["lang"] = "en" if lang.strip().lower().startswith("en") else "id"

    # Simpan config.
    settings_mod._write_config_file(CONFIG_PATH, config)
    print("")
    print("Config disimpan: %s (mode 0600)" % CONFIG_PATH)
    print("Fokus severity: %s" % settings_mod.focus_label(focus))

    # 6. install-tools check (hanya status, tidak install otomatis).
    print("")
    print("Cek tool eksternal (Stage 3) — jalankan ini untuk install:")
    print("  bash scripts/install-tools.sh --check    # lihat status")
    print("  bash scripts/install-tools.sh            # install yang kurang")
    try:
        from . import tools as tools_mod
        present = tools_mod.check_tools()
        have = sum(1 for v in present.values() if v)
        print("Status sekarang: %d/%d tool terdeteksi."
              % (have, len(present)))
    except Exception:
        pass
    print("")
    print("Setup selesai. Coba: wp-audit --static-only hello-dolly")
    return 0


def maybe_first_run_wizard():
    """Tawarkan wizard saat pertama kali (config belum ada).

    Dipanggil main() sebelum perintah audit/queue/hunt. Bila config
    sudah ada -> False (tidak ada yang dilakukan). Bila stdin bukan
    tty -> cetak satu baris petunjuk, False. Bila user menolak -> False.
    Mengembalikan True bila wizard dijalankan.
    """
    import sys
    from .toolconfig import CONFIG_PATH
    if os.path.exists(CONFIG_PATH):
        return False
    if not sys.stdin.isatty():
        print("wp-audit: config belum ada — jalankan `wp-audit init` "
              "untuk setup pertama (opsional).")
        return False
    answer = input("wp-audit: ini pertama kali jalan — jalankan setup "
                   "wizard? [Y/n]: ").strip().lower()
    if answer in ("", "y", "ya", "yes"):
        run_wizard()
        return True
    print("Dilewati — jalankan `wp-audit init` kapan saja bila mau setup.")
    return False
