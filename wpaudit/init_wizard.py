"""wp-audit — first-run wizard `wp-audit init` (spec update #8).

One-shot interactive setup (repeatable any time):
  1. lab path / lab URL (default http://127.0.0.1:8080)
  2. Telegram (optional): bot token + chat ID -> telegram.conf (0600)
  3. severity toggles (repo default: ALL ON — set your own focus)
  4. WPScan token (optional) -> config.yaml (0600)
  5. install-tools check (show status, give the install command)

Also used automatically on the first run of an audit command
without config (main() calls maybe_first_run_wizard): when stdin
is not a tty, only print instructions (never blocks).
"""

import os


def _ask(prompt, default=""):
    """input() with a default (empty Enter -> default)."""
    suffix = " [%s]" % default if default else ""
    answer = input(prompt + suffix + ": ").strip()
    return answer if answer else default


def _ask_yes_no(prompt, default=True):
    """Ask yes/no; default True -> [Y/n], False -> [y/N]."""
    hint = "Y/n" if default else "y/N"
    answer = input("%s [%s]: " % (prompt, hint)).strip().lower()
    if not answer:
        return default
    return answer in ("y", "yes", "1", "on")


def run_wizard():
    """Run the wizard; return 0 when done, 2 when cancelled."""
    import sys
    if not sys.stdin.isatty():
        print("wp-audit init: needs an interactive terminal.")
        return 2
    print("wp-audit init — first setup (repeatable any time).")
    print("All steps are optional except the lab URL — just press "
          "Enter to use the defaults.")
    print("")

    from .toolconfig import load_tool_config, CONFIG_PATH
    from . import settings as settings_mod
    config = load_tool_config()

    # 1. Lab URL.
    lab_url = _ask("Local WordPress lab URL",
                   config.get("lab_url") or "http://127.0.0.1:8080")
    config["lab_url"] = lab_url

    # 2. Telegram (opsional).
    print("")
    print("Telegram (optional — finding notifications + queue summary).")
    print("Create a bot via @BotFather, send a message to the bot, then get the chat ID")
    print("via getUpdates. Leave empty if you do not want to set it up yet.")
    tg_token = _ask("Telegram bot token (empty = skip)", "")
    tg_chat = ""
    if tg_token:
        tg_chat = _ask("Telegram chat ID", "")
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
            print("Telegram config saved: %s (mode 0600)" % path)
        except Exception as exc:
            print("Telegram config FAILED to save: %s" % exc)
    else:
        print("Telegram skipped — can be set up later (run `wp-audit init` "
              "again or fill in ~/.config/wp-audit/telegram.conf).")

    # 3. Severity toggles.
    print("")
    print("Severity focus (repo default: ALL ON — set your own focus).")
    focus = settings_mod.normalize_focus(config.get("severity_focus"))
    for key in settings_mod.SEVERITIES:
        state = "ON" if focus.get(key) else "OFF"
        want = _ask_yes_no("  %s [%s] — enable focus?"
                           % (key.capitalize(), state),
                           default=bool(focus.get(key)))
        focus[key] = want
    config["severity_focus"] = focus

    # 4. WPScan token (opsional).
    print("")
    print("WPScan token (optional — free 25 req/day, sign up at "
          "wpscan.com). Without a token, Stage 3 skips WPScan with "
          "a one-line note.")
    token = _ask("WPScan API token (empty = skip)", "")
    if token:
        config["wpscan_token"] = token
        print("WPScan token saved in config (mode 0600).")
    else:
        print("WPScan skipped — Stage 3 will record a one-line skip.")

    # 5. Verbose language.
    print("")
    lang = _ask("Verbose language (id/en)", config.get("lang") or "id")
    config["lang"] = "en" if lang.strip().lower().startswith("en") else "id"

    # Save config.
    settings_mod._write_config_file(CONFIG_PATH, config)
    print("")
    print("Config saved: %s (mode 0600)" % CONFIG_PATH)
    print("Severity focus: %s" % settings_mod.focus_label(focus))

    # 6. install-tools check (status only, no automatic install).
    print("")
    print("External tool check (Stage 3) — run this to install:")
    print("  bash scripts/install-tools.sh --check    # see status")
    print("  bash scripts/install-tools.sh            # install what is missing")
    try:
        from . import tools as tools_mod
        present = tools_mod.check_tools()
        have = sum(1 for v in present.values() if v)
        print("Current status: %d/%d tools detected."
              % (have, len(present)))
    except Exception:
        pass
    print("")
    print("Setup done. Try: wp-audit --static-only hello-dolly")
    return 0


def maybe_first_run_wizard():
    """Offer the wizard on first run (no config yet).

    Called by main() before the audit/queue/hunt commands. When config
    already exists -> False (nothing done). When stdin is not a
    tty -> print one line of instructions, False. When the user
    declines -> False. Returns True when the wizard ran.
    """
    import sys
    from .toolconfig import CONFIG_PATH
    if os.path.exists(CONFIG_PATH):
        return False
    if not sys.stdin.isatty():
        print("wp-audit: no config yet — run `wp-audit init` "
              "for first setup (optional).")
        return False
    answer = input("wp-audit: first run — run the setup "
                   "wizard? [Y/n]: ").strip().lower()
    if answer in ("", "y", "yes"):
        run_wizard()
        return True
    print("Skipped — run `wp-audit init` any time to set up.")
    return False
