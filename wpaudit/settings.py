"""wp-audit — pengaturan fokus severity (spec update #8).

Aturan audit di dalam tool ini DILONGGARKAN (spec #8): tidak ada lagi
gate 100K+ installs atau gate severity yang memblokir target/temuan
secara keras. Sebagai gantinya, pengaturan fokus severity menentukan
APA yang jadi fokus tool:

- hunt ranking: target yang riwayat CVE-nya hanya di bawah severity
  yang diaktifkan akan berperingkat lebih rendah;
- probe priority: probe dengan severity yang diaktifkan dijalankan
  lebih dulu;
- findings: ditampilkan sebagai "in-focus" vs "parked (di luar fokus
  severity)" — tampilannya saja, bukan penghapusan; strict gate
  submission Patchstack tetap jalan seperti biasa.

Default repo (spec #9): SEMUA severity ON (Low/Medium/High/Critical/
Zero Day). Repo ini publik — default harus masuk akal untuk semua
orang. Arief sendiri mematikan Low di config pribadinya (bukan di
repo): Low OFF, Medium+ ON. Pengaturan tinggal di file config tool
(~/.config/wp-audit/config.yaml, kunci `severity_focus`) dan bisa
diubah lewat `wp-audit settings` (menu interaktif), `wp-audit settings
show`, `wp-audit settings reset`, atau override per-run
`--severity medium+`.

Pengaturan lain di sini (spec #9):
- `no_rate_limit` (default True = tanpa rate limit; lab default
  localhost jadi throttling tidak diperlukan; dengan
  --allow-remote-lab toggle ini DIPAKSA OFF — rate limit menyala);
- `telegram_autodelete_seconds` (default 60): notifikasi non-finding
  (tes, ringkasan antrean, digest) dihapus otomatis setelah sekian
  detik; finding PERMANEN, tidak pernah dihapus;
- `language` ("en" default | "id"): "en" = semuanya English; "id" =
  HANYA verbose log + menu + manual-test.md yang jadi Indonesia,
  sisanya (report, dokumentasi, PoC, technique, pesan finding) tetap
  English.
"""

import copy

SEVERITIES = ["low", "medium", "high", "critical", "zero-day"]

# Default repo (spec #9): SEMUA severity ON. Arief mematikan Low di
# config pribadinya sendiri (bukan di repo).
DEFAULT_FOCUS = {
    "low": True,
    "medium": True,
    "high": True,
    "critical": True,
    "zero-day": True,
}

# Rate-limit toggle (spec #9): True = TANPA rate limit (default,
# karena lab default adalah localhost). False = rate limit menyala.
# Dengan --allow-remote-lab toggle ini DIPAKSA False (keamanan).
DEFAULT_NO_RATE_LIMIT = True

# Tactic budget (spec #11): jumlah taktik maksimum per audit dari
# mutation engine — default puluhan ribu (range 10.000–99.999, bukan
# cap 10 ribu). Override per-run: --tactics N / --tactics max.
DEFAULT_TACTICS_BUDGET = 50000
TACTICS_BUDGET_MAX = 99999

# Notifikasi Telegram non-finding auto-hapus setelah N detik (spec #9).
DEFAULT_AUTODELETE_SECONDS = 60

# Bahasa tool (spec #9): "en" default; "id" hanya mengubah verbose
# log + menu + manual-test.md, sisanya tetap English.
DEFAULT_LANGUAGE = "en"

# Urutan severity untuk perbandingan "medium+" (dan seterusnya).
_SEVERITY_ORDER = ["low", "medium", "high", "critical", "zero-day"]

# Nama severity CVSS (dari cvss.severity) -> kunci fokus.
_CVSS_SEVERITY_MAP = {
    "none": "low",
    "low": "low",
    "medium": "medium",
    "high": "high",
    "critical": "critical",
}


def default_focus():
    """Salinan baru default fokus Arief."""
    return copy.deepcopy(DEFAULT_FOCUS)


def normalize_focus(raw):
    """Normalisasi dict fokus apa pun menjadi 5 kunci boolean.

    Kunci tak dikenal dibuang; kunci hilang diisi default; nilai
    non-bool dipaksa bool. Tidak pernah raise.
    """
    focus = default_focus()
    if isinstance(raw, dict):
        for key in SEVERITIES:
            if key in raw:
                focus[key] = bool(raw[key])
    return focus


def load_focus(config=None):
    """Ambil fokus efektif dari config tool (atau default).

    ``config`` dict hasil effective_config(); bila None, baca dari
    toolconfig langsung (import lokal supaya modul ini tidak bergantung
    pada urutan import).
    """
    if config is None:
        try:
            from .toolconfig import load_tool_config
            config = load_tool_config()
        except Exception:
            return default_focus()
    return normalize_focus(config.get("severity_focus"))


def load_no_rate_limit(config=None):
    """True bila rate limit MATI (default True = tanpa rate limit).

    Kunci config: `no_rate_limit`. Nilai hilang/bukan bool -> default.
    """
    if config is None:
        try:
            from .toolconfig import load_tool_config
            config = load_tool_config()
        except Exception:
            return DEFAULT_NO_RATE_LIMIT
    value = config.get("no_rate_limit", DEFAULT_NO_RATE_LIMIT)
    return bool(value) if isinstance(value, bool) else DEFAULT_NO_RATE_LIMIT


def load_autodelete_seconds(config=None):
    """Detik sebelum notifikasi Telegram non-finding auto-dihapus.

    Kunci config: `telegram_autodelete_seconds` (default 60). 0 =
    jangan auto-hapus. Nilai tidak valid -> default.
    """
    if config is None:
        try:
            from .toolconfig import load_tool_config
            config = load_tool_config()
        except Exception:
            return DEFAULT_AUTODELETE_SECONDS
    try:
        value = int(config.get("telegram_autodelete_seconds",
                               DEFAULT_AUTODELETE_SECONDS))
    except (TypeError, ValueError):
        return DEFAULT_AUTODELETE_SECONDS
    return max(0, value)


def load_language(config=None):
    """Bahasa tool: "en" (default) atau "id".

    Kunci config: `language` (baru, spec #9); `lang` lama tetap dibaca
    sebagai alias bila `language` tidak ada.
    """
    if config is None:
        try:
            from .toolconfig import load_tool_config
            config = load_tool_config()
        except Exception:
            return DEFAULT_LANGUAGE
    value = config.get("language", config.get("lang", DEFAULT_LANGUAGE))
    text = str(value or "").strip().lower()
    return "id" if text.startswith("id") else "en"


def load_tactics_budget(config=None):
    """Budget taktik per audit (spec #11): int 0..99999.

    Kunci config: `tactics_budget` (default 50000). 0 = tanpa batas
    praktis (pakai TACTICS_BUDGET_MAX). Nilai tidak valid -> default.
    """
    if config is None:
        try:
            from .toolconfig import load_tool_config
            config = load_tool_config()
        except Exception:
            return DEFAULT_TACTICS_BUDGET
    try:
        value = int(config.get("tactics_budget", DEFAULT_TACTICS_BUDGET))
    except (TypeError, ValueError):
        return DEFAULT_TACTICS_BUDGET
    if value <= 0:
        return TACTICS_BUDGET_MAX
    return min(value, TACTICS_BUDGET_MAX)


def parse_tactics_flag(spec, default=None):
    """Parse flag --tactics: "max" -> 99999, angka -> int, None -> default.

    Raise ValueError bila format tidak dikenal / di luar range.
    """
    if spec is None:
        return default if default is not None else DEFAULT_TACTICS_BUDGET
    text = str(spec).strip().lower()
    if text in ("max", "maks", "unlimited"):
        return TACTICS_BUDGET_MAX
    try:
        value = int(text)
    except (TypeError, ValueError):
        raise ValueError("--tactics: %r (angka 1..99999 atau 'max')" % spec)
    if value <= 0 or value > TACTICS_BUDGET_MAX:
        raise ValueError("--tactics: %d di luar range 1..%d"
                         % (value, TACTICS_BUDGET_MAX))
    return value


def parse_severity_flag(spec):
    """Parse flag --severity menjadi dict fokus (5 kunci boolean).

    Format yang diterima (tidak case-sensitive):
    - "medium+"  -> medium dan semua di atasnya ON, sisanya OFF
    - "low+"     -> semua ON; "critical+" -> critical + zero-day ON
    - "all"      -> semua ON; "none" -> semua OFF
    - "low,high" -> hanya low + high ON (daftar dipisah koma)
    - "medium"   -> hanya medium ON
    Mengembalikan None bila spec kosong/None (pakai config).
    Raise ValueError bila ada token yang tidak dikenal.
    """
    if spec is None:
        return None
    text = str(spec).strip().lower()
    if not text:
        return None
    if text == "all":
        return {key: True for key in SEVERITIES}
    if text == "none":
        return {key: False for key in SEVERITIES}
    if text.endswith("+"):
        base = text[:-1]
        if base not in _SEVERITY_ORDER:
            raise ValueError("severity tidak dikenal: %s" % spec)
        idx = _SEVERITY_ORDER.index(base)
        enabled = set(_SEVERITY_ORDER[idx:])
        return {key: (key in enabled) for key in SEVERITIES}
    wanted = [part.strip() for part in text.split(",") if part.strip()]
    if not wanted:
        return None
    for token in wanted:
        if token not in SEVERITIES:
            raise ValueError("severity tidak dikenal: %s (pilih dari %s)"
                             % (token, ", ".join(SEVERITIES)))
    enabled = set(wanted)
    return {key: (key in enabled) for key in SEVERITIES}


def severity_key_for_score(score):
    """Kunci fokus untuk skor CVSS (float/None) — None -> 'low'."""
    try:
        from . import cvss as _cvss
        label = _cvss.severity(score).lower()
    except Exception:
        return "low"
    return _CVSS_SEVERITY_MAP.get(label, "low")


def is_in_focus(severity_key, focus=None):
    """True bila severity_key (mis. 'low') diaktifkan di fokus."""
    if focus is None:
        focus = default_focus()
    if severity_key == "zero-day":
        return bool(focus.get("zero-day", True))
    return bool(focus.get(severity_key, True))


def focus_label(focus=None):
    """Ringkasan fokus untuk dicetak, mis. 'Medium+ (Low OFF)'."""
    if focus is None:
        focus = default_focus()
    on = [key for key in SEVERITIES if focus.get(key)]
    off = [key for key in SEVERITIES if not focus.get(key)]
    label = "+".join(k.capitalize() for k in on) if on else "none"
    if off:
        label += " (%s OFF)" % ", ".join(k.capitalize() for k in off)
    return label


def cmd_settings(args):
    """Handler CLI `wp-audit settings` (return exit code).

    Tanpa subcommand -> menu interaktif (toggle per severity + bahasa
    + rate limit + autodelete).
    `settings show` -> tampilkan fokus + config terkait.
    `settings reset` -> kembalikan default repo (semua severity ON,
    language en, no_rate_limit ON, autodelete 60 dtk).
    `settings set <severity> <on|off>` -> ubah satu toggle severity.
    `settings set no_rate_limit <on|off>` -> toggle rate limit.
    `settings set language <en|id>` -> ubah bahasa.
    `settings set autodelete <detik>` -> ubah delay auto-hapus.
    """
    sub = getattr(args, "subcommand", None)
    if sub == "show":
        return _show()
    if sub == "reset":
        return _reset()
    if sub == "set":
        return _set_one(getattr(args, "severity", None),
                        getattr(args, "value", None))
    return _interactive_menu()


def _read_write_config():
    """(config, path) — baca config file bila ada, siapkan untuk tulis."""
    from .toolconfig import load_tool_config, CONFIG_PATH
    return load_tool_config(), CONFIG_PATH


def _aligned_kv(pairs):
    """Render daftar Key : Value satu kolom dengan colon sejajar.

    Spec #15: pad setiap key ke lebar key terpanjang di blok (dihitung
    dinamis) supaya semua `:` berada di kolom yang sama. Satu kolom
    saja — tidak pernah dua kolom. Mengembalikan list baris
    ("  <key padded> : <value>"). Hanya colon PERTAMA tiap baris yang
    disejajarkan; colon di dalam value (mis. penjelasan) dibiarkan.
    """
    pairs = [(str(key), str(value)) for key, value in pairs]
    width = max((len(key) for key, _value in pairs), default=0)
    return ["  %-*s: %s" % (width, key, value) for key, value in pairs]


def _show():
    from .toolconfig import effective_config, _mask_token
    from .toolconfig import _dump_simple_yaml
    config = effective_config()
    focus = normalize_focus(config.get("severity_focus"))
    print("wp-audit settings — severity focus (repo default: ALL ON; "
          "Arief's personal setup: Low OFF, Medium+ ON):")
    pairs = []
    for key in SEVERITIES:
        pairs.append((key.capitalize(),
                      "ON" if focus.get(key) else "OFF"))
    pairs.append(("Focus active", focus_label(focus)))
    pairs.append(("Language", "%s (en = everything English; id = verbose "
                  "log + menu + manual-test.md in Indonesian, rest stays "
                  "English)" % load_language(config)))
    pairs.append(("No rate limit", "%s (ON = no throttling; forced OFF "
                  "with --allow-remote-lab)"
                  % ("ON" if load_no_rate_limit(config) else "OFF")))
    pairs.append(("Telegram auto-delete (non-finding)",
                  "%d seconds (0 = never delete; findings are PERMANENT)"
                  % load_autodelete_seconds(config)))
    pairs.append(("Tactics budget", "%d (range 10,000–99,999; streaming, "
                  "deduplicated)" % load_tactics_budget(config)))
    pairs.append(("Lab URL", str(config.get("lab_url"))))
    pairs.append(("WPScan token", "set" if config.get("wpscan_token")
                  else "not set"))
    print("\n".join(_aligned_kv(pairs)))
    print("")
    print("Effective config file (token masked):")
    print("\n".join(_dump_simple_yaml(_mask_token(config))))
    return 0


def _reset():
    from .toolconfig import load_tool_config, CONFIG_PATH, _dump_simple_yaml
    config = load_tool_config()
    config["severity_focus"] = default_focus()
    config["language"] = DEFAULT_LANGUAGE
    config["no_rate_limit"] = DEFAULT_NO_RATE_LIMIT
    config["telegram_autodelete_seconds"] = DEFAULT_AUTODELETE_SECONDS
    config["tactics_budget"] = DEFAULT_TACTICS_BUDGET
    _write_config_file(CONFIG_PATH, config)
    print("settings reset to repo defaults: %s; language %s; "
          "no_rate_limit %s; autodelete %ds; tactics budget %d"
          % (focus_label(), DEFAULT_LANGUAGE,
             "ON" if DEFAULT_NO_RATE_LIMIT else "OFF",
             DEFAULT_AUTODELETE_SECONDS, DEFAULT_TACTICS_BUDGET))
    print("Config: %s" % CONFIG_PATH)
    return 0


def _set_one(key, value):
    from .toolconfig import load_tool_config, CONFIG_PATH
    key = str(key or "").strip().lower()
    if key in ("language", "lang"):
        text = str(value or "").strip().lower()
        if text not in ("en", "id", "english", "indonesia"):
            print("settings set: language must be en or id.")
            return 2
        lang = "id" if text.startswith("id") or text.startswith("ind") \
            else "en"
        config = load_tool_config()
        config["language"] = lang
        _write_config_file(CONFIG_PATH, config)
        print("settings: language -> %s" % lang)
        return 0
    if key == "no_rate_limit":
        enabled = _parse_on_off(value)
        if enabled is None:
            print("settings set: value must be on/off.")
            return 2
        config = load_tool_config()
        config["no_rate_limit"] = enabled
        _write_config_file(CONFIG_PATH, config)
        print("settings: no_rate_limit -> %s"
              % ("ON (no throttling)" if enabled
                 else "OFF (rate limiting ON)"))
        return 0
    if key in ("autodelete", "telegram_autodelete_seconds"):
        try:
            seconds = int(str(value or "").strip())
            if seconds < 0:
                raise ValueError
        except (TypeError, ValueError):
            print("settings set: autodelete needs seconds >= 0 "
                  "(0 = never delete).")
            return 2
        config = load_tool_config()
        config["telegram_autodelete_seconds"] = seconds
        _write_config_file(CONFIG_PATH, config)
        print("settings: telegram_autodelete_seconds -> %d" % seconds)
        return 0
    if key in ("tactics", "tactics_budget"):
        try:
            budget = parse_tactics_flag(value)
        except ValueError as exc:
            print("settings set: %s" % exc)
            return 2
        config = load_tool_config()
        config["tactics_budget"] = budget
        _write_config_file(CONFIG_PATH, config)
        print("settings: tactics_budget -> %d" % budget)
        return 0
    if key not in SEVERITIES:
        print("settings set: unknown key: %s (severity: %s; or "
              "no_rate_limit, language, autodelete)"
              % (key, ", ".join(SEVERITIES)))
        return 2
    enabled = _parse_on_off(value)
    if enabled is None:
        print("settings set: value must be on/off.")
        return 2
    config = load_tool_config()
    focus = normalize_focus(config.get("severity_focus"))
    focus[key] = enabled
    config["severity_focus"] = focus
    _write_config_file(CONFIG_PATH, config)
    print("settings: %s -> %s (focus: %s)"
          % (key.capitalize(), "ON" if enabled else "OFF",
             focus_label(focus)))
    return 0


def _parse_on_off(value):
    """Parse on/off-ish text -> True/False, None bila tidak dikenal."""
    text = str(value or "").strip().lower()
    if text in ("on", "true", "1", "ya", "y"):
        return True
    if text in ("off", "false", "0", "tidak", "n"):
        return False
    return None


def _interactive_menu():
    """Menu interaktif: ketik nomor untuk toggle, 0/selesai untuk keluar."""
    import sys
    if not sys.stdin.isatty():
        print("wp-audit settings: interactive mode needs a terminal.")
        print("Use: wp-audit settings show | wp-audit settings reset | "
              "wp-audit settings set <key> <value>")
        return 2
    from .toolconfig import load_tool_config, CONFIG_PATH
    config = load_tool_config()
    focus = normalize_focus(config.get("severity_focus"))
    language = load_language(config)
    no_rate_limit = load_no_rate_limit(config)
    autodelete = load_autodelete_seconds(config)
    while True:
        print("")
        print("wp-audit settings — severity focus")
        print("(Focus drives hunt ranking, probe order, and in-focus vs "
              "parked labels. Not a block — findings are still recorded.)")
        for i, key in enumerate(SEVERITIES, 1):
            state = "ON " if focus.get(key) else "OFF"
            print("  %d. %-9s [%s]" % (i, key.capitalize(), state))
        print("  6. Language [%s] (en = everything English; id = verbose "
              "log + menu + manual-test.md in Indonesian)" % language)
        print("  7. No rate limit [%s] (ON = no throttling; forced OFF "
              "with --allow-remote-lab)"
              % ("ON" if no_rate_limit else "OFF"))
        print("  8. Telegram auto-delete (non-finding) [%d seconds; "
              "0 = never]" % autodelete)
        print("  0. Save & exit")
        answer = input("Toggle number (0 to finish): ").strip()
        if answer in ("0", "q", "quit", "exit", ""):
            break
        if answer == "6":
            language = "id" if language == "en" else "en"
            print("Language -> %s" % language)
            continue
        if answer == "7":
            no_rate_limit = not no_rate_limit
            print("No rate limit -> %s"
                  % ("ON" if no_rate_limit else "OFF"))
            continue
        if answer == "8":
            raw = input("Auto-delete seconds (0 = never): ").strip()
            try:
                seconds = int(raw)
                if seconds < 0:
                    raise ValueError
                autodelete = seconds
                print("Auto-delete -> %d seconds" % autodelete)
            except ValueError:
                print("Not a number >= 0 — unchanged.")
            continue
        try:
            idx = int(answer)
            if 1 <= idx <= len(SEVERITIES):
                key = SEVERITIES[idx - 1]
                focus[key] = not focus.get(key)
                print("%s -> %s" % (key.capitalize(),
                                    "ON" if focus[key] else "OFF"))
                continue
        except ValueError:
            pass
        print("Unknown choice — type 1-8 or 0.")
    config["severity_focus"] = focus
    config["language"] = language
    config["no_rate_limit"] = no_rate_limit
    config["telegram_autodelete_seconds"] = autodelete
    _write_config_file(CONFIG_PATH, config)
    print("Saved to %s — focus: %s; language %s; no_rate_limit %s; "
          "autodelete %ds"
          % (CONFIG_PATH, focus_label(focus), language,
             "ON" if no_rate_limit else "OFF", autodelete))
    return 0


def _write_config_file(path, config):
    """Tulis config (dict) ke file YAML subset, mode 0600.

    Token TIDAK PERNAH disamarkan di sini (file ini memang tempat
    token disimpan) — tapi pemanggil _show() menyamarkan saat cetak.
    """
    import os
    from .toolconfig import _dump_simple_yaml
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    # Kunci lama `lang` (spec #8) diganti `language` (spec #9) — jangan
    # tulis lagi bila `language` sudah ada.
    config = dict(config)
    if "language" in config:
        config.pop("lang", None)
    # Pertahankan komentar penjelasan di atas isi file.
    header = (
        "# wp-audit — tool config (simple YAML)\n"
        "#\n"
        "# severity_focus: which severities the tool FOCUSES on (ON/OFF).\n"
        "#   Repo default (spec #9): ALL ON. Arief's personal setup:\n"
        "#   low OFF, medium/high/critical/zero-day ON (in his own\n"
        "#   config, not the repo). Focus drives hunt ranking, probe\n"
        "#   order, and in-focus vs parked labels — NOT a block\n"
        "#   (findings are still recorded).\n"
        "# language: tool language (en/id, default en). \"en\" = everything\n"
        "#   English. \"id\" = ONLY verbose log + menu + manual-test.md\n"
        "#   switch to Indonesian; reports, docs, PoC, technique and\n"
        "#   finding messages stay English.\n"
        "# no_rate_limit: true = NO throttling (default; lab is\n"
        "#   localhost). false = rate limiting ON. Forced false when\n"
        "#   --allow-remote-lab is used (safety override).\n"
        "# telegram_autodelete_seconds: non-finding Telegram messages\n"
        "#   (test, queue summary, digest) auto-delete after N seconds\n"
        "#   (default 60; 0 = never). Finding notifications are PERMANENT.\n"
        "# lab_url: local lab WordPress URL (MUST be localhost).\n"
        "# wpscan_token: WPScan API token (optional, 25 req/day free).\n"
        "#   When empty, Stage 3 skips WPScan with a one-line note.\n"
        "#   This file is mode 0600 — never commit it to the repo.\n"
        "\n")
    body = "\n".join(_dump_simple_yaml(config)) + "\n"
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as handle:
        handle.write(header + body)
    os.replace(tmp, path)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return path
