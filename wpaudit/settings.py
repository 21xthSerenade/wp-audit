"""wp-audit — severity focus settings (spec update #8).

The audit rules inside this tool are RELAXED (spec #8): there is no longer
a 100K+ installs gate or a severity gate hard-blocking targets/findings.
Instead, the severity focus setting decides WHAT the tool focuses on:

- hunt ranking: targets whose CVE history is only below the
  enabled severities rank lower;
- probe priority: probes with an enabled severity run first;
- findings: shown as "in-focus" vs "parked (outside the severity
  focus)" — display only, not deletion; the Patchstack submission
  strict gate still runs as usual.

Repo default (spec #9): ALL severities ON (Low/Medium/High/Critical/
Zero Day). This repo is public — the default must make sense for everyone.
Each user sets their own focus in their personal config file
(~/.config/wp-audit/config.yaml, key `severity_focus`); it can be
changed via `wp-audit settings` (interactive menu), `wp-audit settings
show`, `wp-audit settings reset`, or the per-run override
`--severity medium+`.

Other settings here (spec #9):
- `rate_limit` (default OFF = no throttling; the default lab is
  localhost so throttling is not needed; with
  --allow-remote-lab rate limiting is FORCED ON). It is stored in
  the config file as `no_rate_limit` (true = rate limit OFF);
  `settings set rate_limit <on|off>` writes the inverted value,
  and the old `no_rate_limit` key still works as an alias;
- `telegram_autodelete_seconds` (default 60): non-finding notifications
  (tests, queue summaries, digests) are auto-deleted after that many
  seconds; findings are PERMANENT, never deleted;
- `language` ("en" default | "id"): "en" = everything English; "id" =
  ONLY the verbose log + menu + manual-test.md become Indonesian,
  the rest (report, documentation, PoC, technique, finding messages) stay
  English.
- `hunt.min_installs` (default 0 = no minimum): the install band is
  chosen by category when building a shortlist, and the Patchstack
  >=100 floor is enforced by the submission gate, not here. Below
  the threshold a target is only flagged, never silently dropped.
  Each user sets their own threshold in their personal config; the
  repo default imposes nothing.
- `hunt.max_patched` (default 15) / `hunt.quiet_days` (default 30):
  the tool's COLD definition (patched < 15, no security-fix release
  or disclosure cluster in the last 30 days). Changeable per user.
- `gate.min_cvss` (default 2.0) / `gate.min_ac` (default "any"):
  the strict-gate thresholds. 2.0 is Patchstack's published floor
  (Alliance rules: CVSS 3.1 base score >= 2.0); "any" means no
  Attack Complexity requirement. Each user sets their own stricter
  values in their personal config.
"""

import copy

try:
    from . import i18n as _i18n
except ImportError:
    _i18n = None


def _t(key, default):
    """Localised user-facing string; English `default` when i18n is absent."""
    if _i18n is not None:
        try:
            if key in _i18n.STRINGS:
                return _i18n.t(key)
        except Exception:
            pass
    return default


SEVERITIES = ["low", "medium", "high", "critical", "zero-day"]

# Repo default (spec #9): ALL severities ON. Each user sets their
# own focus in their personal config (not in the repo).
DEFAULT_FOCUS = {
    "low": True,
    "medium": True,
    "high": True,
    "critical": True,
    "zero-day": True,
}

# Rate-limit toggle (spec #9), stored as `no_rate_limit`: True =
# rate limit OFF (default, because the default lab is localhost).
# False = rate limit ON. With --allow-remote-lab this is FORCED
# False (safety) — rate limiting on.
DEFAULT_NO_RATE_LIMIT = True

# Tactic budget (spec #11): maximum tactics per audit from the
# mutation engine — default tens of thousands (range 10,000–132,125,
# the true total of the tactic space). Per-run override:
# --tactics N / --tactics max.
DEFAULT_TACTICS_BUDGET = 50000
TACTICS_BUDGET_MAX = 132125

# Non-finding Telegram notifications auto-delete after N seconds (spec #9).
DEFAULT_AUTODELETE_SECONDS = 60

# Minimum active installs for hunt shortlists (default 0 = no minimum:
# the install band is chosen by category when building a shortlist,
# and the Patchstack >=100 floor is enforced by the submission gate,
# not here). Each user sets their own threshold in their personal
# config; the repo default imposes nothing.
DEFAULT_MIN_INSTALLS = 0

# Strict-gate defaults (neutral: Patchstack's own published bar).
# min_cvss 2.0 = Patchstack Alliance rules (CVSS 3.1 base score
# >= 2.0). min_ac "any" = no Attack Complexity requirement (Patchstack
# judges impact, not AC). Each user sets their own stricter values
# in their personal config.
DEFAULT_GATE_MIN_CVSS = 2.0
DEFAULT_GATE_MIN_AC = "any"

# Lab auto-profiles (v1.2): the lab shapes itself to the target.
# auto_profiles True = detection + selective auto-apply run before
# dynamic probes (default ON). allow_multisite_auto False = a
# multisite conversion asks first (default OFF); True = detect +
# convert automatically with no prompt. Neutral defaults; each user
# sets their own values in their personal config.
DEFAULT_AUTO_PROFILES = True
DEFAULT_ALLOW_MULTISITE_AUTO = False

# Tool language (spec #9): "en" default; "id" only changes the verbose
# log + menu + manual-test.md, the rest stays English.
DEFAULT_LANGUAGE = "en"

# Web GUI defaults (v1.2): local-only server port + theme. The port
# is only a default — `wp-audit gui --port N` overrides it per run.
DEFAULT_GUI_PORT = 8765
DEFAULT_GUI_THEME = "dark"

# Severity order for "medium+" comparisons (and so on).
_SEVERITY_ORDER = ["low", "medium", "high", "critical", "zero-day"]

# CVSS severity names (from cvss.severity) -> focus keys.
_CVSS_SEVERITY_MAP = {
    "none": "low",
    "low": "low",
    "medium": "medium",
    "high": "high",
    "critical": "critical",
}


def default_focus():
    """A fresh copy of the recommended default focus."""
    return copy.deepcopy(DEFAULT_FOCUS)


def normalize_focus(raw):
    """Normalise any focus dict into 5 boolean keys.

    Unknown keys are dropped; missing keys get defaults; non-bool
    values are forced to bool. Never raises.
    """
    focus = default_focus()
    if isinstance(raw, dict):
        for key in SEVERITIES:
            if key in raw:
                focus[key] = bool(raw[key])
    return focus


def load_focus(config=None):
    """Get the effective focus from the tool config (or the default).

    ``config`` is a dict from effective_config(); when None, read from
    toolconfig directly (local import so this module does not depend
    on import order).
    """
    if config is None:
        try:
            from .toolconfig import load_tool_config
            config = load_tool_config()
        except Exception:
            return default_focus()
    return normalize_focus(config.get("severity_focus"))


def load_no_rate_limit(config=None):
    """True when rate limiting is OFF (default True = rate limit OFF).

    Config key: `no_rate_limit`. A positive-polarity `rate_limit`
    key in the config wins when present (rate_limit true =
    throttling on -> no_rate_limit false). Missing/non-bool value
    -> default.
    """
    if config is None:
        try:
            from .toolconfig import load_tool_config
            config = load_tool_config()
        except Exception:
            return DEFAULT_NO_RATE_LIMIT
    rate_limit = config.get("rate_limit")
    if isinstance(rate_limit, bool):
        return not rate_limit
    value = config.get("no_rate_limit", DEFAULT_NO_RATE_LIMIT)
    return bool(value) if isinstance(value, bool) else DEFAULT_NO_RATE_LIMIT


def load_rate_limit(config=None):
    """True when rate limiting is ON (positive polarity).

    The inverse of load_no_rate_limit(): rate limit ON means
    throttling is active. Default False (no throttling on the
    local lab).
    """
    return not load_no_rate_limit(config)


def load_autodelete_seconds(config=None):
    """Seconds before a non-finding Telegram notification is auto-deleted.

    Config key: `telegram_autodelete_seconds` (default 60). 0 =
    do not auto-delete. Invalid value -> default.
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
    """Tool language: "en" (default) or "id".

    Config key: `language` (new, spec #9); the old `lang` is still read
    as an alias when `language` is missing.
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


def load_gui_port(config=None):
    """Web GUI port (default 8765). Config key: `gui.port`.

    The GUI binds 127.0.0.1 only; the port is the only network
    choice the GUI makes. Invalid value -> default.
    """
    if config is None:
        try:
            from .toolconfig import load_tool_config
            config = load_tool_config()
        except Exception:
            return DEFAULT_GUI_PORT
    gui = config.get("gui")
    raw = None
    if isinstance(gui, dict):
        raw = gui.get("port")
    if raw is None:
        raw = config.get("gui_port", DEFAULT_GUI_PORT)
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return DEFAULT_GUI_PORT
    return value if 1 <= value <= 65535 else DEFAULT_GUI_PORT


def load_gui_theme(config=None):
    """Web GUI theme: "dark" (default) or "light". Config key: `gui.theme`."""
    if config is None:
        try:
            from .toolconfig import load_tool_config
            config = load_tool_config()
        except Exception:
            return DEFAULT_GUI_THEME
    gui = config.get("gui")
    raw = None
    if isinstance(gui, dict):
        raw = gui.get("theme")
    if raw is None:
        raw = config.get("gui_theme", DEFAULT_GUI_THEME)
    text = str(raw or "").strip().lower()
    return "light" if text == "light" else DEFAULT_GUI_THEME


def load_tactics_budget(config=None):
    """Tactics budget per audit (spec #11): int 0..132125.

    Config key: `tactics_budget` (default 50000). 0 = practically
    unlimited (uses TACTICS_BUDGET_MAX). Invalid value -> default.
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


def load_min_installs(config=None):
    """Minimum active installs for hunt shortlists.

    Config key: `hunt.min_installs` (default 0 = no minimum; the
    install band is chosen by category, and the Patchstack >=100
    floor is enforced by the submission gate). Invalid value ->
    default.
    """
    if config is None:
        try:
            from .toolconfig import load_tool_config
            config = load_tool_config()
        except Exception:
            return DEFAULT_MIN_INSTALLS
    hunt = config.get("hunt")
    raw = None
    if isinstance(hunt, dict):
        raw = hunt.get("min_installs")
    if raw is None:
        raw = config.get("min_installs", DEFAULT_MIN_INSTALLS)
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return DEFAULT_MIN_INSTALLS
    return max(0, value)


# COLD-definition defaults (the tool's definition of a quiet target).
DEFAULT_MAX_PATCHED = 15
DEFAULT_QUIET_DAYS = 30


def _load_hunt_int(config, key, top_key, default):
    """Read one integer from the `hunt` section (fallback: top level)."""
    if config is None:
        try:
            from .toolconfig import load_tool_config
            config = load_tool_config()
        except Exception:
            return default
    hunt = config.get("hunt")
    raw = None
    if isinstance(hunt, dict):
        raw = hunt.get(key)
    if raw is None:
        raw = config.get(top_key, default)
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return default
    return max(0, value)


def load_max_patched(config=None):
    """Maximum patched count for a target to count as COLD (default 15)."""
    return _load_hunt_int(config, "max_patched", "max_patched",
                          DEFAULT_MAX_PATCHED)


def load_quiet_days(config=None):
    """Quiet window in days for the COLD definition (default 30)."""
    return _load_hunt_int(config, "quiet_days", "quiet_days",
                          DEFAULT_QUIET_DAYS)


def load_gate_min_cvss(config=None):
    """Strict-gate minimum CVSS (default 2.0 = Patchstack's published floor)."""
    if config is None:
        try:
            from .toolconfig import load_tool_config
            config = load_tool_config()
        except Exception:
            return DEFAULT_GATE_MIN_CVSS
    gate = config.get("gate")
    raw = None
    if isinstance(gate, dict):
        raw = gate.get("min_cvss")
    if raw is None:
        raw = config.get("gate_min_cvss", DEFAULT_GATE_MIN_CVSS)
    try:
        value = float(raw)
    except (TypeError, ValueError):
        return DEFAULT_GATE_MIN_CVSS
    return max(0.0, value)


def load_gate_min_ac(config=None):
    """Strict-gate Attack Complexity: "L", "H" or "any" (default "any")."""
    if config is None:
        try:
            from .toolconfig import load_tool_config
            config = load_tool_config()
        except Exception:
            return DEFAULT_GATE_MIN_AC
    gate = config.get("gate")
    raw = None
    if isinstance(gate, dict):
        raw = gate.get("min_ac")
    if raw is None:
        raw = config.get("gate_min_ac", DEFAULT_GATE_MIN_AC)
    value = str(raw or "").strip().upper()
    return value if value in ("L", "H", "ANY") else DEFAULT_GATE_MIN_AC


def _load_lab_bool(config, key, top_key, default):
    """Read one boolean from the `lab` section (fallback: top level)."""
    if config is None:
        try:
            from .toolconfig import load_tool_config
            config = load_tool_config()
        except Exception:
            return default
    lab = config.get("lab")
    raw = None
    if isinstance(lab, dict):
        raw = lab.get(key)
    if raw is None:
        raw = config.get(top_key, default)
    return bool(raw) if isinstance(raw, bool) else default


def load_auto_profiles(config=None):
    """Auto lab profiles on/off (default True = ON).

    Config key: `lab.auto_profiles`. When False, no detection /
    auto-apply happens — the compat pre-check still runs and still
    catches undeclared dependencies in the coverage statement.
    Per-run override: `--skip-profile-auto`.
    """
    return _load_lab_bool(config, "auto_profiles", "auto_profiles",
                          DEFAULT_AUTO_PROFILES)


def load_allow_multisite_auto(config=None):
    """Allow automatic multisite conversion (default False = OFF).

    Config key: `lab.allow_multisite_auto`. When True, a detected
    multisite need converts the lab automatically with no prompt;
    when False, the prompt asks first (once per lab conversion).
    Per-run override: `--allow-multisite-auto`.
    """
    return _load_lab_bool(config, "allow_multisite_auto",
                          "allow_multisite_auto",
                          DEFAULT_ALLOW_MULTISITE_AUTO)


def parse_tactics_flag(spec, default=None):
    """Parse the --tactics flag: "max" -> 132125, number -> int, None -> default.

    Raise ValueError when the format is unknown / out of range.
    """
    if spec is None:
        return default if default is not None else DEFAULT_TACTICS_BUDGET
    text = str(spec).strip().lower()
    if text in ("max", "maks", "unlimited"):
        return TACTICS_BUDGET_MAX
    try:
        value = int(text)
    except (TypeError, ValueError):
        raise ValueError(_t("tactics_number_1_132125_or_max", "--tactics: %r (number 1..132125 or 'max')") % spec)
    if value <= 0 or value > TACTICS_BUDGET_MAX:
        raise ValueError(_t("tactics_out_of_range_1", "--tactics: %d out of range 1..%d")
                         % (value, TACTICS_BUDGET_MAX))
    return value


def parse_severity_flag(spec):
    """Parse the --severity flag into a focus dict (5 boolean keys).

    Accepted formats (not case-sensitive):
    - "medium+"  -> medium and everything above it ON, the rest OFF
    - "low+"     -> all ON; "critical+" -> critical + zero-day ON
    - "all"      -> all ON; "none" -> all OFF
    - "low,high" -> only low + high ON (comma-separated list)
    - "medium"   -> only medium ON
    Return None when spec is empty/None (use config).
    Raise ValueError when there is an unknown token.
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
            raise ValueError(_t("unknown_severity", "unknown severity: %s") % spec)
        idx = _SEVERITY_ORDER.index(base)
        enabled = set(_SEVERITY_ORDER[idx:])
        return {key: (key in enabled) for key in SEVERITIES}
    wanted = [part.strip() for part in text.split(",") if part.strip()]
    if not wanted:
        return None
    for token in wanted:
        if token not in SEVERITIES:
            raise ValueError(_t("unknown_severity_choose_from", "unknown severity: %s (choose from %s)")
                             % (token, ", ".join(SEVERITIES)))
    enabled = set(wanted)
    return {key: (key in enabled) for key in SEVERITIES}


def severity_key_for_score(score):
    """Focus key for a CVSS score (float/None) — None -> 'low'."""
    try:
        from . import cvss as _cvss
        label = _cvss.severity(score).lower()
    except Exception:
        return "low"
    return _CVSS_SEVERITY_MAP.get(label, "low")


def is_in_focus(severity_key, focus=None):
    """True when severity_key (e.g. 'low') is enabled in the focus."""
    if focus is None:
        focus = default_focus()
    if severity_key == "zero-day":
        return bool(focus.get("zero-day", True))
    return bool(focus.get(severity_key, True))


def focus_label(focus=None):
    """Focus summary for printing, e.g. 'Medium+ (Low OFF)'."""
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

    No subcommand -> interactive menu (toggle per severity + language
    + rate limit + autodelete).
    `settings show` -> show focus + related config.
    `settings reset` -> restore repo defaults (all severities ON,
    language en, rate limit OFF, autodelete 60s).
    `settings set <severity> <on|off>` -> change one severity toggle.
    `settings set rate_limit <on|off>` -> toggle rate limit (ON =
    throttling active; `no_rate_limit` still works as an alias).
    `settings set language <en|id>` -> change language.
    `settings set autodelete <seconds>` -> change the auto-delete delay.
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
    """(config, path) — read the config file when present, prepare for writing."""
    from .toolconfig import load_tool_config, CONFIG_PATH
    return load_tool_config(), CONFIG_PATH


def _aligned_kv(pairs):
    """Render a Key : Value list in one column with aligned colons.

    Spec #15: pad each key to the longest key width in the block (computed
    dynamically) so all `:` land in the same column. One column
    only — never two columns. Return a list of rows
    ("  <key padded> : <value>"). Only the FIRST colon of each row is
    aligned; colons inside a value (e.g. an explanation) are left alone.
    """
    pairs = [(str(key), str(value)) for key, value in pairs]
    width = max((len(key) for key, _value in pairs), default=0)
    return ["  %-*s: %s" % (width, key, value) for key, value in pairs]


def _show():
    from .toolconfig import effective_config, _mask_token
    from .toolconfig import _dump_simple_yaml
    config = effective_config()
    focus = normalize_focus(config.get("severity_focus"))
    print(_t("wp_audit_settings_severity_focus_repo_de", "wp-audit settings — severity focus (repo default: ALL ON):"))
    pairs = []
    for key in SEVERITIES:
        pairs.append((key.capitalize(),
                      "ON" if focus.get(key) else "OFF"))
    pairs.append(("Focus active", focus_label(focus)))
    pairs.append(("Language", "%s (en = everything English; id = verbose "
                  "log + menu + manual-test.md in Indonesian, rest stays "
                  "English)" % load_language(config)))
    pairs.append(("Rate limit", "%s (ON = throttling active; forced ON "
                  "with --allow-remote-lab)"
                  % ("ON" if load_rate_limit(config) else "OFF")))
    pairs.append(("Telegram auto-delete (non-finding)",
                  "%d seconds (0 = never delete; findings are PERMANENT)"
                  % load_autodelete_seconds(config)))
    pairs.append(("Tactics budget", "%d (range 10,000–132,125; streaming, "
                  "deduplicated)" % load_tactics_budget(config)))
    pairs.append(("Min installs (hunt)", "%d (0 = no minimum — the "
                  "install band is chosen by category; the Patchstack "
                  ">=100 floor is enforced by the submission gate)"
                  % load_min_installs(config)))
    pairs.append(("Max patched (hunt)", "%d (COLD: patched below this)"
                  % load_max_patched(config)))
    pairs.append(("Quiet days (hunt)", "%d (COLD: no security-fix release "
                  "or disclosure cluster in the last N days)"
                  % load_quiet_days(config)))
    pairs.append(("Gate min CVSS", "%.1f (Patchstack's published floor "
                  "is 2.0)" % load_gate_min_cvss(config)))
    pairs.append(("Gate min AC", "%s (L / H / any — 'any' means no "
                  "Attack Complexity requirement)"
                  % load_gate_min_ac(config)))
    pairs.append(("Lab auto profiles", "%s (detect + apply the lab "
                  "profile a target needs before dynamic probes)"
                  % ("ON" if load_auto_profiles(config) else "OFF")))
    pairs.append(("Lab allow multisite auto", "%s (ON = a detected "
                  "multisite need converts the lab with no prompt; "
                  "OFF = prompt asks first, once per conversion)"
                  % ("ON" if load_allow_multisite_auto(config) else "OFF")))
    pairs.append(("Lab URL", str(config.get("lab_url"))))
    pairs.append(("WPScan token", "set" if config.get("wpscan_token")
                  else "not set"))
    print("\n".join(_aligned_kv(pairs)))
    print("")
    print(_t("effective_config_file_token_masked", "Effective config file (token masked):"))
    print("\n".join(_dump_simple_yaml(_mask_token(config))))
    return 0


def _reset():
    from .toolconfig import load_tool_config, CONFIG_PATH, _dump_simple_yaml
    config = load_tool_config()
    config["severity_focus"] = default_focus()
    config["language"] = DEFAULT_LANGUAGE
    config["no_rate_limit"] = DEFAULT_NO_RATE_LIMIT
    # Drop a stale positive-polarity key: `rate_limit` wins on read,
    # so leaving it would override the reset value above.
    config.pop("rate_limit", None)
    config["telegram_autodelete_seconds"] = DEFAULT_AUTODELETE_SECONDS
    config["tactics_budget"] = DEFAULT_TACTICS_BUDGET
    config["hunt"] = {"min_installs": DEFAULT_MIN_INSTALLS,
                      "max_patched": DEFAULT_MAX_PATCHED,
                      "quiet_days": DEFAULT_QUIET_DAYS}
    config["gate"] = {"min_cvss": DEFAULT_GATE_MIN_CVSS,
                      "min_ac": DEFAULT_GATE_MIN_AC}
    config["lab"] = {"auto_profiles": DEFAULT_AUTO_PROFILES,
                     "allow_multisite_auto": DEFAULT_ALLOW_MULTISITE_AUTO}
    _write_config_file(CONFIG_PATH, config)
    print(_t("settings_reset_to_repo_defaults_language", "settings reset to repo defaults: %s; language %s; "
          "rate limit %s; autodelete %ds; tactics budget %d")
          % (focus_label(), DEFAULT_LANGUAGE,
             "OFF" if DEFAULT_NO_RATE_LIMIT else "ON",
             DEFAULT_AUTODELETE_SECONDS, DEFAULT_TACTICS_BUDGET))
    print(_t("config", "Config: %s") % CONFIG_PATH)
    return 0


def _set_one(key, value):
    from .toolconfig import load_tool_config, CONFIG_PATH
    key = str(key or "").strip().lower()
    if key in ("language", "lang"):
        text = str(value or "").strip().lower()
        if text not in ("en", "id", "english", "indonesia"):
            print(_t("settings_set_language_must_be_en_or_id", "settings set: language must be en or id."))
            return 2
        lang = "id" if text.startswith("id") or text.startswith("ind") \
            else "en"
        config = load_tool_config()
        config["language"] = lang
        _write_config_file(CONFIG_PATH, config)
        print(_t("settings_language", "settings: language -> %s") % lang)
        return 0
    if key in ("rate_limit", "no_rate_limit"):
        enabled = _parse_on_off(value)
        if enabled is None:
            print(_t("settings_set_value_must_be_on_off", "settings set: value must be on/off."))
            return 2
        config = load_tool_config()
        if key == "rate_limit":
            # Positive polarity: ON = throttling active. Stored as
            # the inverted `no_rate_limit` key (cli.py reads that
            # key), so the audit path is unchanged.
            config["no_rate_limit"] = not enabled
            config.pop("rate_limit", None)
            print(_t("settings_rate_limit", "settings: rate_limit -> %s")
                  % ("ON (throttling active)" if enabled
                     else "OFF (no throttling)"))
        else:
            # Legacy alias: `no_rate_limit` ON = no throttling.
            config["no_rate_limit"] = enabled
            config.pop("rate_limit", None)
            print(_t("settings_rate_limit_legacy_no_rate_limit", "settings: rate_limit -> %s (set via the legacy "
                  "no_rate_limit key)")
                  % ("OFF (no throttling)" if enabled
                     else "ON (throttling active)"))
        _write_config_file(CONFIG_PATH, config)
        return 0
    if key in ("autodelete", "telegram_autodelete_seconds"):
        try:
            seconds = int(str(value or "").strip())
            if seconds < 0:
                raise ValueError
        except (TypeError, ValueError):
            print(_t("settings_set_autodelete_needs_seconds_0", "settings set: autodelete needs seconds >= 0 "
                  "(0 = never delete)."))
            return 2
        config = load_tool_config()
        config["telegram_autodelete_seconds"] = seconds
        _write_config_file(CONFIG_PATH, config)
        print(_t("settings_telegram_autodelete_seconds", "settings: telegram_autodelete_seconds -> %d") % seconds)
        return 0
    if key in ("tactics", "tactics_budget"):
        try:
            budget = parse_tactics_flag(value)
        except ValueError as exc:
            print(_t("settings_set", "settings set: %s") % exc)
            return 2
        config = load_tool_config()
        config["tactics_budget"] = budget
        _write_config_file(CONFIG_PATH, config)
        print(_t("settings_tactics_budget", "settings: tactics_budget -> %d") % budget)
        return 0
    if key in ("min_installs", "hunt.min_installs", "hunt_min_installs"):
        try:
            minimum = int(str(value or "").strip())
            if minimum < 0:
                raise ValueError
        except (TypeError, ValueError):
            print(_t("settings_set_min_installs_needs_number", "settings set: min_installs needs a number >= 0 "
                  "(0 = no minimum)."))
            return 2
        config = load_tool_config()
        hunt = config.get("hunt")
        if not isinstance(hunt, dict):
            hunt = {}
        hunt["min_installs"] = minimum
        config["hunt"] = hunt
        _write_config_file(CONFIG_PATH, config)
        print(_t("settings_hunt_min_installs", "settings: hunt.min_installs -> %d") % minimum)
        return 0
    if key in ("max_patched", "hunt.max_patched", "hunt_max_patched"):
        try:
            value = int(str(value or "").strip())
            if value < 0:
                raise ValueError
        except (TypeError, ValueError):
            print(_t("settings_set_max_patched_needs_number", "settings set: max_patched needs a number >= 0."))
            return 2
        config = load_tool_config()
        hunt = config.get("hunt")
        if not isinstance(hunt, dict):
            hunt = {}
        hunt["max_patched"] = value
        config["hunt"] = hunt
        _write_config_file(CONFIG_PATH, config)
        print(_t("settings_hunt_max_patched", "settings: hunt.max_patched -> %d") % value)
        return 0
    if key in ("quiet_days", "hunt.quiet_days", "hunt_quiet_days"):
        try:
            value = int(str(value or "").strip())
            if value < 0:
                raise ValueError
        except (TypeError, ValueError):
            print(_t("settings_set_quiet_days_needs_number", "settings set: quiet_days needs a number >= 0."))
            return 2
        config = load_tool_config()
        hunt = config.get("hunt")
        if not isinstance(hunt, dict):
            hunt = {}
        hunt["quiet_days"] = value
        config["hunt"] = hunt
        _write_config_file(CONFIG_PATH, config)
        print(_t("settings_hunt_quiet_days", "settings: hunt.quiet_days -> %d") % value)
        return 0
    if key in ("gate.min_cvss", "gate_min_cvss", "min_cvss"):
        try:
            value = float(str(value or "").strip())
            if value < 0:
                raise ValueError
        except (TypeError, ValueError):
            print(_t("settings_set_gate_min_cvss_needs_number", "settings set: gate.min_cvss needs a number >= 0."))
            return 2
        config = load_tool_config()
        gate = config.get("gate")
        if not isinstance(gate, dict):
            gate = {}
        gate["min_cvss"] = value
        config["gate"] = gate
        _write_config_file(CONFIG_PATH, config)
        print(_t("settings_gate_min_cvss", "settings: gate.min_cvss -> %.1f") % value)
        return 0
    if key in ("gate.min_ac", "gate_min_ac", "min_ac"):
        value = str(value or "").strip().upper()
        if value not in ("L", "H", "ANY"):
            print(_t("settings_set_gate_min_ac_needs_l_h_any", "settings set: gate.min_ac must be L, H or any."))
            return 2
        config = load_tool_config()
        gate = config.get("gate")
        if not isinstance(gate, dict):
            gate = {}
        gate["min_ac"] = value
        config["gate"] = gate
        _write_config_file(CONFIG_PATH, config)
        print(_t("settings_gate_min_ac", "settings: gate.min_ac -> %s") % value)
        return 0
    if key in ("lab.auto_profiles", "auto_profiles",
               "lab_auto_profiles"):
        enabled = _parse_on_off(value)
        if enabled is None:
            print(_t("settings_set_value_must_be_on_off", "settings set: value must be on/off."))
            return 2
        config = load_tool_config()
        lab = config.get("lab")
        if not isinstance(lab, dict):
            lab = {}
        lab["auto_profiles"] = enabled
        config["lab"] = lab
        _write_config_file(CONFIG_PATH, config)
        print(_t("settings_lab_auto_profiles", "settings: lab.auto_profiles -> %s")
              % ("ON" if enabled else "OFF"))
        return 0
    if key in ("lab.allow_multisite_auto", "allow_multisite_auto",
               "lab_allow_multisite_auto"):
        enabled = _parse_on_off(value)
        if enabled is None:
            print(_t("settings_set_value_must_be_on_off", "settings set: value must be on/off."))
            return 2
        config = load_tool_config()
        lab = config.get("lab")
        if not isinstance(lab, dict):
            lab = {}
        lab["allow_multisite_auto"] = enabled
        config["lab"] = lab
        _write_config_file(CONFIG_PATH, config)
        print(_t("settings_lab_allow_multisite_auto", "settings: lab.allow_multisite_auto -> %s")
              % ("ON" if enabled else "OFF"))
        return 0
    if key not in SEVERITIES:
        print(_t("settings_set_unknown_key_severity_or_rat", "settings set: unknown key: %s (severity: %s; or "
              "rate_limit, language, autodelete, min_installs, max_patched, "
              "quiet_days, gate.min_cvss, gate.min_ac, lab.auto_profiles, "
              "lab.allow_multisite_auto)")
              % (key, ", ".join(SEVERITIES)))
        return 2
    enabled = _parse_on_off(value)
    if enabled is None:
        print(_t("settings_set_value_must_be_on_off", "settings set: value must be on/off."))
        return 2
    config = load_tool_config()
    focus = normalize_focus(config.get("severity_focus"))
    focus[key] = enabled
    config["severity_focus"] = focus
    _write_config_file(CONFIG_PATH, config)
    print(_t("settings_focus", "settings: %s -> %s (focus: %s)")
          % (key.capitalize(), "ON" if enabled else "OFF",
             focus_label(focus)))
    return 0


def _parse_on_off(value):
    """Parse on/off-ish text -> True/False, None when unrecognised."""
    text = str(value or "").strip().lower()
    if text in ("on", "true", "1", "ya", "y"):
        return True
    if text in ("off", "false", "0", "tidak", "n"):
        return False
    return None


def _interactive_menu():
    """Interactive menu: type a number to toggle, 0/done to exit."""
    import sys
    if not sys.stdin.isatty():
        print(_t("wp_audit_settings_interactive_mode_needs", "wp-audit settings: interactive mode needs a terminal."))
        print(_t("use_wp_audit_settings_show_wp_audit_sett", "Use: wp-audit settings show | wp-audit settings reset | "
              "wp-audit settings set <key> <value>"))
        return 2
    from .toolconfig import load_tool_config, CONFIG_PATH
    config = load_tool_config()
    focus = normalize_focus(config.get("severity_focus"))
    language = load_language(config)
    rate_limit = load_rate_limit(config)
    autodelete = load_autodelete_seconds(config)
    min_installs = load_min_installs(config)
    max_patched = load_max_patched(config)
    quiet_days = load_quiet_days(config)
    gate_min_cvss = load_gate_min_cvss(config)
    gate_min_ac = load_gate_min_ac(config)
    auto_profiles = load_auto_profiles(config)
    allow_multisite_auto = load_allow_multisite_auto(config)
    while True:
        print("")
        print(_t("wp_audit_settings_severity_focus", "wp-audit settings — severity focus"))
        print(_t("focus_drives_hunt_ranking_probe_order_an", "(Focus drives hunt ranking, probe order, and in-focus vs "
              "parked labels. Not a block — findings are still recorded.)"))
        for i, key in enumerate(SEVERITIES, 1):
            state = "ON " if focus.get(key) else "OFF"
            print("  %d. %-9s [%s]" % (i, key.capitalize(), state))
        print(_t("6_language_en_everything_english_id_verb", "  6. Language [%s] (en = everything English; id = verbose "
              "log + menu + manual-test.md in Indonesian)") % language)
        print(_t("7_rate_limit_on_throttling_active_forced", "  7. Rate limit [%s] (ON = throttling active; forced ON "
              "with --allow-remote-lab)")
              % ("ON" if rate_limit else "OFF"))
        print(_t("8_telegram_auto_delete_non_finding_secon", "  8. Telegram auto-delete (non-finding) [%d seconds; "
              "0 = never]") % autodelete)
        print(_t("9_hunt_thresholds", "  9. Hunt thresholds [min installs %d, max patched %d, "
              "quiet days %d]") % (min_installs, max_patched, quiet_days))
        print(_t("10_gate_thresholds", " 10. Gate thresholds [min CVSS %.1f, min AC %s]")
              % (gate_min_cvss, gate_min_ac))
        print(_t("11_lab_auto_profiles", " 11. Lab auto profiles [%s] (detect + apply the profile a target "
              "needs before dynamic probes)")
              % ("ON" if auto_profiles else "OFF"))
        print(_t("12_lab_allow_multisite_auto", " 12. Lab allow multisite auto [%s] (ON = a detected multisite "
              "need converts the lab with no prompt; OFF = prompt asks first)")
              % ("ON" if allow_multisite_auto else "OFF"))
        print(_t("0_save_exit", "  0. Save & exit"))
        answer = input(_t("toggle_number_0_to_finish", "Toggle number (0 to finish): ")).strip()
        if answer in ("0", "q", "quit", "exit", ""):
            break
        if answer == "6":
            language = "id" if language == "en" else "en"
            print(_t("language", "Language -> %s") % language)
            continue
        if answer == "7":
            rate_limit = not rate_limit
            print(_t("rate_limit", "Rate limit -> %s")
                  % ("ON" if rate_limit else "OFF"))
            continue
        if answer == "8":
            raw = input(_t("auto_delete_seconds_0_never", "Auto-delete seconds (0 = never): ")).strip()
            try:
                seconds = int(raw)
                if seconds < 0:
                    raise ValueError
                autodelete = seconds
                print(_t("auto_delete_seconds", "Auto-delete -> %d seconds") % autodelete)
            except ValueError:
                print(_t("not_a_number_0_unchanged", "Not a number >= 0 — unchanged."))
            continue
        if answer == "9":
            raw = input(_t("hunt_min_installs_0_no_minimum_enter_ke", "Min installs (0 = no minimum) [Enter keeps %d]: ")
                        % min_installs).strip()
            if raw:
                try:
                    minimum = int(raw)
                    if minimum < 0:
                        raise ValueError
                    min_installs = minimum
                except ValueError:
                    print(_t("not_a_number_0_unchanged", "Not a number >= 0 — unchanged."))
            raw = input(_t("hunt_max_patched_cold_enter_keeps", "Max patched for COLD [Enter keeps %d]: ")
                        % max_patched).strip()
            if raw:
                try:
                    value = int(raw)
                    if value < 0:
                        raise ValueError
                    max_patched = value
                except ValueError:
                    print(_t("not_a_number_0_unchanged", "Not a number >= 0 — unchanged."))
            raw = input(_t("hunt_quiet_days_cold_enter_keeps", "Quiet days for COLD [Enter keeps %d]: ")
                        % quiet_days).strip()
            if raw:
                try:
                    value = int(raw)
                    if value < 0:
                        raise ValueError
                    quiet_days = value
                except ValueError:
                    print(_t("not_a_number_0_unchanged", "Not a number >= 0 — unchanged."))
            print(_t("hunt_thresholds", "Hunt thresholds -> min installs %d, max patched %d, "
                  "quiet days %d") % (min_installs, max_patched, quiet_days))
            continue
        if answer == "10":
            raw = input(_t("gate_min_cvss_patchstack_floor_2_0_enter", "Gate min CVSS (Patchstack floor 2.0) "
                        "[Enter keeps %.1f]: ") % gate_min_cvss).strip()
            if raw:
                try:
                    value = float(raw)
                    if value < 0:
                        raise ValueError
                    gate_min_cvss = value
                except ValueError:
                    print(_t("not_a_number_0_unchanged", "Not a number >= 0 — unchanged."))
            raw = input(_t("gate_min_ac_l_h_any_enter_keeps", "Gate min AC (L / H / any) [Enter keeps %s]: ")
                        % gate_min_ac).strip()
            if raw:
                value = raw.upper()
                if value in ("L", "H", "ANY"):
                    gate_min_ac = value
                else:
                    print(_t("gate_min_ac_must_be_l_h_any_unchanged", "Must be L, H or any — unchanged."))
            print(_t("gate_thresholds", "Gate thresholds -> min CVSS %.1f, min AC %s")
                  % (gate_min_cvss, gate_min_ac))
            continue
        if answer == "11":
            auto_profiles = not auto_profiles
            print(_t("lab_auto_profiles", "Lab auto profiles -> %s")
                  % ("ON" if auto_profiles else "OFF"))
            continue
        if answer == "12":
            allow_multisite_auto = not allow_multisite_auto
            print(_t("lab_allow_multisite_auto", "Lab allow multisite auto -> %s")
                  % ("ON" if allow_multisite_auto else "OFF"))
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
        print(_t("unknown_choice_type_1_12_or_0", "Unknown choice — type 1-12 or 0."))
    config["severity_focus"] = focus
    config["language"] = language
    # Positive polarity in the menu, inverted storage (cli.py reads
    # `no_rate_limit`): rate limit ON -> no_rate_limit false.
    config["no_rate_limit"] = not rate_limit
    config.pop("rate_limit", None)
    config["telegram_autodelete_seconds"] = autodelete
    hunt = config.get("hunt")
    if not isinstance(hunt, dict):
        hunt = {}
    hunt["min_installs"] = min_installs
    hunt["max_patched"] = max_patched
    hunt["quiet_days"] = quiet_days
    config["hunt"] = hunt
    gate = config.get("gate")
    if not isinstance(gate, dict):
        gate = {}
    gate["min_cvss"] = gate_min_cvss
    gate["min_ac"] = gate_min_ac
    config["gate"] = gate
    lab = config.get("lab")
    if not isinstance(lab, dict):
        lab = {}
    lab["auto_profiles"] = auto_profiles
    lab["allow_multisite_auto"] = allow_multisite_auto
    config["lab"] = lab
    _write_config_file(CONFIG_PATH, config)
    print(_t("saved_to_focus_language_rate_limit_autod", "Saved to %s — focus: %s; language %s; rate limit %s; "
          "autodelete %ds")
          % (CONFIG_PATH, focus_label(focus), language,
             "ON" if rate_limit else "OFF", autodelete))
    return 0


def _write_config_file(path, config):
    """Write config (dict) to a subset-YAML file, mode 0600.

    Tokens are NEVER masked here (this file is where tokens
    are stored) — but the _show() caller masks them when printing.
    """
    import os
    from .toolconfig import _dump_simple_yaml
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    # The old `lang` key (spec #8) is replaced by `language` (spec #9) — do not
    # write it again when `language` already exists.
    config = dict(config)
    if "language" in config:
        config.pop("lang", None)
    # Keep the explanatory comments above the file contents.
    header = (
        "# wp-audit — tool config (simple YAML)\n"
        "#\n"
        "# severity_focus: which severities the tool FOCUSES on (ON/OFF).\n"
        "#   Repo default (spec #9): ALL ON. Set your own focus in your\n"
        "#   personal config. Focus drives hunt ranking, probe\n"
        "#   order, and in-focus vs parked labels — NOT a block\n"
        "#   (findings are still recorded).\n"
        "# language: tool language (en/id, default en). \"en\" = everything\n"
        "#   English. \"id\" = ONLY verbose log + menu + manual-test.md\n"
        "#   switch to Indonesian; reports, docs, PoC, technique and\n"
        "#   finding messages stay English.\n"
        "# no_rate_limit: true = rate limit OFF (default; lab is\n"
        "#   localhost, so no throttling is needed). false = rate\n"
        "#   limit ON. Forced false when --allow-remote-lab is used\n"
        "#   (safety override). Set it with `settings set rate_limit\n"
        "#   <on|off>` or the settings menu (positive polarity).\n"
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
