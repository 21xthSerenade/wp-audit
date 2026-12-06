"""toolconfig.py — wp-audit tool config file (~/.config/wp-audit/config.yaml).

- `CONFIG_PATH` — default config file path.
- `DEFAULT_CONFIG` — tool default values.
- `parse_simple_yaml(text)` — subset YAML parser (no PyYAML, stdlib only).
- `load_tool_config(path=None)` — DEFAULT merged with the file contents.
- `effective_config(cli_overrides=None)` — DEFAULT + file + CLI overrides.
- `ensure_config_file(path=None)` — create the config file when missing (0600).
- `cmd_config(args)` — CLI handler for `wp-audit config`.

SECURITY WARNING: the config file may hold a `wpscan_token`. The token
is NEVER printed to stdout/log — cmd_config shows it as `***`.
Config files created by this tool are always mode 0600.
"""

import copy
import os

# Default tool config file path.
CONFIG_PATH = os.path.expanduser("~/.config/wp-audit/config.yaml")

# Default values. An empty `wpscan_token` = WPScan is not used (optional).
# `severity_focus` repo default (spec #9): ALL ON. The personal config
# turns Low off (not in the repo).
# `language` is the tool language (en default | id); the old `lang` is
# still read as an alias. `no_rate_limit` true = rate limit OFF (local
# lab); `telegram_autodelete_seconds` 60 = non-finding notifications
# auto-delete after 60 seconds.
# `hunt.min_installs` (default 0 = no minimum) is the minimum active
# installs a target needs to enter a hunt shortlist — the install band
# is chosen by category when building a shortlist, and the Patchstack
# >=100 floor is enforced by the submission gate, not here.
# `hunt.max_patched` (15) / `hunt.quiet_days` (30) define COLD.
# `gate.min_cvss` (2.0) / `gate.min_ac` ("any") are the strict-gate
# thresholds (Patchstack's published bar). All of these are neutral
# defaults; each user sets their own values in their personal config
# — the repo never imposes a hunting rule.
# `lab.auto_profiles` (True) / `lab.allow_multisite_auto` (False):
# auto lab profiles (v1.2) — detect + apply the profile a target
# needs before dynamic probes; multisite conversion asks first
# unless allow_multisite_auto is True.
DEFAULT_CONFIG = {
    "lab_url": "http://127.0.0.1:8080",
    "default_roles": ["unauthenticated", "subscriber", "customer"],
    "notifications": {"telegram": True, "termux": True},
    "wpscan_token": "",
    "severity_focus": {"low": True, "medium": True, "high": True,
                       "critical": True, "zero-day": True},
    "language": "en",
    "no_rate_limit": True,
    "telegram_autodelete_seconds": 60,
    "tactics_budget": 50000,
    "queue": {"static_only": False},
    "hunt": {"min_installs": 0, "max_patched": 15, "quiet_days": 30},
    "gate": {"min_cvss": 2.0, "min_ac": "any"},
    "lab": {"auto_profiles": True, "allow_multisite_auto": False},
    "gui": {"port": 8765, "theme": "dark"},
}

# Special key in parse_simple_yaml results: the parse-warning list.
_WARNINGS_KEY = "_parse_warnings"


def _strip_comment(line):
    """Strip a `# ...` comment outside quoted strings.

    A `#` inside "..." or '...' (e.g. a URL with a fragment) is kept.
    """
    in_single = False
    in_double = False
    for i, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            # The comment starts here (at the start or after spaces).
            return line[:i].rstrip()
    return line.rstrip()


def _parse_scalar(raw):
    """Parse one simple YAML scalar value.

    - "..." / '...' -> string without quotes
    - true/false (any capitalisation) -> bool
    - whole / decimal number -> int / float
    - empty -> None (meaning: value not set yet, or a container below)
    - otherwise -> string as-is
    """
    text = raw.strip()
    if text == "":
        return None
    if len(text) >= 2 and text[0] == text[-1] and text[0] in ("\"", "'"):
        return text[1:-1]
    lower = text.lower()
    if lower == "true":
        return True
    if lower == "false":
        return False
    try:
        return int(text)
    except ValueError:
        pass
    try:
        return float(text)
    except ValueError:
        pass
    return text


def _indent_of(line):
    """Number of spaces at the start of a line (a tab counts as 1 space)."""
    count = 0
    for ch in line:
        if ch == " ":
            count += 1
        elif ch == "\t":
            count += 1
        else:
            break
    return count


def parse_simple_yaml(text):
    """Parse the YAML subset used by the wp-audit config file.

    Supported:
    - top-level `key: value` lines
    - one level of nesting via 2-space indent
      (`notifications:` then `  telegram: true`)
    - lists with `- item` under a key without a value
    - `#` comments, quoted / unquoted strings, booleans, numbers

    Lines that cannot be parsed do NOT crash: the line is skipped
    and recorded under the special `_parse_warnings` key (a list of
    strings). Returns a dict (including `_parse_warnings`, always
    present).
    """
    result = {_WARNINGS_KEY: []}
    warnings = result[_WARNINGS_KEY]
    if text is None:
        return result
    # Collect meaningful lines (drop comments + blank lines),
    # but keep their original indent.
    lines = []
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        line = _strip_comment(raw_line)
        if not line.strip():
            continue
        lines.append((lineno, line))

    i = 0
    while i < len(lines):
        lineno, line = lines[i]
        indent = _indent_of(line)
        content = line.strip()
        if indent != 0:
            # Indented line without a recognised parent -> skip.
            warnings.append("line %d: indent without parent, skipped: %r"
                            % (lineno, content))
            i += 1
            continue
        if content.startswith("- "):
            warnings.append("line %d: list item at top level without a key, "
                            "skipped: %r" % (lineno, content))
            i += 1
            continue
        if ":" not in content:
            warnings.append("line %d: no ':', skipped: %r"
                            % (lineno, content))
            i += 1
            continue
        key, _, raw_value = content.partition(":")
        key = key.strip()
        if not key:
            warnings.append("line %d: empty key, skipped: %r"
                            % (lineno, content))
            i += 1
            continue
        value = _parse_scalar(raw_value)
        if value is not None:
            # Plain scalar value. Warn when the next line is indented
            # (a child block under a key that already has a value) — skipped.
            result[key] = value
            i += 1
            continue
        # Empty value -> look for an indented child block below it.
        children = []
        j = i + 1
        while j < len(lines):
            child_lineno, child_line = lines[j]
            if _indent_of(child_line) == 0:
                break
            children.append((child_lineno, child_line))
            j += 1
        if not children:
            # Key without a value and without children -> None (does
            # not override the default during merge).
            result[key] = None
            i += 1
            continue
        first = children[0][1].strip()
        if first.startswith("- ") or first == "-":
            # List: `- item` (items may only be scalars in this subset).
            items = []
            for child_lineno, child_line in children:
                item_text = child_line.strip()
                if not (item_text.startswith("- ") or item_text == "-"):
                    warnings.append(
                        "line %d: not a list item under %r, skipped: %r"
                        % (child_lineno, key, item_text))
                    continue
                item_raw = item_text[1:].strip()
                items.append(_parse_scalar(item_raw))
            result[key] = items
        else:
            # One-level nested dict: `  key: value`.
            nested = {}
            for child_lineno, child_line in children:
                child_text = child_line.strip()
                if ":" not in child_text:
                    warnings.append(
                        "line %d: no ':' under %r, skipped: %r"
                        % (child_lineno, key, child_text))
                    continue
                child_key, _, child_raw = child_text.partition(":")
                child_key = child_key.strip()
                if not child_key:
                    warnings.append(
                        "line %d: empty key under %r, skipped"
                        % (child_lineno, key))
                    continue
                nested[child_key] = _parse_scalar(child_raw)
            result[key] = nested
        i = j
    return result


def _deep_merge(base, override):
    """Merge `override` on top of `base` (nested dicts merge per key).

    - dict + dict -> recursive merge per key
    - None value in override -> does not override (treated as "unset")
    - otherwise -> override wins
    Returns a new dict; arguments are not modified.
    """
    merged = copy.deepcopy(base)
    if not isinstance(override, dict):
        return merged
    for key, value in override.items():
        if key == _WARNINGS_KEY:
            continue
        if value is None:
            continue
        if (key in merged and isinstance(merged[key], dict)
                and isinstance(value, dict)):
            merged[key] = _deep_merge(merged[key], value)
        else:
            merged[key] = copy.deepcopy(value)
    return merged


def load_tool_config(path=None):
    """Load the effective config: DEFAULT merged with the file contents when present.

    Missing file -> DEFAULT only. Broken file / unparsable lines
    -> those lines are skipped (see parse_simple_yaml), the rest is
    still used. NEVER prints the wpscan_token value.
    """
    path = path or CONFIG_PATH
    config = copy.deepcopy(DEFAULT_CONFIG)
    try:
        with open(path, "r", encoding="utf-8") as handle:
            parsed = parse_simple_yaml(handle.read())
    except OSError:
        return config  # file missing / unreadable -> DEFAULT
    config = _deep_merge(config, parsed)
    # Old alias: the `lang` key (spec #8) is still read when
    # `language` (spec #9) is not in the file — but `language` wins
    # when present.
    if "language" not in parsed and "lang" in parsed:
        config["language"] = parsed.get("lang")
    return config


def effective_config(cli_overrides=None):
    """Effective config: DEFAULT + file + cli_overrides (CLI wins).

    `cli_overrides` is a plain dict (e.g. {"lab_url": "..."}); nested
    dicts merge per key instead of being replaced wholesale.
    """
    config = load_tool_config()
    if cli_overrides:
        config = _deep_merge(config, cli_overrides)
    return config


def _dump_simple_yaml(config, indent=0):
    """Serialise a simple dict to YAML (a subset that can be re-parsed).

    The token is NEVER written here — the caller must mask it first.
    """
    lines = []
    pad = " " * indent
    for key, value in config.items():
        if isinstance(value, dict):
            lines.append("%s%s:" % (pad, key))
            lines.extend(_dump_simple_yaml(value, indent + 2))
        elif isinstance(value, list):
            lines.append("%s%s:" % (pad, key))
            for item in value:
                lines.append("%s- %s" % (pad + "  ", _dump_scalar(item)))
        else:
            lines.append("%s%s: %s" % (pad, key, _dump_scalar(value)))
    return lines


def _dump_scalar(value):
    """One scalar value to YAML form."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    text = str(value)
    # Quote when it holds characters that confuse the subset parser.
    if any(ch in text for ch in (":", "#", "'", '"', "\n")) or text == "":
        return '"%s"' % text.replace('"', '\\"')
    return text


def ensure_config_file(path=None):
    """Create the config file when missing; return its path.

    The file is created holding DEFAULT_CONFIG in YAML format + an
    explanatory comment, with file mode 0600 (it may hold a token).
    When the file already exists, do NOT overwrite it — return the
    path as-is.
    """
    path = path or CONFIG_PATH
    if os.path.exists(path):
        return path
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    header = (
        "# wp-audit — tool configuration (simple YAML)\n"
        "#\n"
        "# lab_url: local lab WordPress URL. MUST be localhost — wp-audit\n"
        "#   only attacks the local lab, never put a live host here.\n"
        "# default_roles: roles used by dynamic probes (lowest order\n"
        "#   first). Do not add editor/admin roles here.\n"
        "# notifications.telegram: send notifications via the Telegram bot\n"
        "#   (token + chat id are set SEPARATELY in telegram.conf / env,\n"
        "#   NOT in this file).\n"
        "# notifications.termux: system-notification fallback (best-effort).\n"
        "# wpscan_token: WPScan API token (optional). When set, KEEP this\n"
        "#   file at mode 0600 and never commit it to the repo.\n"
        "# severity_focus: which severities the tool FOCUSES on (ON/OFF).\n"
        "#   Repo default (spec #9): ALL ON. Personal setup:\n"
        "#   low OFF, medium/high/critical/zero-day ON (in the personal\n"
        "#   config, not in the repo). Focus drives hunt ranking,\n"
        "#   probe order, and in-focus vs parked labels — NOT blocking\n"
        "#   (findings are still recorded).\n"
        "# language: tool language (en default | id). \"en\" = everything\n"
        "#   English. \"id\" = ONLY the verbose log + menu + manual-test.md\n"
        "#   become Indonesian; report/documentation/PoC/technique and\n"
        "#   finding messages stay English.\n"
        "# no_rate_limit: true = rate limit OFF (default; local\n"
        "#   lab). false = rate limit ON. Forced false when\n"
        "#   --allow-remote-lab is used (safety override). Set it\n"
        "#   with `settings set rate_limit <on|off>` (positive\n"
        "#   polarity) or the settings menu.\n"
        "# telegram_autodelete_seconds: non-finding Telegram notifications\n"
        "#   (test, queue summary, digest) auto-delete after N seconds\n"
        "#   (default 60; 0 = do not delete). Findings are PERMANENT.\n"
        "# queue.static_only: when true, the queue only runs the static\n"
        "#   phase (no dynamic probes / no lab).\n"
        "\n")
    body = "\n".join(_dump_simple_yaml(DEFAULT_CONFIG)) + "\n"
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(header + body)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass  # chmod failed (e.g. FS does not support it) -> file is still created
    return path


def _mask_token(config):
    """A copy of the config with wpscan_token masked (for printing)."""
    masked = copy.deepcopy(config)
    if masked.get("wpscan_token"):
        masked["wpscan_token"] = "***"
    return masked


def cmd_config(args):
    """CLI handler for `wp-audit config`.

    `args` has `show` (bool) and `init` (bool):
    - init -> ensure_config_file + print the path
    - show (or no flag) -> print the effective config as simple YAML;
      the token is shown as `***` when present.
    Returns 0.
    """
    if getattr(args, "init", False):
        path = ensure_config_file()
        print("config created: %s" % path)
        print("Effective config:")
        print("\n".join(_dump_simple_yaml(_mask_token(effective_config()))))
        return 0
    # show, or no flag -> print the effective config.
    print("\n".join(_dump_simple_yaml(_mask_token(effective_config()))))
    return 0


if __name__ == "__main__":
    # Manual use: python3 -m wpaudit.toolconfig [--init] [--show]
    import sys

    class _Args(object):
        def __init__(self, init=False, show=False):
            self.init = init
            self.show = show

    flags = set(sys.argv[1:])
    sys.exit(cmd_config(_Args(init="--init" in flags,
                              show="--show" in flags)))
