"""toolconfig.py — file konfigurasi tool wp-audit (~/.config/wp-audit/config.yaml).

- `CONFIG_PATH` — path default file config.
- `DEFAULT_CONFIG` — nilai bawaan tool.
- `parse_simple_yaml(text)` — parser subset YAML (tanpa PyYAML, stdlib saja).
- `load_tool_config(path=None)` — DEFAULT di-merge dengan isi file.
- `effective_config(cli_overrides=None)` — DEFAULT + file + override CLI.
- `ensure_config_file(path=None)` — buat file config bila belum ada (0600).
- `cmd_config(args)` — handler CLI `wp-audit config`.

PERINGATAN KEAMANAN: file config bisa berisi `wpscan_token`. Token TIDAK
PERNAH dicetak ke stdout/log — cmd_config menampilkannya sebagai `***`.
File config yang dibuat tool ini selalu mode 0600.
"""

import copy
import os

# Path default file config tool.
CONFIG_PATH = os.path.expanduser("~/.config/wp-audit/config.yaml")

# Nilai bawaan. `wpscan_token` kosong = WPScan tidak dipakai (opsional).
# `severity_focus` default repo (spec #9): SEMUA ON. Arief mematikan
# Low di config pribadinya (bukan di repo).
# `language` bahasa tool (en default | id); `lang` lama tetap dibaca
# sebagai alias. `no_rate_limit` true = tanpa throttling (lab
# localhost); `telegram_autodelete_seconds` 60 = notifikasi non-finding
# auto-hapus setelah 60 detik.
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
}

# Kunci khusus di hasil parse_simple_yaml: daftar peringatan parse.
_WARNINGS_KEY = "_parse_warnings"


def _strip_comment(line):
    """Buang komentar `# ...` di luar string ber-quote.

    `#` di dalam "..." atau '...' (mis. URL dengan fragment) dipertahankan.
    """
    in_single = False
    in_double = False
    for i, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            # Komentar dimulai di sini (boleh di awal atau setelah spasi).
            return line[:i].rstrip()
    return line.rstrip()


def _parse_scalar(raw):
    """Parse satu nilai skalar YAML sederhana.

    - "..." / '...' -> string tanpa quote
    - true/false (apa pun kapitalnya) -> bool
    - angka bulat / desimal -> int / float
    - kosong -> None (artinya: nilai belum tentu, atau container di bawahnya)
    - selain itu -> string apa adanya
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
    """Jumlah spasi di awal baris (tab dihitung 1 spasi per tab)."""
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
    """Parse subset YAML yang dipakai file config wp-audit.

    Yang didukung:
    - baris `kunci: nilai` di top-level
    - satu level nesting via indent 2 spasi
      (`notifications:` lalu `  telegram: true`)
    - list dengan `- item` di bawah kunci tanpa nilai
    - komentar `#`, string ber-quote / tanpa quote, boolean, angka

    Baris yang tidak bisa diparse TIDAK membuat crash: baris itu dilewati
    dan dicatat di kunci khusus `_parse_warnings` (list string).
    Mengembalikan dict (termasuk `_parse_warnings`, selalu ada).
    """
    result = {_WARNINGS_KEY: []}
    warnings = result[_WARNINGS_KEY]
    if text is None:
        return result
    # Kumpulkan baris yang bermakna (buang komentar + baris kosong),
    # tapi simpan indent aslinya.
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
            # Baris ber-indent tanpa induk yang dikenali -> lewati.
            warnings.append("baris %d: indent tanpa induk, dilewati: %r"
                            % (lineno, content))
            i += 1
            continue
        if content.startswith("- "):
            warnings.append("baris %d: item list di top-level tanpa kunci, "
                            "dilewati: %r" % (lineno, content))
            i += 1
            continue
        if ":" not in content:
            warnings.append("baris %d: tidak ada ':', dilewati: %r"
                            % (lineno, content))
            i += 1
            continue
        key, _, raw_value = content.partition(":")
        key = key.strip()
        if not key:
            warnings.append("baris %d: kunci kosong, dilewati: %r"
                            % (lineno, content))
            i += 1
            continue
        value = _parse_scalar(raw_value)
        if value is not None:
            # Nilai skalar biasa. Peringatan bila baris berikut ber-indent
            # (blok anak di bawah kunci yang sudah punya nilai) — dilewati.
            result[key] = value
            i += 1
            continue
        # Nilai kosong -> cari blok anak ber-indent di bawahnya.
        children = []
        j = i + 1
        while j < len(lines):
            child_lineno, child_line = lines[j]
            if _indent_of(child_line) == 0:
                break
            children.append((child_lineno, child_line))
            j += 1
        if not children:
            # Kunci tanpa nilai dan tanpa anak -> None (tidak menimpa
            # default saat merge).
            result[key] = None
            i += 1
            continue
        first = children[0][1].strip()
        if first.startswith("- ") or first == "-":
            # List: `- item` (item boleh skalar saja di subset ini).
            items = []
            for child_lineno, child_line in children:
                item_text = child_line.strip()
                if not (item_text.startswith("- ") or item_text == "-"):
                    warnings.append(
                        "baris %d: bukan item list di bawah %r, dilewati: %r"
                        % (child_lineno, key, item_text))
                    continue
                item_raw = item_text[1:].strip()
                items.append(_parse_scalar(item_raw))
            result[key] = items
        else:
            # Dict bersarang satu level: `  kunci: nilai`.
            nested = {}
            for child_lineno, child_line in children:
                child_text = child_line.strip()
                if ":" not in child_text:
                    warnings.append(
                        "baris %d: tidak ada ':' di bawah %r, dilewati: %r"
                        % (child_lineno, key, child_text))
                    continue
                child_key, _, child_raw = child_text.partition(":")
                child_key = child_key.strip()
                if not child_key:
                    warnings.append(
                        "baris %d: kunci kosong di bawah %r, dilewati"
                        % (child_lineno, key))
                    continue
                nested[child_key] = _parse_scalar(child_raw)
            result[key] = nested
        i = j
    return result


def _deep_merge(base, override):
    """Merge `override` ke atas `base` (nested dict di-merge per kunci).

    - dict + dict -> merge rekursif per kunci
    - nilai None di override -> tidak menimpa (dianggap "tidak diisi")
    - selain itu -> override menang
    Mengembalikan dict baru; argumen tidak diubah.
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
    """Muat config efektif: DEFAULT di-merge dengan isi file bila ada.

    File tidak ada -> DEFAULT saja. File rusak / baris tidak bisa diparse
    -> baris itu dilewati (lihat parse_simple_yaml), sisanya tetap dipakai.
    TIDAK PERNAH mencetak nilai wpscan_token.
    """
    path = path or CONFIG_PATH
    config = copy.deepcopy(DEFAULT_CONFIG)
    try:
        with open(path, "r", encoding="utf-8") as handle:
            parsed = parse_simple_yaml(handle.read())
    except OSError:
        return config  # file tidak ada / tidak bisa dibaca -> DEFAULT
    config = _deep_merge(config, parsed)
    # Alias lama: kunci `lang` (spec #8) tetap dibaca bila `language`
    # (spec #9) tidak ada di file — tapi `language` menang bila ada.
    if "language" not in parsed and "lang" in parsed:
        config["language"] = parsed.get("lang")
    return config


def effective_config(cli_overrides=None):
    """Config efektif: DEFAULT + file + cli_overrides (CLI menang).

    `cli_overrides` dict biasa (mis. {"lab_url": "..."}); nested dict
    di-merge per kunci, bukan ditimpa utuh.
    """
    config = load_tool_config()
    if cli_overrides:
        config = _deep_merge(config, cli_overrides)
    return config


def _dump_simple_yaml(config, indent=0):
    """Serialisasi dict sederhana ke YAML (subset yang bisa diparse ulang).

    Token TIDAK PERNAH ditulis di sini — pemanggil harus menyamarkan dulu.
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
    """Satu nilai skalar ke bentuk YAML."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    text = str(value)
    # Quote bila mengandung karakter yang membingungkan parser subset.
    if any(ch in text for ch in (":", "#", "'", '"', "\n")) or text == "":
        return '"%s"' % text.replace('"', '\\"')
    return text


def ensure_config_file(path=None):
    """Buat file config bila belum ada; kembalikan path-nya.

    File dibuat berisi DEFAULT_CONFIG dalam format YAML + komentar
    penjelasan, dengan mode file 0600 (bisa berisi token). Bila file
    sudah ada, JANGAN ditimpa — kembalikan path apa adanya.
    """
    path = path or CONFIG_PATH
    if os.path.exists(path):
        return path
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    header = (
        "# wp-audit — konfigurasi tool (YAML sederhana)\n"
        "#\n"
        "# lab_url: URL lab WordPress lokal. HARUS localhost — wp-audit\n"
        "#   hanya menyerang lab lokal, jangan pernah isi host live.\n"
        "# default_roles: peran yang dipakai probe dinamis (urutan terendah\n"
        "#   dulu). Jangan tambahkan peran editor/admin di sini.\n"
        "# notifications.telegram: kirim notifikasi via bot Telegram\n"
        "#   (token + chat id diatur TERPISAH di telegram.conf / env,\n"
        "#   BUKAN di file ini).\n"
        "# notifications.termux: fallback termux-notification (best-effort).\n"
        "# wpscan_token: token WPScan API (opsional). Bila diisi, JAGA file\n"
        "#   ini tetap mode 0600 dan jangan pernah commit ke repo.\n"
        "# severity_focus: severity apa yang jadi FOKUS tool (ON/OFF).\n"
        "#   Default repo (spec #9): SEMUA ON. Setup pribadi Arief:\n"
        "#   low OFF, medium/high/critical/zero-day ON (di config\n"
        "#   pribadinya, bukan di repo). Fokus mengatur ranking hunt,\n"
        "#   urutan probe, dan label in-focus vs parked — BUKAN blokir\n"
        "#   (temuan tetap dicatat).\n"
        "# language: bahasa tool (en default | id). \"en\" = semuanya\n"
        "#   English. \"id\" = HANYA verbose log + menu + manual-test.md\n"
        "#   yang jadi Indonesia; report/dokumentasi/PoC/technique dan\n"
        "#   pesan finding tetap English.\n"
        "# no_rate_limit: true = tanpa throttling (default; lab\n"
        "#   localhost). false = rate limit menyala. Dipaksa false\n"
        "#   bila --allow-remote-lab dipakai.\n"
        "# telegram_autodelete_seconds: notifikasi Telegram non-finding\n"
        "#   (tes, ringkasan antrean, digest) auto-hapus setelah N detik\n"
        "#   (default 60; 0 = jangan hapus). Finding PERMANEN.\n"
        "# queue.static_only: bila true, antrean hanya menjalankan fase\n"
        "#   statis (tanpa probe dinamis / tanpa lab).\n"
        "\n")
    body = "\n".join(_dump_simple_yaml(DEFAULT_CONFIG)) + "\n"
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(header + body)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass  # chmod gagal (mis. FS tidak mendukung) -> file tetap dibuat
    return path


def _mask_token(config):
    """Salinan config dengan wpscan_token disamarkan (untuk dicetak)."""
    masked = copy.deepcopy(config)
    if masked.get("wpscan_token"):
        masked["wpscan_token"] = "***"
    return masked


def cmd_config(args):
    """Handler CLI `wp-audit config`.

    `args` punya `show` (bool) dan `init` (bool):
    - init -> ensure_config_file + cetak path
    - show (atau tanpa flag) -> cetak config efektif sebagai YAML
      sederhana; token ditampilkan sebagai `***` bila ada.
    Mengembalikan 0.
    """
    if getattr(args, "init", False):
        path = ensure_config_file()
        print("config dibuat: %s" % path)
        print("Config efektif:")
        print("\n".join(_dump_simple_yaml(_mask_token(effective_config()))))
        return 0
    # show, atau tanpa flag -> cetak config efektif.
    print("\n".join(_dump_simple_yaml(_mask_token(effective_config()))))
    return 0


if __name__ == "__main__":
    # Pemakaian manual: python3 -m wpaudit.toolconfig [--init] [--show]
    import sys

    class _Args(object):
        def __init__(self, init=False, show=False):
            self.init = init
            self.show = show

    flags = set(sys.argv[1:])
    sys.exit(cmd_config(_Args(init="--init" in flags,
                              show="--show" in flags)))
