"""wp-audit — wordlist hasil panen dari kode plugin (untuk ffuf).

Modul ini memanen token dari kode sumber plugin/tema — nama route REST,
nama aksi AJAX, nama option, nama shortcode, nama field form, dan kunci
$_GET/$_POST — lalu menulisnya sebagai wordlist (satu token per baris,
unik, terurut) untuk dipakai ffuf di Stage 3.

Kenapa dipanen, bukan pakai SecLists mentah? SecLists itu generik:
ribuan kata yang tidak ada hubungannya dengan plugin yang diaudit.
Wordlist hasil panen jauh lebih kecil dan tepat sasaran — route dan
parameter yang BENAR-BENAR ada di kode plugin — jadi ffuf lebih cepat
dan lebih sedikit membanjiri lab HP.

Dipakai Stage 3 (run_stage3) SEBELUM menjalankan ffuf: bila panen
berhasil, ffuf memakai wordlist ini; bila gagal/tidak ada root_dir,
ffuf jatuh kembali ke _wordlist_path() (data/wordlists/ atau inline).

Python 3.8+ stdlib saja. Komentar Bahasa Indonesia.
"""

import os
import re

# Direktori yang dilewati saat memanen (dependensi / VCS / tes — bukan
# kode plugin itu sendiri).
_SKIP_DIRS = {".git", ".svn", "node_modules", "vendor", "tests", "test",
              "__pycache__"}

# Panjang token minimal — token 1 huruf (mis. "a", "x") hanya noise.
_MIN_TOKEN_LEN = 2

# --- Pola panen (regex atas isi file PHP/JS) -------------------------------
# Tiap pola menghasilkan token dari group yang ditangkap.
_REST_RE = re.compile(
    r"register_rest_route\s*\(\s*['\"]([^'\"]+)['\"]\s*,\s*['\"]([^'\"]+)['\"]")
_SHORTCODE_RE = re.compile(
    r"add_shortcode\s*\(\s*['\"]([^'\"]+)['\"]")
_OPTION_RE = re.compile(
    r"(?:get_option|update_option|delete_option|add_option)\s*\(\s*['\"]([^'\"]+)['\"]")
_AJAX_RE = re.compile(
    r"add_action\s*\(\s*['\"]wp_ajax_(?:nopriv_)?([^'\"]+)['\"]")
_ADMIN_POST_RE = re.compile(
    r"add_action\s*\(\s*['\"]admin_post_(?:nopriv_)?([^'\"]+)['\"]")
_FORM_FIELD_RE = re.compile(
    r"""name\s*=\s*['"]([^'"]+)['"]""")
_REQUEST_KEY_RE = re.compile(
    r"""\$_(?:GET|POST|REQUEST|COOKIE)\s*\[\s*['"]([^'"]+)['"]""")
# Versi di nama file, mis. jquery-3.6.0.min.js -> "3.6.0" (bukan token
# wordlist, tapi berguna untuk deps.py — tidak dipakai di sini).


def _add_token(tokens, sources, category, value):
    """Tambah satu token mentah: pecah jadi segmen + sub-bagian.

    - "my-plugin/v1/items" -> "my-plugin", "v1", "items", "my", "plugin".
    - "my_option_name" -> "my_option_name", "my", "option", "name".
    Token disimpan lowercase, unik (set), dan dicatat jumlah per kategori.
    """
    if not value:
        return
    value = value.strip().strip("/")
    if not value:
        return
    candidates = {value.lower()}
    for seg in re.split(r"[/]", value):
        if seg:
            candidates.add(seg.lower())
            for part in re.split(r"[-_]", seg):
                if part:
                    candidates.add(part.lower())
    for tok in candidates:
        # Hanya token path/identifier yang valid untuk ffuf — buang
        # noise dari route regex WP, mis. "(?P<id>\d+)" dari
        # '/items/(?P<id>\d+)' (segmen "items" tetap kepanen).
        if (len(tok) >= _MIN_TOKEN_LEN
                and re.fullmatch(r"[a-z0-9][a-z0-9_\-/]*", tok)):
            if tok not in tokens:
                tokens.add(tok)
                sources[category] = sources.get(category, 0) + 1


def _harvest_text(tokens, sources, text):
    """Panen semua pola dari satu isi file (teks)."""
    for namespace, route in _REST_RE.findall(text):
        _add_token(tokens, sources, "rest_routes", namespace)
        _add_token(tokens, sources, "rest_routes", route)
    for name in _SHORTCODE_RE.findall(text):
        _add_token(tokens, sources, "shortcodes", name)
    for name in _OPTION_RE.findall(text):
        _add_token(tokens, sources, "options", name)
    for name in _AJAX_RE.findall(text):
        _add_token(tokens, sources, "ajax_actions", name)
    for name in _ADMIN_POST_RE.findall(text):
        _add_token(tokens, sources, "ajax_actions", name)
    for name in _FORM_FIELD_RE.findall(text):
        _add_token(tokens, sources, "form_fields", name)
    for name in _REQUEST_KEY_RE.findall(text):
        _add_token(tokens, sources, "request_keys", name)


def harvest_wordlist(root_dir, out_path=None, audit_dir=None):
    """Panen wordlist dari kode plugin di `root_dir`.

    - `root_dir`: direktori root plugin/tema hasil ekstrak (wajib ada).
    - `out_path`: file wordlist tujuan. Bila None: pakai
      <audit_dir>/wordlist.txt bila `audit_dir` diberikan, kalau tidak
      /tmp/wp-audit-wordlist-<nama-plugin>.txt.
    - Mengembalikan {"count", "path", "sources": {...}}; "sources"
      menghitung token unik per kategori (rest_routes, ajax_actions,
      options, shortcodes, form_fields, request_keys).
    - Bila root_dir tidak ada / tidak ada token: tetap menulis file
      (boleh kosong) dan mengembalikan count 0 — pemanggil (Stage 3)
      yang memutuskan fallback ke wordlist inline.
    """
    root_dir = os.path.abspath(root_dir) if root_dir else ""
    tokens = set()
    sources = {}
    if os.path.isdir(root_dir):
        for dirpath, dirnames, filenames in os.walk(root_dir):
            # Lewati direktori yang tidak relevan (in-place, supaya
            # os.walk tidak masuk ke dalamnya).
            dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
            for fname in filenames:
                if not fname.endswith((".php", ".js")):
                    continue
                path = os.path.join(dirpath, fname)
                try:
                    with open(path, "r", encoding="utf-8",
                              errors="ignore") as fh:
                        _harvest_text(tokens, sources, fh.read())
                except OSError:
                    continue
    if out_path is None:
        if audit_dir:
            out_path = os.path.join(audit_dir, "wordlist.txt")
        else:
            base = os.path.basename(root_dir.rstrip(os.sep)) or "plugin"
            out_path = os.path.join("/tmp",
                                    "wp-audit-wordlist-%s.txt" % base)
    out_dir = os.path.dirname(out_path)
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(sorted(tokens)))
        if tokens:
            fh.write("\n")
    return {"count": len(tokens), "path": out_path, "sources": sources}


def harvest_from_static(static_data, out_path=None, audit_dir=None):
    """Panen wordlist dari `entry_points` di static.json (tanpa baca file).

    Dipakai bila root_dir plugin tidak tersedia lagi (mis. hasil audit
    lama yang hanya menyisakan static.json) — token diambil dari nama
    entry point yang sudah direkam static.analyze(): route REST dipecah
    per segmen, aksi AJAX/shortcode dipakai utuh.
    """
    tokens = set()
    sources = {}
    entries = []
    if isinstance(static_data, dict):
        entries = static_data.get("entry_points") or []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        etype = (entry.get("type") or "").lower()
        name = (entry.get("name") or "").strip()
        if not name:
            continue
        if etype == "rest":
            _add_token(tokens, sources, "rest_routes", name)
        elif etype in ("ajax", "admin_post"):
            _add_token(tokens, sources, "ajax_actions", name)
        elif etype == "shortcode":
            _add_token(tokens, sources, "shortcodes", name)
        else:
            _add_token(tokens, sources, "entry_points", name)
    sources["entry_points"] = len(entries)
    if out_path is None:
        if audit_dir:
            out_path = os.path.join(audit_dir, "wordlist.txt")
        else:
            out_path = "/tmp/wp-audit-wordlist-static.txt"
    out_dir = os.path.dirname(out_path)
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(sorted(tokens)))
        if tokens:
            fh.write("\n")
    return {"count": len(tokens), "path": out_path, "sources": sources}


def save_target_wordlist(slug, words):
    """Save a per-target wordlist (v1.1 STUB — raises NotImplementedError).

    Design (for the v1.1 implementation):
      - File: hunt/wordlists/<slug>.txt — one token per line, unique,
        sorted — persisted ACROSS audits of the same target, so a
        re-audit starts from the previous harvest instead of from
        zero.
      - Each run MERGES: new tokens from harvest_wordlist() are
        unioned with the saved file (never overwritten blindly), so
        tokens only grow; a token is never dropped just because one
        version of the plugin removed the route that produced it.
      - `words` is an iterable of token strings; the function returns
        {"slug", "path", "count"} on success.
      - The audit report records the wordlist path + token count, so
        a Stage 3 ffuf run is reproducible from the saved file alone.
    """
    raise NotImplementedError("v1.1")


def load_target_wordlist(slug):
    """Load a saved per-target wordlist (v1.1 STUB — raises
    NotImplementedError).

    Design (for the v1.1 implementation):
      - Reads hunt/wordlists/<slug>.txt (see save_target_wordlist)
        and returns a sorted list of unique tokens.
      - Returns [] when no saved wordlist exists for the slug (not
        an error — a first audit simply has nothing saved yet).
      - Callers (Stage 3) use the loaded tokens first, then fall back
        to a fresh harvest_wordlist() run when the file is missing.
    """
    raise NotImplementedError("v1.1")


if __name__ == "__main__":
    import sys
    # Tes cepat manual: python3 -m wpaudit.wordlists <root_dir> [out]
    root = sys.argv[1] if len(sys.argv) > 1 else "."
    out = sys.argv[2] if len(sys.argv) > 2 else None
    result = harvest_wordlist(root, out)
    print("wordlist: %d token -> %s" % (result["count"], result["path"]))
    print("sumber: %s" % result["sources"])
