"""wp-audit — wordlist result harvest from code plugin (for ffuf).

Module this harvest token from code source plugin/themes — name route REST,
name action AJAX, name option, name shortcode, name field form, and key
$_GET/$_POST — then writing it as wordlist (one token per line,
unique, ordered) for used ffuf in Stage 3.

Why harvest instead of using raw SecLists? SecLists is generic:
thousands of words unrelated with plugin that being audited.
The harvested wordlist is much smaller and exact target — route and
parameters that REALLY exist in the plugin code — so ffuf is faster
and fewer flooding the low-memory lab.

Used in Stage 3 (run_stage3) BEFORE running ffuf: if harvest
succeeded, ffuf uses this wordlist; if it fails / root_dir is not present,
ffuf falls back to _wordlist_path() (data/wordlists/ or inline).

Python 3.8+ stdlib only. Comments in English.
"""

import os
import re

try:  # used as a package
    from . import i18n as _i18n
except ImportError:  # used as a standalone module
    _i18n = None


def _t(key, default):
    """Localised user-facing string; English `default` when i18n is absent.

    The catalog entry is used when present; otherwise the English
    default is returned unchanged (output stays identical).
    """
    if _i18n is not None:
        try:
            if key in _i18n.STRINGS:
                return _i18n.t(key)
        except Exception:
            pass
    return default

# Directories skipped when harvesting (dependencies / VCS / tests — not
# code plugin that own).
_SKIP_DIRS = {".git", ".svn", "node_modules", "vendor", "tests", "test",
              "__pycache__"}

# Minimal token length — 1-letter tokens (e.g. "a", "x") are only noise.
_MIN_TOKEN_LEN = 2

# --- Pattern harvest (regex over PHP/JS file contents) -------------------------------
# Each pattern produces tokens from the captured group.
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
# Version in the file name, e.g. jquery-3.6.0.min.js -> "3.6.0" (not a token
# wordlist, but useful for deps.py — not used here).


def _add_token(tokens, sources, category, value):
    """Add one raw token: split into segments + sub-parts.

    - "my-plugin/v1/items" -> "my-plugin", "v1", "items", "my", "plugin".
    - "my_option_name" -> "my_option_name", "my", "option", "name".
    Token saved lowercase, unique (set), and recorded count per category.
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
        # Only path/identifier tokens valid for ffuf — discard
        # noise from route regex WP, e.g. "(?P<id>\d+)" from
        # '/items/(?P<id>\d+)' (segment "items" still harvested).
        if (len(tok) >= _MIN_TOKEN_LEN
                and re.fullmatch(r"[a-z0-9][a-z0-9_\-/]*", tok)):
            if tok not in tokens:
                tokens.add(tok)
                sources[category] = sources.get(category, 0) + 1


def _harvest_text(tokens, sources, text):
    """Harvest all pattern from one contents file (text)."""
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
    """Harvest wordlist from code plugin in `root_dir`.

    - `root_dir`: directory root plugin/themes result extract (required exists).
    - `out_path`: destination wordlist file. If None: use
      <audit_dir>/wordlist.txt if `audit_dir` is given, if not
      /tmp/wp-audit-wordlist-<name-plugin>.txt.
    - Return {"count", "path", "sources": {...}}; "sources"
      count token unique per category (rest_routes, ajax_actions,
      options, shortcodes, form_fields, request_keys).
    - If root_dir is not present / no tokens are present: still write the file
      (may be empty) and return count 0 — caller (Stage 3)
      that decides fallback to wordlist inline.
    """
    root_dir = os.path.abspath(root_dir) if root_dir else ""
    tokens = set()
    sources = {}
    if os.path.isdir(root_dir):
        for dirpath, dirnames, filenames in os.walk(root_dir):
            # Skip directory that not relevant (in-place, so that
            # os.walk not enter to inside it).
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
    """Harvest wordlist from `entry_points` in static.json (without read file).

    Used if the plugin root_dir is not available anymore (e.g. an audit result
    old one that only leaves static.json) — tokens taken from the name
    entry point that already recorded static.analyze(): route REST split
    per segment, action AJAX/shortcode used intact.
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


def _default_target_wordlists_dir():
    """Default per-target wordlist dir: hunt/wordlists/ under repo root."""
    return os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "hunt", "wordlists")


def _clean_tokens(words):
    """Normalize tokens: strip, lowercase, drop empties, unique, sorted."""
    cleaned = set()
    for word in words or []:
        token = str(word).strip().lower()
        if token:
            cleaned.add(token)
    return sorted(cleaned)


def save_target_wordlist(slug, words, base_dir=None):
    """Save a per-target wordlist (v1.1, real).

    File: hunt/wordlists/<slug>.txt — one token per line, unique,
    sorted — persisted ACROSS audits of the same target, so a
    re-audit starts from the previous harvest instead of from zero.
    Each run MERGES: new tokens are unioned with the saved file
    (never overwritten blindly), so tokens only grow; a token is
    never dropped just because one version of the plugin removed
    the route that produced it.
    `words` is an iterable of token strings; returns
    {"slug", "path", "count"} on success. `base_dir` overrides the
    hunt/wordlists/ dir (tests use a temp dir).
    """
    base_dir = base_dir or _default_target_wordlists_dir()
    os.makedirs(base_dir, exist_ok=True)
    path = os.path.join(base_dir, "%s.txt" % slug)
    merged = set(load_target_wordlist(slug, base_dir=base_dir))
    merged.update(_clean_tokens(words))
    tokens = sorted(merged)
    tmp_path = path + ".tmp"
    with open(tmp_path, "w", encoding="utf-8") as handle:
        handle.write("\n".join(tokens))
        if tokens:
            handle.write("\n")
    os.replace(tmp_path, path)
    return {"slug": slug, "path": path, "count": len(tokens)}


def load_target_wordlist(slug, base_dir=None):
    """Load a saved per-target wordlist (v1.1, real).

    Reads hunt/wordlists/<slug>.txt (see save_target_wordlist)
    and returns a sorted list of unique tokens.
    Returns [] when no saved wordlist exists for the slug (not
    an error — a first audit simply has nothing saved yet).
    """
    base_dir = base_dir or _default_target_wordlists_dir()
    path = os.path.join(base_dir, "%s.txt" % slug)
    if not os.path.isfile(path):
        return []
    tokens = set()
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                token = line.strip().lower()
                if token:
                    tokens.add(token)
    except OSError:
        return []
    return sorted(tokens)


if __name__ == "__main__":
    import sys
    # Test fast manual: python3 -m wpaudit.wordlists <root_dir> [out]
    root = sys.argv[1] if len(sys.argv) > 1 else "."
    out = sys.argv[2] if len(sys.argv) > 2 else None
    result = harvest_wordlist(root, out)
    print("wordlist: %d token -> %s" % (result["count"], result["path"]))
    print("source: %s" % result["sources"])
