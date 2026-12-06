"""wp-audit — audit from a local ZIP file or a direct download URL.

Normal audits take a wordpress.org slug and fetch the plugin from
wordpress.org. This module covers the other two input forms:

- a local plugin/theme ZIP file (``wp-audit ./my-plugin.zip`` or
  ``wp-audit --zip /path/to/my-plugin.zip``), e.g. a beta build or a
  premium plugin the user already has on disk;
- a direct download URL (``wp-audit --url <url>``), e.g. a beta build
  hosted somewhere, including Google Drive share links (converted to
  the direct-download form automatically).

Only the file is ever used: the code inside is audited statically and
probed in the local lab, exactly like a slug audit. Nothing here
executes plugin code, and nothing here talks to a live site.

Python 3.8+ stdlib only. All functions that touch the network go
through the existing transport (utils.download_binary); validation is
pure and unit-testable with dummy ZIPs.
"""

import os
import re
import urllib.parse
import zipfile

from .utils import download_binary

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


# How many bytes of a file header are read when looking for the
# WordPress plugin/theme header block (it always sits at the top).
_HEADER_READ_BYTES = 8192

_PLUGIN_NAME_RE = re.compile(
    r"^\s*\*?\s*Plugin Name:\s*(.+?)\s*$", re.MULTILINE)
_THEME_NAME_RE = re.compile(
    r"^\s*\*?\s*Theme Name:\s*(.+?)\s*$", re.MULTILINE)
_VERSION_RE = re.compile(
    r"^\s*\*?\s*Version:\s*(.+?)\s*$", re.MULTILINE)
_DRIVE_FILE_RE = re.compile(r"/file/d/([^/]+)")

# Google Drive download form: /uc?export=download&id=<ID>
_DRIVE_DOWNLOAD_URL = "https://drive.google.com/uc?export=download&id=%s"


def _slugify(value):
    """Turn a name into a wordpress.org-style slug (lowercase, dashes)."""
    slug = re.sub(r"[^a-z0-9]+", "-", (value or "").lower()).strip("-")
    return slug


def _header_value(text, pattern):
    """First match of a header pattern, stripped, or None."""
    match = pattern.search(text or "")
    if not match:
        return None
    value = match.group(1).strip()
    return value or None


def _top_level_dirs(members):
    """Set of first path components shared by the zip members."""
    tops = set()
    for name in members:
        parts = name.replace("\\", "/").split("/")
        if len(parts) > 1 and parts[0]:
            tops.add(parts[0])
    return tops


def _depth(name):
    """Path depth of a zip member (0 = at the zip root)."""
    return len([p for p in name.replace("\\", "/").split("/") if p]) - 1


def _tokens(slug):
    """Word tokens of a slug (split on dashes, empty parts dropped)."""
    return set(p for p in (slug or "").split("-") if p)


def _shares_token(slug_a, slug_b):
    """True when two slugs share at least one word token.

    Used for the folder-vs-header check: a plugin folder is often a
    short form of its display name ("akismet" vs "Akismet Anti-Spam",
    "wordpress-seo" vs "Yoast SEO"), so exact equality would warn on
    most real plugins. Sharing one token means the folder is a
    recognizable form of the name; sharing none means the folder and
    the code inside look like two different plugins.
    """
    return bool(_tokens(slug_a) & _tokens(slug_b))


def slug_mismatch_info(zip_path, requested_slug=None):
    """Compare a zip's top-level folder against the requested slug
    and the slug derived from the plugin/theme headers.

    ``requested_slug`` is the slug the user asked to audit (slug
    mode); pass None when there is none (a local zip or a direct URL
    — the identity then comes from the zip itself).

    Returns a dict: mismatch (bool), folder (the single top-level
    folder, None when the zip has none or several), requested (the
    requested slug, slugified, or None), header_slug (the Plugin/Theme
    Name slugified), header_name, derived_slug (the slug inspect_zip
    derives), kind, and reasons (one plain line per failed
    comparison, empty when everything agrees).

    A mismatch is reported when:
    - the folder differs from the requested slug (exact, after
      slugifying both — a wordpress.org zip always carries the slug
      as its folder), or
    - the folder (or, with no single folder, the derived slug) shares
      no word token with the header slug — the folder and the code
      inside look like two different plugins.

    Raises ValueError exactly like inspect_zip when the file is not a
    valid plugin/theme zip. Pure: reads the zip headers only, never
    extracts or executes anything.
    """
    info = inspect_zip(zip_path)
    folder = info.get("top_dir")
    header_slug = _slugify(info.get("name") or "")
    requested = _slugify(requested_slug) if requested_slug else None
    reasons = []
    if requested:
        compared = folder or info["slug"]
        if compared != requested:
            reasons.append(
                "folder %r does not match requested slug %r"
                % (compared, requested_slug))
    compared_header = folder or info["slug"]
    if header_slug and compared_header \
            and not _shares_token(compared_header, header_slug):
        reasons.append(
            "folder %r does not match the plugin/theme name %r "
            "(header slug %r)"
            % (compared_header, info.get("name"), header_slug))
    return {
        "mismatch": bool(reasons),
        "folder": folder,
        "requested": requested,
        "header_slug": header_slug,
        "header_name": info.get("name"),
        "derived_slug": info["slug"],
        "kind": info["kind"],
        "reasons": reasons,
    }


def format_slug_mismatch_banner(info):
    """Loud banner lines for a slug mismatch (plain text, no color).

    Names both sides — the requested slug and the folder/header slug
    actually in the zip — so the user can tell at a glance whether
    the wrong code is about to be audited. Returned as a list of
    lines; the caller prints them (always visible, never silenced
    by --quiet) and then asks for confirmation.
    """
    requested = info.get("requested")
    folder = info.get("folder") or info.get("derived_slug")
    lines = [
        "=" * 70,
        "  WARNING: SLUG MISMATCH — the code in this zip may not be",
        "  what you asked to audit.",
        "-" * 70,
    ]
    if requested:
        lines.append("  Requested slug:   %s" % requested)
    lines.append("  Folder in the zip: %s" % folder)
    lines.append("  %s name: %s (slug from header: %s)"
                 % (info.get("kind") or "plugin",
                    info.get("header_name") or "?",
                    info.get("header_slug") or "?"))
    lines.append("  Slug that would be audited: %s"
                 % info.get("derived_slug"))
    for reason in info.get("reasons") or []:
        lines.append("  Problem: %s" % reason)
    lines += [
        "  Auditing the wrong code wastes the audit and can put",
        "  findings against the wrong plugin in the report.",
        "  Type YES to audit this code anyway, or anything else",
        "  to cancel.",
        "=" * 70,
    ]
    return lines


def normalize_download_url(url):
    """Normalize a direct download URL.

    - Google Drive share links are converted to the direct-download
      form: ``/file/d/<ID>/view`` and ``/open?id=<ID>`` both become
      ``https://drive.google.com/uc?export=download&id=<ID>`` (an
      ``/uc?id=<ID>`` link gets ``export=download`` added).
    - Any other http(s) URL is returned unchanged.
    - Anything else raises ValueError with a clear message.

    Note: very large Drive files can still be refused by Google's
    virus-scan warning page (the download then returns HTML, not a
    zip) — that is caught later by the zip validation, not here.
    """
    if not isinstance(url, str) or not url.strip():
        raise ValueError(_t("empty_download_url_give_a_direct_zip_lin", "empty download URL — give a direct .zip link "
                         "or a Google Drive share link"))
    url = url.strip()
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(
            _t("download_url_must_start_with_http_or_htt", "download URL must start with http:// or https://: %s") % url)
    host = (parsed.netloc or "").lower()
    if "drive.google.com" in host:
        match = _DRIVE_FILE_RE.search(parsed.path or "")
        if match:
            return _DRIVE_DOWNLOAD_URL % match.group(1)
        query = urllib.parse.parse_qs(parsed.query or "")
        ids = query.get("id")
        if ids and ids[0]:
            return _DRIVE_DOWNLOAD_URL % ids[0]
        raise ValueError(
            _t("google_drive_link_not_recognized_open_th", "Google Drive link not recognized — open the file in Drive "
            "and copy the share link (…/file/d/<ID>/view): %s") % url)
    return url


def inspect_zip(zip_path):
    """Validate a plugin/theme ZIP and read its identity from it.

    Returns a dict: kind ("plugin" | "theme"), slug, top_dir (the
    single top-level folder, None when the zip has none or several),
    name, version (None when the header has no Version line),
    main_file (the file that carries the header, zip-relative path).

    Raises ValueError when the file is not a zip, or when it contains
    no WordPress plugin header (``Plugin Name:`` in a PHP file) and
    no theme header (``Theme Name:`` in style.css) — with a message
    that says what was checked, never a guessed identity.

    Slug derivation: the single top-level directory when the zip has
    one (the usual wordpress.org layout), otherwise the main plugin
    file name (without .php) or the zip file name (themes without a
    top-level directory).
    """
    if not os.path.isfile(zip_path):
        raise ValueError(_t("zip_file_not_found", "zip file not found: %s") % zip_path)
    if not zipfile.is_zipfile(zip_path):
        raise ValueError(_t("not_a_valid_zip_file", "not a valid zip file: %s") % zip_path)
    try:
        zf = zipfile.ZipFile(zip_path, "r")
    except zipfile.BadZipFile:
        raise ValueError(_t("not_a_valid_zip_file", "not a valid zip file: %s") % zip_path)
    with zf:
        names = [m.filename for m in zf.infolist() if not m.is_dir()]
        if not names:
            raise ValueError(
                _t("zip_is_empty_no_files_inside", "zip is empty (no files inside): %s") % zip_path)
        tops = _top_level_dirs(names)

        # Theme first: style.css at the zip root (or one level down)
        # carrying "Theme Name:" — a plugin zip can contain a
        # style.css too, but never one with a theme header.
        for name in names:
            base = name.replace("\\", "/").split("/")[-1].lower()
            if base != "style.css" or _depth(name) > 1:
                continue
            try:
                head = zf.read(name)[:_HEADER_READ_BYTES].decode(
                    "utf-8", errors="replace")
            except (KeyError, OSError):
                continue
            theme_name = _header_value(head, _THEME_NAME_RE)
            if theme_name:
                slug = _slugify(next(iter(tops), "")) \
                    if len(tops) == 1 else ""
                if not slug:
                    slug = _slugify(os.path.splitext(
                        os.path.basename(zip_path))[0])
                if not slug:
                    raise ValueError(
                        _t("theme_zip_has_no_usable_slug_no_top_leve", "theme zip has no usable slug (no top-level "
                        "directory, no file name): %s") % zip_path)
                return {
                    "kind": "theme",
                    "slug": slug,
                    "top_dir": next(iter(tops)) if len(tops) == 1 else None,
                    "name": theme_name,
                    "version": _header_value(head, _VERSION_RE),
                    "main_file": name,
                }

        # Plugin: any PHP file (top two levels first) carrying
        # "Plugin Name:" in its header block.
        php_files = sorted(
            (n for n in names if n.lower().endswith(".php")),
            key=lambda n: (_depth(n), n))
        for name in php_files:
            try:
                head = zf.read(name)[:_HEADER_READ_BYTES].decode(
                    "utf-8", errors="replace")
            except (KeyError, OSError):
                continue
            plugin_name = _header_value(head, _PLUGIN_NAME_RE)
            if not plugin_name:
                continue
            slug = _slugify(next(iter(tops), "")) \
                if len(tops) == 1 else ""
            if not slug:
                slug = _slugify(os.path.splitext(
                    os.path.basename(name))[0])
            if not slug:
                raise ValueError(
                    _t("plugin_zip_has_no_usable_slug_no_top_lev", "plugin zip has no usable slug (no top-level "
                    "directory, no main file name): %s") % zip_path)
            return {
                "kind": "plugin",
                "slug": slug,
                "top_dir": next(iter(tops)) if len(tops) == 1 else None,
                "name": plugin_name,
                "version": _header_value(head, _VERSION_RE),
                "main_file": name,
            }

    raise ValueError(
        _t("not_a_wordpress_plugin_theme_zip_no_file", "not a WordPress plugin/theme zip: %s — no file carries a "
        "\"Plugin Name:\" header and no style.css carries a "
        "\"Theme Name:\" header") % zip_path)


def download_url_zip(url, dest_path):
    """Download a zip from a URL and validate it as a plugin/theme zip.

    The URL is normalized first (Google Drive share links converted),
    then downloaded with the existing transport (retry + resume,
    zip-validity check). The downloaded file is then validated with
    inspect_zip. Returns the inspect_zip info dict.

    Raises ValueError (not OSError) on every failure — download error,
    non-zip content (e.g. an HTML share page instead of the file), or
    a zip without a plugin/theme header — so the CLI can print one
    clear message.
    """
    norm_url = normalize_download_url(url)
    try:
        download_binary(norm_url, dest_path)
    except OSError as exc:
        raise ValueError(
            _t("could_not_download_a_plugin_theme_zip_fr", "could not download a plugin/theme zip from %s: %s")
            % (norm_url, exc))
    try:
        return inspect_zip(dest_path)
    except ValueError as exc:
        raise ValueError(
            _t("downloaded_file_from_is", "downloaded file from %s is %s") % (norm_url, exc))
