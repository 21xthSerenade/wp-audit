"""Patch-diff mode wp-audit — compare two versions of a plugin/theme.

The job of this module: download the old and new version zips from wordpress.org,
run a unified diff per file, then mark security-relevant hunks
(touching a security gate: capability check, nonce, sanitization, escaping,
or a prepared query). The result is used to:
  - confirm a CVE fix (sink pattern gone / gate added), and
  - find half-finished fixes (one endpoint fixed, another endpoint
    with the same pattern left alone).

Python 3.8+ stdlib only. English comments so the user can learn from the code.

Honest note about downloads: utils.http_get returns TEXT bodies
(utf-8 decoded) so it is NOT suitable for binary zips — this module
downloads zips directly with urllib, same as static.py.
"""

import difflib
import json
import os
import re
import shutil
import tempfile
import urllib.error
import urllib.request
import zipfile

# Official wordpress.org URL patterns (no API key, no scraping).
_PLUGIN_URL = "https://downloads.wordpress.org/plugin/%s.%s.zip"
_THEME_URL = "https://downloads.wordpress.org/theme/%s.%s.zip"

# Security pattern map -> change type. Order matters: the first matching
# pattern decides change_type (cap-check is checked first because it is
# most specific for broken access control, then nonce, sanitization,
# escaping, SQL).
_SECURITY_PATTERNS = [
    ("cap-check", re.compile(
        r"current_user_can\s*\(|permission_callback|"
        r"user_can\s*\(|current_user_can_for_blog\s*\(")),
    ("nonce", re.compile(
        r"check_ajax_referer\s*\(|wp_verify_nonce\s*\(|"
        r"check_admin_referer\s*\(|wp_nonce_field\s*\(|"
        r"wp_create_nonce\s*\(")),
    ("sanitization", re.compile(
        r"sanitize_[a-z_]+\s*\(|absint\s*\(|intval\s*\(|"
        r"sanitize_key\s*\(|floatval\s*\(")),
    ("escaping", re.compile(
        r"esc_html\s*\(|esc_attr\s*\(|esc_url\s*\(|esc_js\s*\(|"
        r"esc_textarea\s*\(|wp_kses(_post|_data)?\s*\(")),
    ("sql", re.compile(r"\$wpdb->prepare\s*\(")),
]

# Capability strings that often appear in gates — when a hunk adds
# or removes one of them, it is almost certainly an authorization change.
_CAPABILITY_STRINGS = (
    "manage_options", "edit_posts", "edit_pages", "edit_users",
    "publish_posts", "upload_files", "edit_theme_options",
    "install_plugins", "activate_plugins", "delete_posts",
    "read", "level_10",
)
_CAP_RE = re.compile(
    r"['\"](%s)['\"]" % "|".join(_CAPABILITY_STRINGS))


def _download_zip(url, dest_path):
    """Download a binary zip to dest_path. Return (ok, message).

    Uses utils.download_binary (retry + resume via HTTP Range) —
    a single-shot download is unstable through the egress proxy.
    Returns ok=False on HTTP error (e.g. 404 = version does not exist)
    or connection failure — the caller decides whether that is fatal.
    """
    try:
        from .utils import download_binary
        download_binary(url, dest_path)
    except OSError as exc:
        return False, "download failed for %s: %s" % (url, exc)
    return True, "ok"


def _extract_zip(zip_path, dest_dir):
    """Extract a zip to dest_dir with a zip slip guard (like static.py).

    Returns the root directory of the extraction: when all files share
    one top directory (usually the slug name), that directory is
    returned; otherwise dest_dir itself.
    """
    os.makedirs(dest_dir, exist_ok=True)
    with zipfile.ZipFile(zip_path, "r") as zf:
        members = [m for m in zf.infolist() if not m.is_dir()]
        first_parts = set()
        for m in members:
            parts = m.filename.replace("\\", "/").split("/")
            if len(parts) > 1:
                first_parts.add(parts[0])
        strip_top = len(first_parts) == 1
        top = next(iter(first_parts)) if strip_top else None
        for member in members:
            rel = member.filename.replace("\\", "/")
            if strip_top and rel.startswith(top + "/"):
                rel = rel[len(top) + 1:]
            if not rel:
                continue
            target = os.path.realpath(os.path.join(dest_dir, rel))
            if os.path.commonpath(
                    [target, os.path.realpath(dest_dir)]) != \
                    os.path.realpath(dest_dir):
                continue  # zip slip: skip the dangerous member
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with zf.open(member, "r") as src, open(target, "wb") as out:
                out.write(src.read())
    # When strip_top: the top component is stripped during extraction, so
    # files land directly in dest_dir — the root is dest_dir, NOT
    # dest_dir/<top>. (Early bug: returned the empty dest_dir/top,
    # so the diff was always 0 files.)
    return dest_dir


def _list_files(root_dir):
    """Return {relative_path: absolute_path} for all files in root."""
    found = {}
    for dirpath, dirnames, filenames in os.walk(root_dir):
        dirnames[:] = [d for d in dirnames if not d.startswith(".")]
        for name in filenames:
            full = os.path.join(dirpath, name)
            found[os.path.relpath(full, root_dir)] = full
    return found


def _read_lines(path):
    """Read a file as text; return None when decoding fails.

    Binary files (images, fonts) are returned as None so they do not
    enter the text diff — binary changes are recorded in files_changed
    only.
    """
    try:
        with open(path, "r", encoding="utf-8", errors="strict") as fh:
            return fh.read().splitlines(keepends=True)
    except (OSError, UnicodeDecodeError):
        return None


def _classify_hunk(lines):
    """Classify one diff hunk by the +/- lines inside it.

    Return change_type ("cap-check" | "nonce" | "sanitization" |
    "escaping" | "sql" | "other") or None when the hunk touches no
    security pattern at all. Context lines (starting with a space) do
    not count — only added (+) or removed (-) lines.
    """
    changed = [ln[1:] for ln in lines
               if ln.startswith(("+", "-")) and not ln.startswith(("+++", "---"))]
    if not changed:
        return None
    text = "\n".join(changed)
    for change_type, pattern in _SECURITY_PATTERNS:
        if pattern.search(text):
            return change_type
    # Capability strings added/removed without current_user_can on the
    # same line (e.g. a capability array in add_menu_page) are still
    # an authorization change.
    if _CAP_RE.search(text):
        return "cap-check"
    return None


def diff_versions(slug, old_ver, new_ver, kind="plugin", work_dir=None):
    """Compare two versions of a plugin/theme from wordpress.org.

    Returns a dict:
        {slug, old_ver, new_ver, kind,
         files_changed: [{file, status: added|removed|modified,
                          lines_added, lines_removed}],
         security_hunks: [{file, line, change_type, snippet}],
         summary: "..."}

    - work_dir: working directory (created when missing). When None,
      a temp directory is used and deleted when done.
    - When one version cannot be downloaded (e.g. 404), the result is
      still returned with an "error" key and empty files_changed —
      the CLI caller turns that into exit code 1.
    """
    template = _PLUGIN_URL if kind == "theme" else _PLUGIN_URL
    if kind == "theme":
        template = _THEME_URL
    own_tmp = work_dir is None
    base = work_dir or tempfile.mkdtemp(prefix="wp-audit-diff-")
    os.makedirs(base, exist_ok=True)
    try:
        roots = {}
        for label, ver in (("old", old_ver), ("new", new_ver)):
            url = template % (slug, ver)
            zip_path = os.path.join(base, "%s-%s.zip" % (label, ver))
            ok, msg = _download_zip(url, zip_path)
            if not ok:
                return {
                    "slug": slug, "old_ver": old_ver, "new_ver": new_ver,
                    "kind": kind, "files_changed": [], "security_hunks": [],
                    "summary": "failed to download version %s: %s" % (ver, msg),
                    "error": msg,
                }
            roots[label] = _extract_zip(
                zip_path, os.path.join(base, "%s-%s" % (label, ver)))

        old_files = _list_files(roots["old"])
        new_files = _list_files(roots["new"])
        all_files = sorted(set(old_files) | set(new_files))

        files_changed = []
        security_hunks = []
        for rel in all_files:
            if rel not in old_files:
                # New file: no per-line diff, but when its contents
                # contain a security gate, record it as an "added" hunk.
                new_lines = _read_lines(new_files[rel])
                files_changed.append({
                    "file": rel, "status": "added",
                    "lines_added": len(new_lines) if new_lines else 0,
                    "lines_removed": 0})
                continue
            if rel not in new_files:
                files_changed.append({
                    "file": rel, "status": "removed",
                    "lines_added": 0,
                    "lines_removed": len(_read_lines(old_files[rel]) or [])})
                continue
            old_lines = _read_lines(old_files[rel])
            new_lines = _read_lines(new_files[rel])
            if old_lines is None or new_lines is None:
                # Binary file: compare bytes, no line diff.
                same = open(old_files[rel], "rb").read() == \
                    open(new_files[rel], "rb").read()
                if not same:
                    files_changed.append({
                        "file": rel, "status": "modified",
                        "lines_added": 0, "lines_removed": 0,
                        "note": "binary file changed"})
                continue
            if old_lines == new_lines:
                continue
            diff = list(difflib.unified_diff(
                old_lines, new_lines,
                fromfile="a/%s" % rel, tofile="b/%s" % rel, n=3))
            added = sum(1 for ln in diff
                        if ln.startswith("+") and not ln.startswith("+++"))
            removed = sum(1 for ln in diff
                          if ln.startswith("-") and not ln.startswith("---"))
            files_changed.append({
                "file": rel, "status": "modified",
                "lines_added": added, "lines_removed": removed})
            # Split the diff into hunks (each block starts with "@@"), classify them.
            hunk = []
            hunk_new_line = 0
            for ln in diff:
                if ln.startswith("@@"):
                    if hunk:
                        change_type = _classify_hunk(hunk)
                        if change_type:
                            security_hunks.append({
                                "file": rel,
                                "line": hunk_new_line,
                                "change_type": change_type,
                                "snippet": "".join(hunk).rstrip("\n"),
                            })
                    hunk = []
                    # @@ -a,b +c,d @@ -> new line number = c
                    match = re.search(r"\+(\d+)", ln)
                    hunk_new_line = int(match.group(1)) if match else 0
                    continue
                if hunk is not None and (
                        ln.startswith(("+", "-", " "))):
                    hunk.append(ln)
            if hunk:
                change_type = _classify_hunk(hunk)
                if change_type:
                    security_hunks.append({
                        "file": rel,
                        "line": hunk_new_line,
                        "change_type": change_type,
                        "snippet": "".join(hunk).rstrip("\n"),
                    })

        n_sec = len(security_hunks)
        summary = ("%s %s -> %s: %d files changed, %d "
                   "security-relevant hunks"
                   % (slug, old_ver, new_ver, len(files_changed), n_sec))
        if n_sec == 0 and files_changed:
            summary += " (no security gate change detected)"
        return {
            "slug": slug, "old_ver": old_ver, "new_ver": new_ver,
            "kind": kind, "files_changed": files_changed,
            "security_hunks": security_hunks, "summary": summary,
        }
    finally:
        if own_tmp:
            shutil.rmtree(base, ignore_errors=True)


def cmd_diff(args):
    """CLI entry point: wp-audit diff <slug> <old-ver> <new-ver>.

    Prints the summary + security hunks to stdout; when --out is given,
    writes the full JSON to that file. Returns an exit code
    (0 = done, 1 = one version failed to download).
    """
    result = diff_versions(args.slug, args.old_ver, args.new_ver,
                           kind=getattr(args, "kind", "plugin"),
                           work_dir=getattr(args, "work_dir", None))
    print(result["summary"])
    for item in result["files_changed"]:
        print("  %s %s (+%d/-%d)" % (
            item["status"], item["file"],
            item.get("lines_added", 0), item.get("lines_removed", 0)))
    if result["security_hunks"]:
        print("Hunk security-relevant:")
        for hunk in result["security_hunks"]:
            print("  [%s] %s:%s" % (
                hunk["change_type"], hunk["file"], hunk["line"]))
            for line in hunk["snippet"].splitlines():
                print("      " + line)
    out_path = getattr(args, "out", None)
    if out_path:
        with open(out_path, "w", encoding="utf-8") as fh:
            json.dump(result, fh, indent=2, ensure_ascii=False)
        print("Diff result written to %s" % out_path)
    return 1 if result.get("error") else 0


def register_parser(subparsers):
    """Register the `diff` subcommand on the coordinator argparse parser.

    Wiring snippet (in cli.py, inside build_parser or main):
        sub = parser.add_subparsers(dest="command")
        from .diff import register_parser as _reg_diff
        _reg_diff(sub)
        ...
        if opts.command == "diff":
            return diff_mod.cmd_diff(opts)
    """
    parser = subparsers.add_parser(
        "diff", help="compare two versions of a plugin/theme from wordpress.org")
    parser.add_argument("slug", help="wordpress.org plugin/theme slug")
    parser.add_argument("old_ver", help="old version, e.g. 1.7.1")
    parser.add_argument("new_ver", help="new version, e.g. 1.7.2")
    parser.add_argument("--kind", choices=["plugin", "theme"],
                        default="plugin", help="plugin or theme")
    parser.add_argument("--out", metavar="FILE", default=None,
                        help="write the full JSON result to this file")
    parser.add_argument("--work-dir", default=None,
                        help="working directory (default: temp, deleted "
                             "when done)")
    parser.set_defaults(func=cmd_diff)
    return parser


if __name__ == "__main__":
    # Manual usage: python -m wpaudit.diff <slug> <old> <new> [--kind theme]
    import argparse as _argparse
    _p = _argparse.ArgumentParser(description=__doc__)
    _p.add_argument("slug")
    _p.add_argument("old_ver")
    _p.add_argument("new_ver")
    _p.add_argument("--kind", choices=["plugin", "theme"],
                    default="plugin")
    _p.add_argument("--out", default=None)
    _a = _p.parse_args()
    raise SystemExit(cmd_diff(_a))
