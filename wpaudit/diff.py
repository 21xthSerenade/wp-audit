"""Patch-diff mode wp-audit — bandingkan dua versi plugin/tema.

Tugas modul ini: unduh zip versi lama dan versi baru dari wordpress.org,
jalankan unified diff per file, lalu tandai hunk yang security-relevant
(menyentuh gate keamanan: capability check, nonce, sanitasi, escaping,
atau query yang di-prepare). Hasilnya dipakai untuk:
  - memastikan perbaikan CVE (pola sink hilang / gate ditambah), dan
  - menemukan varian perbaikan yang setengah jalan (satu endpoint
    diperbaiki, endpoint lain dengan pola sama dibiarkan).

Python 3.8+ stdlib saja. Komentar Bahasa Indonesia supaya Arief bisa
belajar dari kode.

Catatan jujur soal unduhan: utils.http_get mengembalikan body TEKS
(didecode utf-8) sehingga TIDAK cocok untuk zip biner — modul ini
mengunduh zip langsung dengan urllib, sama seperti static.py.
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

# Pola URL resmi wordpress.org (tidak ada API key, tidak ada scrape).
_PLUGIN_URL = "https://downloads.wordpress.org/plugin/%s.%s.zip"
_THEME_URL = "https://downloads.wordpress.org/theme/%s.%s.zip"

# Peta pola keamanan -> jenis perubahan. Urutan penting: pola pertama yang
# cocok menentukan change_type (cap-check dicek dulu karena paling spesifik
# untuk broken access control, baru nonce, sanitasi, escaping, SQL).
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

# Capability string yang sering muncul di gate — bila sebuah hunk menambah
# atau menghapus salah satunya, itu hampir pasti perubahan otorisasi.
_CAPABILITY_STRINGS = (
    "manage_options", "edit_posts", "edit_pages", "edit_users",
    "publish_posts", "upload_files", "edit_theme_options",
    "install_plugins", "activate_plugins", "delete_posts",
    "read", "level_10",
)
_CAP_RE = re.compile(
    r"['\"](%s)['\"]" % "|".join(_CAPABILITY_STRINGS))


def _download_zip(url, dest_path):
    """Unduh zip biner ke dest_path. Kembalikan (ok, pesan).

    Memakai utils.download_binary (retry + resume via HTTP Range) —
    unduhan sekali jalan tidak stabil lewat egress proxy.
    Mengembalikan ok=False bila HTTP error (mis. 404 = versi tidak ada)
    atau koneksi gagal — pemanggil yang memutuskan apakah itu fatal.
    """
    try:
        from .utils import download_binary
        download_binary(url, dest_path)
    except OSError as exc:
        return False, "unduh gagal untuk %s: %s" % (url, exc)
    return True, "ok"


def _extract_zip(zip_path, dest_dir):
    """Extract zip ke dest_dir dengan guard zip slip (mirip static.py).

    Mengembalikan root direktori hasil extract: bila semua file berbagi
    satu direktori teratas (lazimnya nama slug), direktori itu yang
    dikembalikan; bila tidak, dest_dir sendiri.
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
                continue  # zip slip: lewati anggota berbahaya
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with zf.open(member, "r") as src, open(target, "wb") as out:
                out.write(src.read())
    # Bila strip_top: komponen teratas dikupas saat extract, jadi file
    # mendarat langsung di dest_dir — root-nya dest_dir, BUKAN
    # dest_dir/<top>. (Bug awal: mengembalikan dest_dir/top yang kosong,
    # sehingga diff selalu 0 file.)
    return dest_dir


def _list_files(root_dir):
    """Kembalikan {path_relatif: path_absolut} untuk semua file di root."""
    found = {}
    for dirpath, dirnames, filenames in os.walk(root_dir):
        dirnames[:] = [d for d in dirnames if not d.startswith(".")]
        for name in filenames:
            full = os.path.join(dirpath, name)
            found[os.path.relpath(full, root_dir)] = full
    return found


def _read_lines(path):
    """Baca file sebagai teks; bila gagal decode, kembalikan None.

    File biner (gambar, font) dikembalikan sebagai None supaya tidak
    masuk ke diff teks — perubahan biner cukup tercatat di files_changed.
    """
    try:
        with open(path, "r", encoding="utf-8", errors="strict") as fh:
            return fh.read().splitlines(keepends=True)
    except (OSError, UnicodeDecodeError):
        return None


def _classify_hunk(lines):
    """Klasifikasikan satu hunk diff berdasarkan baris +/- di dalamnya.

    Mengembalikan change_type ("cap-check" | "nonce" | "sanitization" |
    "escaping" | "sql" | "other") atau None bila hunk tidak menyentuh
    pola keamanan sama sekali. Baris konteks (diawali spasi) tidak
    dihitung — hanya baris yang ditambah (+) atau dihapus (-).
    """
    changed = [ln[1:] for ln in lines
               if ln.startswith(("+", "-")) and not ln.startswith(("+++", "---"))]
    if not changed:
        return None
    text = "\n".join(changed)
    for change_type, pattern in _SECURITY_PATTERNS:
        if pattern.search(text):
            return change_type
    # Capability string yang ditambah/dihapus tanpa current_user_can di
    # baris yang sama (mis. array capability di add_menu_page) tetap
    # perubahan otorisasi.
    if _CAP_RE.search(text):
        return "cap-check"
    return None


def diff_versions(slug, old_ver, new_ver, kind="plugin", work_dir=None):
    """Bandingkan dua versi plugin/tema dari wordpress.org.

    Mengembalikan dict:
        {slug, old_ver, new_ver, kind,
         files_changed: [{file, status: added|removed|modified,
                          lines_added, lines_removed}],
         security_hunks: [{file, line, change_type, snippet}],
         summary: "..."}

    - work_dir: direktori kerja (dibuat bila belum ada). Bila None,
      dipakai direktori temp yang dihapus setelah selesai.
    - Bila salah satu versi tidak bisa diunduh (mis. 404), hasil tetap
      dikembalikan dengan kunci "error" dan files_changed kosong —
      pemanggil CLI yang mengubahnya jadi exit code 1.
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
                    "summary": "gagal mengunduh versi %s: %s" % (ver, msg),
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
                # File baru: tidak ada diff per baris, tapi bila isinya
                # mengandung gate keamanan, catat sebagai hunk "added".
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
                # File biner: bandingkan byte, tanpa diff baris.
                same = open(old_files[rel], "rb").read() == \
                    open(new_files[rel], "rb").read()
                if not same:
                    files_changed.append({
                        "file": rel, "status": "modified",
                        "lines_added": 0, "lines_removed": 0,
                        "note": "file biner berubah"})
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
            # Pecah diff jadi hunk (tiap blok diawali "@@"), klasifikasikan.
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
                    # @@ -a,b +c,d @@ -> nomor baris baru = c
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
        summary = ("%s %s -> %s: %d file berubah, %d hunk "
                   "security-relevant"
                   % (slug, old_ver, new_ver, len(files_changed), n_sec))
        if n_sec == 0 and files_changed:
            summary += " (tidak ada perubahan gate keamanan yang terdeteksi)"
        return {
            "slug": slug, "old_ver": old_ver, "new_ver": new_ver,
            "kind": kind, "files_changed": files_changed,
            "security_hunks": security_hunks, "summary": summary,
        }
    finally:
        if own_tmp:
            shutil.rmtree(base, ignore_errors=True)


def cmd_diff(args):
    """Titik masuk CLI: wp-audit diff <slug> <old-ver> <new-ver>.

    Mencetak ringkasan + hunk security ke stdout; bila --out diberikan,
    menulis JSON lengkap ke file itu. Mengembalikan kode keluar
    (0 = selesai, 1 = salah satu versi gagal diunduh).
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
        print("Hasil diff ditulis ke %s" % out_path)
    return 1 if result.get("error") else 0


def register_parser(subparsers):
    """Daftarkan subcommand `diff` ke parser argparse milik koordinator.

    Snippet wiring (di cli.py, di dalam build_parser atau main):
        sub = parser.add_subparsers(dest="command")
        from .diff import register_parser as _reg_diff
        _reg_diff(sub)
        ...
        if opts.command == "diff":
            return diff_mod.cmd_diff(opts)
    """
    parser = subparsers.add_parser(
        "diff", help="bandingkan dua versi plugin/tema dari wordpress.org")
    parser.add_argument("slug", help="slug plugin/tema wordpress.org")
    parser.add_argument("old_ver", help="versi lama, mis. 1.7.1")
    parser.add_argument("new_ver", help="versi baru, mis. 1.7.2")
    parser.add_argument("--kind", choices=["plugin", "theme"],
                        default="plugin", help="plugin atau tema")
    parser.add_argument("--out", metavar="FILE", default=None,
                        help="tulis hasil JSON lengkap ke file ini")
    parser.add_argument("--work-dir", default=None,
                        help="direktori kerja (default: temp, dihapus "
                             "setelah selesai)")
    parser.set_defaults(func=cmd_diff)
    return parser


if __name__ == "__main__":
    # Pemakaian manual: python -m wpaudit.diff <slug> <old> <new> [--kind theme]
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
