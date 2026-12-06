"""snapshot.py — snapshot & restore lab WordPress lokal (P1, implementasi nyata).

Tujuan: sebelum menjalankan probe dinamis yang bisa merusak state lab
(mis. mengubah opsi, menghapus post, mengacaukan user), simpan dulu
keadaan lab — dump database + arsip uploads + daftar plugin aktif —
supaya lab bisa dikembalikan persis seperti semula.

LAB-ONLY: lab_url harus localhost (config.LOCAL_HOSTS). Fungsi di sini
tidak pernah menyentuh situs live.

Yang disimpan:
  - db.sql           — dump database via `mysqldump` (bukan dump palsu:
                       bila mysqldump tidak ada di PATH, snapshot GAGAL
                       dengan RuntimeError yang jelas).
  - uploads.tar.gz   — arsip wp-content/uploads (bila direktori itu ada).
  - manifest.json    — tanggal, lab_url, versi WP, plugin aktif, daftar file.

Kredensial DB dibaca dari wp-config.php di wp_dir dengan parser regex
sederhana — JANGAN hardcode password di mana pun. Password diteruskan ke
mysqldump/mysql lewat environment variable MYSQL_PWD (bukan argumen
baris perintah, supaya tidak bocor ke daftar proses / ps).

TODO (belum dites): snapshot terhadap MariaDB sungguhan belum pernah
dijalankan — sejauh ini hanya dites dengan stub mysqldump/mysql di VM.
Sebelum dipakai ke lab Arief yang sebenarnya, jalankan sekali dengan
mysqldump asli dan periksa isi db.sql.
"""

import datetime
import json
import os
import re
import shutil
import subprocess
import tarfile
import urllib.parse

# LOCAL_HOSTS dari config.py bila sudah ada; fallback lokal supaya modul
# ini tetap bisa diimpor/dites mandiri.
try:
    from .config import LOCAL_HOSTS
except Exception:  # pragma: no cover - config belum ditulis
    LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}

try:
    from .utils import http_get
except Exception:  # pragma: no cover - utils belum ditulis
    http_get = None


# ---------------------------------------------------------------------------
# Validasi & pembaca wp-config.php
# ---------------------------------------------------------------------------

def _require_local(lab_url):
    """Tolak lab_url yang host-nya bukan localhost. Kembalikan base URL."""
    parsed = urllib.parse.urlparse(lab_url)
    host = (parsed.hostname or "").lower()
    if host not in LOCAL_HOSTS:
        raise ValueError(
            "lab_url harus localhost (127.0.0.1/localhost/::1), "
            "bukan %r — snapshot hanya boleh untuk lab lokal" % host)
    if parsed.scheme not in ("http", "https"):
        raise ValueError("lab_url harus http(s), bukan %r" % parsed.scheme)
    return lab_url.rstrip("/")


# Pola define('DB_NAME', '...') — kutip tunggal maupun ganda.
_DEFINE_TEMPLATE = (
    r"define\(\s*['\"](%s)['\"]\s*,\s*['\"]([^'\"]*)['\"]\s*\)")


def parse_wp_config(wp_dir):
    """Baca kredensial DB dari wp-config.php.

    Kembalikan {"name", "user", "password", "host", "port"}.
    Raise FileNotFoundError bila wp-config.php tidak ada, ValueError bila
    DB_NAME/DB_USER tidak ketemu. Password boleh kosong (lab tanpa password).
    """
    path = os.path.join(wp_dir, "wp-config.php")
    if not os.path.isfile(path):
        raise FileNotFoundError(
            "wp-config.php tidak ditemukan di %s — wp_dir bukan root "
            "WordPress?" % wp_dir)
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        text = handle.read()
    values = {}
    for key in ("DB_NAME", "DB_USER", "DB_PASSWORD", "DB_HOST"):
        found = re.search(_DEFINE_TEMPLATE % key, text)
        values[key] = found.group(2) if found else ""
    if not values["DB_NAME"] or not values["DB_USER"]:
        raise ValueError(
            "wp-config.php di %s tidak memuat DB_NAME/DB_USER yang bisa "
            "dibaca — periksa format define() di file itu" % wp_dir)
    # DB_HOST bisa "localhost", "127.0.0.1:3306", atau "localhost:/path/socket".
    host_raw = values["DB_HOST"] or "localhost"
    host, port = host_raw, 3306
    if ":" in host_raw:
        host_part, port_part = host_raw.rsplit(":", 1)
        host = host_part or "localhost"
        try:
            port = int(port_part)
        except ValueError:
            # Bentuk "localhost:/path/mysql.sock" — socket, bukan port.
            # mysqldump/mysql menerima --socket; simpan mentahnya.
            host, port = host_raw, None
    return {"name": values["DB_NAME"], "user": values["DB_USER"],
            "password": values["DB_PASSWORD"], "host": host, "port": port,
            "host_raw": host_raw}


def _db_env(password):
    """Environment untuk mysqldump/mysql — password lewat MYSQL_PWD saja."""
    env = dict(os.environ)
    if password:
        env["MYSQL_PWD"] = password
    else:
        env.pop("MYSQL_PWD", None)
    return env


def _db_base_args(creds, binary):
    """Argumen dasar mysqldump/mysql (tanpa password di argv)."""
    args = [binary, "--host=%s" % creds["host"]]
    if creds.get("port"):
        args.append("--port=%d" % creds["port"])
    args.append("--user=%s" % creds["user"])
    return args


# ---------------------------------------------------------------------------
# Pembaca versi WP & plugin aktif
# ---------------------------------------------------------------------------

def _wp_version(wp_dir, lab_url):
    """Baca versi WP dari wp-includes/version.php (lokal dulu).

    Fallback: GET {lab_url}/wp-json/ lalu cari "generator" — bila keduanya
    gagal, kembalikan None (bukan versi palsu).
    """
    version_file = os.path.join(wp_dir, "wp-includes", "version.php")
    if os.path.isfile(version_file):
        with open(version_file, "r", encoding="utf-8",
                  errors="replace") as handle:
            match = re.search(r"\$wp_version\s*=\s*'([^']+)'",
                              handle.read())
        if match:
            return match.group(1)
    if http_get is not None:
        try:
            _status, body = http_get(lab_url.rstrip("/") + "/wp-json/",
                                     timeout=10)
            data = json.loads(body)
            if isinstance(data, dict):
                generator = data.get("generator") or ""
                match = re.search(r"WordPress\s+([0-9.]+)", generator)
                if match:
                    return match.group(1)
        except Exception:
            pass
    return None


def _plugin_dirs(wp_dir):
    """Daftar direktori di wp-content/plugins (urut abjad)."""
    plugins_dir = os.path.join(wp_dir, "wp-content", "plugins")
    if not os.path.isdir(plugins_dir):
        return []
    return sorted(name for name in os.listdir(plugins_dir)
                  if os.path.isdir(os.path.join(plugins_dir, name)))


def _active_plugins_from_db(creds):
    """Coba baca option active_plugins dari DB via `mysql`.

    Nilai option itu serialized PHP, mis. a:1:{i:0;s:19:"akismet/akismet.php";}
    — yang diambil hanya string ".../*.php" di dalamnya. Bila mysql tidak
    ada / query gagal, kembalikan None (pemanggil pakai fallback daftar
    direktori). JANGAN raise di sini: daftar direktori sudah cukup.
    """
    mysql = shutil.which("mysql")
    if mysql is None:
        return None
    query = ("SELECT option_value FROM wp_options "
             "WHERE option_name='active_plugins' LIMIT 1")
    try:
        proc = subprocess.run(
            _db_base_args(creds, mysql) + ["--batch", "--skip-column-names",
                                           "-e", query, creds["name"]],
            capture_output=True, text=True, timeout=30,
            env=_db_env(creds["password"]))
    except Exception:
        return None
    if proc.returncode != 0 or not proc.stdout.strip():
        return None
    # Ambil semua "slug/file.php" dari string serialized.
    found = re.findall(r'"([A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+\.php)"',
                       proc.stdout)
    return sorted(set(found)) if found else None


# ---------------------------------------------------------------------------
# snapshot()
# ---------------------------------------------------------------------------

def snapshot(lab_url, wp_dir, out_dir):
    """Buat snapshot lab ke out_dir. Kembalikan dict ringkasan + manifest.

    Langkah: (a) dump DB via mysqldump, (b) tar wp-content/uploads,
    (c) catat plugin aktif, (d) tulis manifest.json.

    Raise RuntimeError bila mysqldump tidak ada di PATH (bukan dump
    palsu), FileNotFoundError/ValueError bila wp_dir/wp-config tidak valid.
    """
    lab_url = _require_local(lab_url)
    if not os.path.isdir(wp_dir):
        raise FileNotFoundError("wp_dir tidak ada: %s" % wp_dir)
    mysqldump = shutil.which("mysqldump")
    if mysqldump is None:
        raise RuntimeError(
            "mysqldump tidak ditemukan di PATH — snapshot dibatalkan. "
            "Instal MariaDB client (mysqldump) di mesin lab dulu, lalu "
            "ulangi. Snapshot TIDAK dibuat setengah-setengah tanpa dump DB.")
    creds = parse_wp_config(wp_dir)
    os.makedirs(out_dir, exist_ok=True)

    # (a) Dump database — stdout dialirkan langsung ke db.sql.
    db_path = os.path.join(out_dir, "db.sql")
    with open(db_path, "w", encoding="utf-8") as dump_file:
        proc = subprocess.run(
            _db_base_args(creds, mysqldump)
            + ["--single-transaction", "--quick", creds["name"]],
            stdout=dump_file, stderr=subprocess.PIPE, text=True, timeout=600,
            env=_db_env(creds["password"]))
    if proc.returncode != 0:
        # Dump gagal — hapus file setengah jadi supaya tidak dikira valid.
        try:
            os.remove(db_path)
        except OSError:
            pass
        raise RuntimeError(
            "mysqldump gagal (exit %d) untuk database %r: %s"
            % (proc.returncode, creds["name"], proc.stderr.strip()))

    # (b) Arsip uploads — hanya bila direktori itu ada.
    uploads_dir = os.path.join(wp_dir, "wp-content", "uploads")
    uploads_tar = None
    uploads_count = 0
    if os.path.isdir(uploads_dir):
        uploads_tar = os.path.join(out_dir, "uploads.tar.gz")
        with tarfile.open(uploads_tar, "w:gz") as tar:
            for root, _dirs, files in os.walk(uploads_dir):
                for name in files:
                    full = os.path.join(root, name)
                    # arcname "uploads/..." supaya restore mengekstraknya
                    # ke dalam wp-content/ (lihat restore()).
                    arc = os.path.join(
                        "uploads", os.path.relpath(full, uploads_dir))
                    tar.add(full, arcname=arc)
                    uploads_count += 1

    # (c) Plugin aktif — dari DB bila bisa, fallback daftar direktori.
    active_from_db = _active_plugins_from_db(creds)
    if active_from_db is not None:
        active_plugins = active_from_db
        active_source = "db:wp_options.active_plugins"
    else:
        active_plugins = _plugin_dirs(wp_dir)
        active_source = "directories:wp-content/plugins (DB tidak bisa dibaca)"

    # (d) Manifest.
    manifest = {
        "created_at": datetime.datetime.now(
            datetime.timezone.utc).isoformat(),
        "lab_url": lab_url,
        "wp_version": _wp_version(wp_dir, lab_url),
        "db_name": creds["name"],
        "db_dump": "db.sql",
        "uploads_tar": "uploads.tar.gz" if uploads_tar else None,
        "uploads_files": uploads_count,
        "active_plugins": active_plugins,
        "active_plugins_source": active_source,
        "files": ["db.sql", "manifest.json"]
                 + (["uploads.tar.gz"] if uploads_tar else []),
    }
    with open(os.path.join(out_dir, "manifest.json"), "w",
              encoding="utf-8") as handle:
        json.dump(manifest, handle, indent=2, ensure_ascii=False)
    result = dict(manifest)
    result["snapshot_dir"] = os.path.abspath(out_dir)
    return result


# ---------------------------------------------------------------------------
# restore()
# ---------------------------------------------------------------------------

def _safe_extract(tar_path, dest_dir):
    """Ekstrak tar.gz dengan aman: tolak member absolut / traversal "..".

    Kembalikan jumlah file yang diekstrak.
    """
    count = 0
    with tarfile.open(tar_path, "r:gz") as tar:
        for member in tar.getmembers():
            target = os.path.abspath(os.path.join(dest_dir, member.name))
            if not target.startswith(os.path.abspath(dest_dir) + os.sep):
                raise ValueError(
                    "member tar tidak aman (di luar dest): %r" % member.name)
            if member.isfile():
                count += 1
        tar.extractall(dest_dir)
    return count


def restore(lab_url, snapshot_dir, wp_dir):
    """Kembalikan lab dari snapshot. Kembalikan {restored, verified_http}.

    Langkah: impor db.sql via `mysql`, ekstrak uploads.tar.gz (bila ada),
    lalu verifikasi GET lab_url. Raise RuntimeError bila mysql tidak ada
    atau impor gagal — jangan klaim restored bila impor gagal.
    """
    lab_url = _require_local(lab_url)
    if not os.path.isdir(snapshot_dir):
        raise FileNotFoundError("snapshot_dir tidak ada: %s" % snapshot_dir)
    if not os.path.isdir(wp_dir):
        raise FileNotFoundError("wp_dir tidak ada: %s" % wp_dir)
    manifest_path = os.path.join(snapshot_dir, "manifest.json")
    if not os.path.isfile(manifest_path):
        raise FileNotFoundError(
            "manifest.json tidak ditemukan di %s — bukan direktori snapshot "
            "wp-audit?" % snapshot_dir)
    with open(manifest_path, "r", encoding="utf-8") as handle:
        manifest = json.load(handle)
    mysql = shutil.which("mysql")
    if mysql is None:
        raise RuntimeError(
            "mysql client tidak ditemukan di PATH — restore dibatalkan. "
            "Instal MariaDB client dulu, lalu ulangi.")
    creds = parse_wp_config(wp_dir)
    db_path = os.path.join(snapshot_dir, manifest.get("db_dump", "db.sql"))
    if not os.path.isfile(db_path):
        raise FileNotFoundError("dump DB tidak ditemukan: %s" % db_path)

    # Impor dump — stdin dari file, password lewat MYSQL_PWD.
    with open(db_path, "r", encoding="utf-8") as dump_file:
        proc = subprocess.run(
            _db_base_args(creds, mysql) + [creds["name"]],
            stdin=dump_file, capture_output=True, text=True, timeout=600,
            env=_db_env(creds["password"]))
    if proc.returncode != 0:
        raise RuntimeError(
            "impor mysql gagal (exit %d) untuk database %r: %s"
            % (proc.returncode, creds["name"], proc.stderr.strip()))

    # Ekstrak uploads (bila snapshot menyimpannya).
    extracted = 0
    uploads_tar = manifest.get("uploads_tar")
    if uploads_tar:
        tar_path = os.path.join(snapshot_dir, uploads_tar)
        if os.path.isfile(tar_path):
            extracted = _safe_extract(
                tar_path, os.path.join(wp_dir, "wp-content"))

    # Verifikasi: lab harus menjawab HTTP 200 di halaman depan.
    verified_http = 0
    if http_get is not None:
        verified_http, _body = http_get(lab_url, timeout=10)
    return {"restored": True, "verified_http": verified_http,
            "uploads_extracted": extracted,
            "snapshot_created_at": manifest.get("created_at"),
            "wp_version": manifest.get("wp_version")}


# ---------------------------------------------------------------------------
# Perintah CLI: `wp-audit lab snapshot` / `wp-audit lab restore`
# ---------------------------------------------------------------------------

def cmd_snapshot(args):
    """Handler `lab snapshot`. args: lab_url, wp_dir, out_dir. Return exit code."""
    try:
        result = snapshot(args.lab_url, args.wp_dir, args.out_dir)
    except Exception as exc:
        print("lab snapshot GAGAL: %s" % exc)
        return 1
    print("Snapshot lab %s tersimpan di %s" % (
        result["lab_url"], result["snapshot_dir"]))
    print("  database : %s (db %s)" % (result["db_dump"], result["db_name"]))
    print("  uploads  : %s (%d file)" % (
        result["uploads_tar"] or "tidak ada", result["uploads_files"]))
    print("  wp_version: %s" % (result["wp_version"] or "tidak diketahui"))
    print("  plugin aktif (%s): %s" % (
        result["active_plugins_source"], ", ".join(result["active_plugins"])
        or "(tidak ada)"))
    return 0


def cmd_restore(args):
    """Handler `lab restore`. args: lab_url, snapshot_dir, wp_dir. Return exit code."""
    try:
        result = restore(args.lab_url, args.snapshot_dir, args.wp_dir)
    except Exception as exc:
        print("lab restore GAGAL: %s" % exc)
        return 1
    print("Restore selesai: restored=%s, verifikasi HTTP lab=%s"
          % (result["restored"], result["verified_http"]))
    if result["verified_http"] != 200:
        print("PERINGATAN: lab tidak menjawab HTTP 200 setelah restore — "
              "cek lab-up.sh / log PHP sebelum lanjut audit.")
        return 1
    return 0


# Snippet wiring argparse untuk cli.py (pemilik: subagent fetch/cli).
# Tempel ke build_lab_parser(): choices "up"/"status" ditambah
# "snapshot"/"restore", lalu argumen --wp-dir / --out / --snapshot-dir;
# dan ke main(): dispatch ke cmd_snapshot / cmd_restore dari modul ini.
# Modul ini TIDAK mengedit cli.py sendiri (satu pemilik per file).
WIRING_SNIPPET = '''
# --- di build_lab_parser() (cli.py) ---------------------------------------
# parser.add_argument("action",
#                     choices=["up", "status", "snapshot", "restore"],
#                     help="up = hidupkan lab, status = cek lab, "
#                          "snapshot = simpan state lab, "
#                          "restore = kembalikan state lab")
# parser.add_argument("--wp-dir", default=None,
#                     help="root WordPress lab (tempat wp-config.php)")
# parser.add_argument("--out", default=None,  # sudah ada di build_parser
#                     help="direktori snapshot (default snapshots/<tanggal>/)")
# parser.add_argument("--snapshot-dir", default=None,
#                     help="direktori snapshot untuk perintah restore")
#
# --- di main(), dalam blok `if command == "lab":` -------------------------
# from . import snapshot as snapshot_mod
# if opts.action == "snapshot":
#     if not opts.wp_dir:
#         parser.error("lab snapshot butuh --wp-dir <root WordPress lab>")
#     out = opts.out or os.path.join(
#         "snapshots", datetime.datetime.now().strftime("%Y%m%d-%H%M%S"))
#     return snapshot_mod.cmd_snapshot(argparse.Namespace(
#         lab_url=opts.lab_url, wp_dir=opts.wp_dir, out_dir=out))
# if opts.action == "restore":
#     if not opts.wp_dir or not opts.snapshot_dir:
#         parser.error("lab restore butuh --wp-dir dan --snapshot-dir")
#     return snapshot_mod.cmd_restore(argparse.Namespace(
#         lab_url=opts.lab_url, snapshot_dir=opts.snapshot_dir,
#         wp_dir=opts.wp_dir))
'''


if __name__ == "__main__":
    import sys
    import argparse as _argparse
    _parser = _argparse.ArgumentParser(
        description="Snapshot/restore lab WordPress lokal (lab-only).")
    _parser.add_argument("action", choices=["snapshot", "restore"])
    _parser.add_argument("--lab-url", default="http://127.0.0.1:8080")
    _parser.add_argument("--wp-dir", required=True)
    _parser.add_argument("--out", dest="out_dir", default=None)
    _parser.add_argument("--snapshot-dir", default=None)
    _args = _parser.parse_args(sys.argv[1:])
    if _args.action == "snapshot":
        _args.out_dir = _args.out_dir or os.path.join(
            "snapshots", datetime.datetime.now().strftime("%Y%m%d-%H%M%S"))
        sys.exit(cmd_snapshot(_args))
    sys.exit(cmd_restore(_args))
