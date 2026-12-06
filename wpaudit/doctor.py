"""doctor.py — `wp-audit lab doctor`: diagnosa kesehatan lab lokal.

- `diagnose(lab_url=None, wp_dir=None)` -> {"checks": [...], "summary": {...}}
- `cmd_doctor(args)` -> cetak hasil + fix-it list, return 0/1.

Semua check best-effort: satu check gagal TIDAK boleh membuat doctor
crash — kegagalan dicatat sebagai check fail dengan detail + fix.

Check yang dijalankan (VM-only pun harus jalan; di VM yang tidak punya
lab, php/mariadb/wp akan dilaporkan fail dengan fix-nya):
  python version, php version, ekstensi PHP wajib, MariaDB/MySQL version,
  MariaDB berjalan, WordPress version, wp-config.php ada, wp-cli ada,
  disk space, file permissions, lab URL reachability.
"""

import os
import shutil
import socket
import subprocess
import sys

# Ekstensi PHP yang dibutuhkan lab WordPress + wp-audit.
# Nilai: nama paket apt (Ubuntu/proot) untuk menginstal yang hilang.
REQUIRED_PHP_EXTENSIONS = {
    "curl": "php-curl",
    "mysqli": "php-mysql",
    "zip": "php-zip",
    "mbstring": "php-mbstring",
    "xml": "php-xml",
    "gd": "php-gd",
}

# Ruang disk bebas minimum yang dianggap sehat (500 MB).
MIN_FREE_BYTES = 500 * 1024 * 1024

# Kandidat wp_dir default: $HOME/wordpress dulu, lalu path Termux/proot.
_TERMUX_WP_DIR = "/data/data/com.termux/files/home/wordpress"


def default_wp_dir():
    """wp_dir default: $HOME/wordpress, fallback path Termux bila ada."""
    home_wp = os.path.join(os.path.expanduser("~"), "wordpress")
    if os.path.isdir(home_wp):
        return home_wp
    if os.path.isdir(_TERMUX_WP_DIR):
        return _TERMUX_WP_DIR
    return home_wp


def _run(cmd, timeout=10):
    """Jalankan perintah, kembalikan (returncode, stdout, stderr).

    Bila binary tidak ada / timeout / error lain -> (None, "", <pesan>).
    """
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True,
                              timeout=timeout)
        return proc.returncode, proc.stdout or "", proc.stderr or ""
    except FileNotFoundError:
        return None, "", "perintah tidak ditemukan: %s" % cmd[0]
    except subprocess.TimeoutExpired:
        return None, "", "timeout %s detik" % timeout
    except OSError as exc:
        return None, "", str(exc)


def _check(name, status, detail, fix=""):
    """Satu entri check: {"name", "status", "detail", "fix"}."""
    return {"name": name, "status": status, "detail": detail, "fix": fix}


def _check_python():
    """Python >= 3.8 = ok."""
    major, minor = sys.version_info[0], sys.version_info[1]
    version = "%d.%d.%d" % sys.version_info[:3]
    if (major, minor) >= (3, 8):
        return _check("python version", "ok",
                      "Python %s (>= 3.8)" % version)
    return _check("python version", "fail",
                  "Python %s terlalu lama (butuh >= 3.8)" % version,
                  "upgrade Python ke 3.8+ (apt install python3)")


def _check_php():
    """php -v; tidak ada -> fail."""
    rc, out, err = _run(["php", "-v"])
    if rc is None:
        return _check("php version", "fail",
                      "php tidak ditemukan (%s)" % (err or "tidak ada"),
                      "instal php: apt install php php-cli")
    if rc != 0:
        return _check("php version", "fail",
                      "php -v gagal (rc=%s): %s" % (rc, (err or out).strip()),
                      "instal ulang php: apt install php php-cli")
    first = (out.strip().splitlines() or ["?"])[0]
    return _check("php version", "ok", first)


def _check_php_extensions():
    """php -m: tiap ekstensi wajib yang hilang = satu check fail."""
    checks = []
    rc, out, _err = _run(["php", "-m"])
    if rc is None:
        for ext, pkg in sorted(REQUIRED_PHP_EXTENSIONS.items()):
            checks.append(_check("php ext %s" % ext, "fail",
                                 "php tidak ditemukan, ekstensi tidak bisa "
                                 "dicek",
                                 "instal php: apt install php %s" % pkg))
        return checks
    present = set()
    for line in (out or "").splitlines():
        line = line.strip().lower()
        if line and not line.startswith("["):
            present.add(line)
    for ext, pkg in sorted(REQUIRED_PHP_EXTENSIONS.items()):
        if ext in present:
            checks.append(_check("php ext %s" % ext, "ok",
                                 "ekstensi %s aktif" % ext))
        else:
            checks.append(_check(
                "php ext %s" % ext, "fail",
                "ekstensi PHP %s tidak ditemukan (php -m)" % ext,
                "instal: apt install %s" % pkg))
    return checks


def _check_mariadb_version():
    """mariadb/mysql --version; tidak ada -> fail. Versi dicatat apa adanya."""
    for binary in ("mariadb", "mysql"):
        rc, out, err = _run([binary, "--version"])
        if rc is not None and rc == 0 and out.strip():
            return _check("mariadb/mysql version", "ok",
                          out.strip().splitlines()[0][:120])
        if rc is not None and rc == 0:
            continue
    return _check("mariadb/mysql version", "fail",
                  "mariadb/mysql tidak ditemukan di PATH",
                  "instal: apt install mariadb-server")


def _check_mariadb_running():
    """MariaDB berjalan? mysqladmin ping, fallback TCP 3306."""
    rc, out, _err = _run(["mysqladmin", "ping"])
    if rc == 0 and "alive" in (out or "").lower():
        return _check("mariadb berjalan", "ok",
                      "mysqladmin ping: mysqld is alive")
    # Fallback: coba koneksi TCP ke 3306 (server mungkin jalan tapi
    # mysqladmin tidak ada / tanpa kredensial).
    try:
        sock = socket.create_connection(("127.0.0.1", 3306), timeout=3)
        sock.close()
        return _check("mariadb berjalan", "ok",
                      "port 3306 terbuka (mysqladmin ping tidak "
                      "mengonfirmasi, tapi TCP connect berhasil)")
    except OSError:
        pass
    return _check("mariadb berjalan", "fail",
                  "MariaDB tidak merespons (mysqladmin ping gagal, "
                  "port 3306 tertutup)",
                  "nyalakan lab: wp-audit lab up")


def _read_wp_version(wp_dir):
    """Baca $wp_version dari wp-includes/version.php. None bila gagal."""
    path = os.path.join(wp_dir, "wp-includes", "version.php")
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                if "$wp_version" in line and "=" in line:
                    value = line.split("=", 1)[1].strip().strip(";")
                    return value.strip("'\"").strip()
    except OSError:
        return None
    return None


def _check_wordpress(wp_dir):
    """WordPress terinstal di wp_dir? Baca $wp_version."""
    if not os.path.isdir(wp_dir):
        return _check("wordpress version", "fail",
                      "direktori WordPress tidak ada: %s" % wp_dir,
                      "jalankan wp-audit lab up (bootstrap lab) atau "
                      "periksa --wp-dir")
    version = _read_wp_version(wp_dir)
    if version:
        return _check("wordpress version", "ok",
                      "WordPress %s di %s" % (version, wp_dir))
    return _check("wordpress version", "fail",
                  "wp-includes/version.php tidak ditemukan / tidak bisa "
                  "dibaca di %s" % wp_dir,
                  "instal ulang WordPress di lab: wp-audit lab up")


def _check_wp_config(wp_dir):
    """wp-config.php ada?"""
    path = os.path.join(wp_dir, "wp-config.php")
    if os.path.isfile(path):
        return _check("wp-config.php", "ok", "ada di %s" % path)
    return _check("wp-config.php", "fail",
                  "wp-config.php tidak ada di %s" % wp_dir,
                  "buat wp-config (wp-audit lab up) atau salin "
                  "wp-config-sample.php dan isi kredensial DB lab")


def _check_wp_cli():
    """wp --version; tidak ada -> warn (opsional, bukan fatal)."""
    rc, out, err = _run(["wp", "--version"])
    if rc is None:
        return _check("wp-cli", "warn",
                      "wp-cli tidak ditemukan (%s)" % (err or "tidak ada"),
                      "instal wp-cli: unduh wp-cli.phar dari wp-cli.org "
                      "lalu chmod +x dan pindah ke PATH")
    if rc != 0:
        return _check("wp-cli", "warn",
                      "wp --version gagal (rc=%s): %s"
                      % (rc, (err or out).strip()),
                      "periksa instalasi wp-cli")
    first = (out.strip().splitlines() or ["?"])[0]
    return _check("wp-cli", "ok", first)


def _check_disk(wp_dir):
    """Ruang disk bebas di wp_dir (fallback home); < 500 MB -> warn."""
    target = wp_dir if os.path.isdir(wp_dir) else os.path.expanduser("~")
    try:
        usage = shutil.disk_usage(target)
        free_mb = usage.free / (1024 * 1024)
        if usage.free < MIN_FREE_BYTES:
            return _check("disk space", "warn",
                          "ruang bebas %.0f MB di %s (< 500 MB)"
                          % (free_mb, target),
                          "kosongkan ruang disk (hapus zip/unduhan lama "
                          "atau audit lama)")
        return _check("disk space", "ok",
                      "ruang bebas %.0f MB di %s" % (free_mb, target))
    except OSError as exc:
        return _check("disk space", "warn",
                      "tidak bisa membaca disk usage %s: %s" % (target, exc),
                      "periksa mount / permission %s" % target)


def _check_permissions(wp_dir):
    """wp_dir writable?"""
    if not os.path.isdir(wp_dir):
        return _check("file permissions", "fail",
                      "wp_dir tidak ada: %s" % wp_dir,
                      "jalankan wp-audit lab up (bootstrap lab)")
    if os.access(wp_dir, os.W_OK):
        return _check("file permissions", "ok",
                      "%s bisa ditulis" % wp_dir)
    return _check("file permissions", "fail",
                  "%s tidak bisa ditulis" % wp_dir,
                  "perbaiki permission: chmod u+w %s" % wp_dir)


def _check_lab_url(lab_url):
    """Lab URL terjangkau? Pakai lab_status() dari lab.py (reuse)."""
    try:
        from .lab import lab_status
        status = lab_status(lab_url)
        http_code = status.get("http") or 0
        if status.get("wordpress"):
            return _check("lab url", "ok",
                          "%s merespons (HTTP %s, wp-json OK)"
                          % (lab_url, http_code))
        if http_code:
            return _check("lab url", "fail",
                          "%s merespons HTTP %s tapi /wp-json/ tidak OK"
                          % (lab_url, http_code),
                          "cek instalasi WordPress di lab: wp-audit lab up")
        return _check("lab url", "fail",
                      "%s tidak terjangkau (HTTP 0)" % lab_url,
                      "nyalakan lab: wp-audit lab up")
    except ValueError as exc:
        # lab_url bukan localhost -> ditolak lab.py (sengaja).
        return _check("lab url", "fail",
                      "lab_url ditolak: %s" % exc,
                      "pakai URL localhost (http://127.0.0.1:8080)")
    except Exception as exc:  # jangan crash doctor
        return _check("lab url", "fail",
                      "gagal mengecek %s: %s" % (lab_url, exc),
                      "nyalakan lab: wp-audit lab up")


def diagnose(lab_url=None, wp_dir=None):
    """Diagnosa lab. Kembalikan {"checks": [...], "summary": {...}}.

    `lab_url` default http://127.0.0.1:8080; `wp_dir` default
    $HOME/wordpress (fallback path Termux). Semua check best-effort.
    """
    lab_url = lab_url or "http://127.0.0.1:8080"
    wp_dir = wp_dir or default_wp_dir()
    checks = []
    # Tiap check dibungkus try/except sendiri supaya satu check yang
    # meledak tidak membatalkan check lain.
    steps = [
        _check_python,
        _check_php,
        _check_php_extensions,   # mengembalikan list check
        _check_mariadb_version,
        _check_mariadb_running,
        lambda: _check_wordpress(wp_dir),
        lambda: _check_wp_config(wp_dir),
        _check_wp_cli,
        lambda: _check_disk(wp_dir),
        lambda: _check_permissions(wp_dir),
        lambda: _check_lab_url(lab_url),
    ]
    for step in steps:
        try:
            result = step()
        except Exception as exc:  # pragma: no cover - pengaman terakhir
            result = _check(getattr(step, "__name__", "check"), "fail",
                            "check crash: %s" % exc,
                            "laporkan bug ini (check tidak boleh crash)")
        if isinstance(result, list):
            checks.extend(result)
        else:
            checks.append(result)
    summary = {"ok": 0, "warn": 0, "fail": 0}
    for check in checks:
        summary[check["status"]] = summary.get(check["status"], 0) + 1
    return {"checks": checks, "summary": summary}


def cmd_doctor(args):
    """Handler CLI `wp-audit lab doctor`.

    Cetak tiap check `[OK]/[WARN]/[FAIL] nama — detail`, lalu "Fix-it
    list:" berisi fix dari semua check fail/warn (atau "Semua OK.").
    Return 0 bila tidak ada fail, 1 bila ada fail.
    `args` punya `lab_url` dan `wp_dir`.
    """
    lab_url = getattr(args, "lab_url", None)
    wp_dir = getattr(args, "wp_dir", None)
    result = diagnose(lab_url=lab_url, wp_dir=wp_dir)
    for check in result["checks"]:
        print("[%s] %s — %s" % (check["status"].upper(), check["name"],
                                check["detail"]))
    summary = result["summary"]
    print("\nRingkasan: %d OK, %d WARN, %d FAIL"
          % (summary["ok"], summary["warn"], summary["fail"]))
    fixes = [c for c in result["checks"]
             if c["status"] in ("fail", "warn") and c.get("fix")]
    if not fixes:
        print("Semua OK.")
    else:
        print("\nFix-it list:")
        for check in fixes:
            print("  - [%s] %s: %s" % (check["status"].upper(),
                                       check["name"], check["fix"]))
    return 1 if summary["fail"] else 0


if __name__ == "__main__":
    # Pemakaian manual: python3 -m wpaudit.doctor [--lab-url URL]
    #   [--wp-dir DIR]
    import argparse

    parser = argparse.ArgumentParser(prog="wp-audit lab doctor")
    parser.add_argument("--lab-url", default=None)
    parser.add_argument("--wp-dir", default=None)
    parsed = parser.parse_args()
    raise SystemExit(cmd_doctor(parsed))
