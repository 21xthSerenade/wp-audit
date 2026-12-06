"""doctor.py — `wp-audit lab doctor`: diagnose the local lab health.

- `diagnose(lab_url=None, wp_dir=None)` -> {"checks": [...], "summary": {...}}
- `cmd_doctor(args)` -> print results + fix-it list, return 0/1.

All checks are best-effort: one failing check must NOT make doctor
crash — failures are recorded as failed checks with detail + fix.

Checks run (must also run VM-only; on a VM without a lab,
php/mariadb/wp will be reported fail with their fixes):
  python version, php version, required PHP extensions, MariaDB/MySQL version,
  MariaDB running, WordPress version, wp-config.php present, wp-cli present,
  disk space, file permissions, lab URL reachability.
"""

import os
import shutil
import socket
import subprocess
import sys

# PHP extensions needed by the WordPress lab + wp-audit.
# Value: apt package name (Ubuntu) to install a missing one.
REQUIRED_PHP_EXTENSIONS = {
    "curl": "php-curl",
    "mysqli": "php-mysql",
    "zip": "php-zip",
    "mbstring": "php-mbstring",
    "xml": "php-xml",
    "gd": "php-gd",
}

# Minimum free disk space considered healthy (500 MB).
MIN_FREE_BYTES = 500 * 1024 * 1024

# Default wp_dir candidates: $HOME/wordpress first, then the alternate home path.
# Alternate home directory for the WordPress install, visible when
# the lab runs inside a container whose $HOME differs from the host
# home (e.g. $HOME=/root). Kept as a plain path check: it is
# environment detection, not a user-facing string.
_ALT_HOME_WP_DIR = "/data/data/com.termux/files/home/wordpress"


def default_wp_dir():
    """Default wp_dir: $HOME/wordpress, alternate home path fallback when present."""
    home_wp = os.path.join(os.path.expanduser("~"), "wordpress")
    if os.path.isdir(home_wp):
        return home_wp
    if os.path.isdir(_ALT_HOME_WP_DIR):
        return _ALT_HOME_WP_DIR
    return home_wp


def _run(cmd, timeout=10):
    """Run a command, return (returncode, stdout, stderr).

    When the binary is missing / timeout / other error -> (None, "", <message>).

    WP-CLI refuses to run as root unless told otherwise, and the
    lab runs as root — so ``WP_CLI_ALLOW_ROOT=1`` is set for every
    child here. It only affects wp-cli; every other command
    ignores the variable.
    """
    env = dict(os.environ)
    env["WP_CLI_ALLOW_ROOT"] = "1"
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True,
                              timeout=timeout, env=env)
        return proc.returncode, proc.stdout or "", proc.stderr or ""
    except FileNotFoundError:
        return None, "", "command not found: %s" % cmd[0]
    except subprocess.TimeoutExpired:
        return None, "", "timeout %s seconds" % timeout
    except OSError as exc:
        return None, "", str(exc)


def _check(name, status, detail, fix=""):
    """One check entry: {"name", "status", "detail", "fix"}."""
    return {"name": name, "status": status, "detail": detail, "fix": fix}


def _check_python():
    """Python >= 3.8 = ok."""
    major, minor = sys.version_info[0], sys.version_info[1]
    version = "%d.%d.%d" % sys.version_info[:3]
    if (major, minor) >= (3, 8):
        return _check("python version", "ok",
                      "Python %s (>= 3.8)" % version)
    return _check("python version", "fail",
                  "Python %s too old (needs >= 3.8)" % version,
                  "upgrade Python to 3.8+ (apt install python3)")


def _check_php():
    """php -v; missing -> fail."""
    rc, out, err = _run(["php", "-v"])
    if rc is None:
        return _check("php version", "fail",
                      "php not found (%s)" % (err or "missing"),
                      "install php: apt install php php-cli")
    if rc != 0:
        return _check("php version", "fail",
                      "php -v failed (rc=%s): %s" % (rc, (err or out).strip()),
                      "reinstall php: apt install php php-cli")
    first = (out.strip().splitlines() or ["?"])[0]
    return _check("php version", "ok", first)


def _check_php_extensions():
    """php -m: each missing required extension = one failed check."""
    checks = []
    rc, out, _err = _run(["php", "-m"])
    if rc is None:
        for ext, pkg in sorted(REQUIRED_PHP_EXTENSIONS.items()):
            checks.append(_check("php ext %s" % ext, "fail",
                                 "php not found, extensions cannot be "
                                 "checked",
                                 "install php: apt install php %s" % pkg))
        return checks
    present = set()
    for line in (out or "").splitlines():
        line = line.strip().lower()
        if line and not line.startswith("["):
            present.add(line)
    for ext, pkg in sorted(REQUIRED_PHP_EXTENSIONS.items()):
        if ext in present:
            checks.append(_check("php ext %s" % ext, "ok",
                                 "extension %s active" % ext))
        else:
            checks.append(_check(
                "php ext %s" % ext, "fail",
                "PHP extension %s not found (php -m)" % ext,
                "install: apt install %s" % pkg))
    return checks


def _check_mariadb_version():
    """mariadb/mysql --version; missing -> fail. Version recorded as-is."""
    for binary in ("mariadb", "mysql"):
        rc, out, err = _run([binary, "--version"])
        if rc is not None and rc == 0 and out.strip():
            return _check("mariadb/mysql version", "ok",
                          out.strip().splitlines()[0][:120])
        if rc is not None and rc == 0:
            continue
    return _check("mariadb/mysql version", "fail",
                  "mariadb/mysql not found in PATH",
                  "install: apt install mariadb-server")


def _read_exact(sock, count):
    """Read exactly ``count`` bytes from a socket. None on EOF/error."""
    data = b""
    while len(data) < count:
        try:
            chunk = sock.recv(count - len(data))
        except OSError:
            return None
        if not chunk:
            return None
        data += chunk
    return data


def _mysql_handshake_ok(host="127.0.0.1", port=3306, timeout=3):
    """Real MySQL-protocol check: connect and validate the server handshake.

    A MySQL/MariaDB server sends a handshake packet immediately after
    connect: a 4-byte header (3-byte little-endian payload length +
    1-byte sequence id) followed by a payload whose first byte is the
    protocol version (9 or 10) and then a NUL-terminated server version
    string. A plain TCP listener (or any non-MySQL service) fails this
    check, so it can never be mistaken for a running database server.

    Returns (True, server_version) or (False, reason). Pure socket
    work on localhost; no credentials are sent and no query is run.
    """
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
    except OSError as exc:
        return False, "port %d closed (%s)" % (port, exc)
    try:
        sock.settimeout(timeout)
        header = _read_exact(sock, 4)
        if header is None:
            return False, "no handshake received (connection closed)"
        payload_len = header[0] | (header[1] << 8) | (header[2] << 16)
        if payload_len < 10 or payload_len > 16 * 1024 * 1024:
            return False, ("handshake length %d is not a MySQL packet"
                           % payload_len)
        payload = _read_exact(sock, payload_len)
        if payload is None:
            return False, "handshake packet truncated"
        protocol = payload[0]
        if protocol == 0xFF:
            # MySQL error packet (e.g. too many connections): only a
            # MySQL/MariaDB server speaks this packet format.
            return True, "MySQL/MariaDB (error packet)"
        if protocol not in (9, 10):
            return False, ("handshake protocol version %d is not "
                           "MySQL/MariaDB" % protocol)
        version_end = payload.find(b"\x00", 1)
        if version_end <= 1:
            return False, "handshake has no server version string"
        version = payload[1:version_end].decode("ascii", "replace")
        if not any(ch.isdigit() for ch in version) or "." not in version:
            return False, ("handshake version %r does not look like a "
                           "server version" % version)
        if not all(32 <= ord(ch) < 127 for ch in version):
            return False, "handshake version string is not printable"
        return True, version
    finally:
        try:
            sock.close()
        except OSError:
            pass


def _check_mariadb_running(host="127.0.0.1", port=3306):
    """Is MariaDB running? mysqladmin ping, then a real MySQL-protocol
    handshake check on TCP ``port``.

    A bare TCP connect is NOT enough: any process listening on 3306
    would pass it. The fallback therefore reads the server handshake
    packet and validates it, so a non-MySQL listener is reported as
    not running instead of "running".
    """
    rc, out, _err = _run(["mysqladmin", "ping"])
    if rc == 0 and "alive" in (out or "").lower():
        return _check("mariadb running", "ok",
                      "mysqladmin ping: mysqld is alive")
    ok, info = _mysql_handshake_ok(host, port)
    if ok:
        return _check("mariadb running", "ok",
                      "MySQL/MariaDB handshake OK (server version %s)"
                      % info)
    return _check("mariadb running", "fail",
                  "MariaDB not responding (mysqladmin ping failed, "
                  "handshake check failed: %s)" % info,
                  "start the lab: wp-audit lab up")


def _read_wp_version(wp_dir):
    """Read $wp_version from wp-includes/version.php. None on failure."""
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
    """Is WordPress installed in wp_dir? Read $wp_version."""
    if not os.path.isdir(wp_dir):
        return _check("wordpress version", "fail",
                      "WordPress directory missing: %s" % wp_dir,
                      "run wp-audit lab up (bootstrap lab) or "
                      "check --wp-dir")
    version = _read_wp_version(wp_dir)
    if version:
        return _check("wordpress version", "ok",
                      "WordPress %s in %s" % (version, wp_dir))
    return _check("wordpress version", "fail",
                  "wp-includes/version.php not found / cannot be "
                  "read in %s" % wp_dir,
                  "reinstall WordPress in the lab: wp-audit lab up")


def _check_wp_config(wp_dir):
    """Is wp-config.php present?"""
    path = os.path.join(wp_dir, "wp-config.php")
    if os.path.isfile(path):
        return _check("wp-config.php", "ok", "present in %s" % path)
    return _check("wp-config.php", "fail",
                  "wp-config.php missing in %s" % wp_dir,
                  "create wp-config (wp-audit lab up) or copy "
                  "wp-config-sample.php and fill in the lab DB credentials")


def _check_wp_cli():
    """wp --version; missing -> warn (optional, not fatal)."""
    rc, out, err = _run(["wp", "--version"])
    if rc is None:
        return _check("wp-cli", "warn",
                      "wp-cli not found (%s)" % (err or "missing"),
                      "install wp-cli: download wp-cli.phar from wp-cli.org "
                      "then chmod +x and move it to PATH")
    if rc != 0:
        return _check("wp-cli", "warn",
                      "wp --version failed (rc=%s): %s"
                      % (rc, (err or out).strip()),
                      "check the wp-cli installation")
    first = (out.strip().splitlines() or ["?"])[0]
    return _check("wp-cli", "ok", first)


def _check_disk(wp_dir):
    """Free disk space in wp_dir (home fallback); < 500 MB -> warn."""
    target = wp_dir if os.path.isdir(wp_dir) else os.path.expanduser("~")
    try:
        usage = shutil.disk_usage(target)
        free_mb = usage.free / (1024 * 1024)
        if usage.free < MIN_FREE_BYTES:
            return _check("disk space", "warn",
                          "free space %.0f MB in %s (< 500 MB)"
                          % (free_mb, target),
                          "free disk space (delete old zips/downloads "
                          "or old audits)")
        return _check("disk space", "ok",
                      "free space %.0f MB in %s" % (free_mb, target))
    except OSError as exc:
        return _check("disk space", "warn",
                      "cannot read disk usage %s: %s" % (target, exc),
                      "check mount / permissions %s" % target)


def _check_permissions(wp_dir):
    """wp_dir writable?"""
    if not os.path.isdir(wp_dir):
        return _check("file permissions", "fail",
                      "wp_dir missing: %s" % wp_dir,
                      "run wp-audit lab up (bootstrap lab)")
    if os.access(wp_dir, os.W_OK):
        return _check("file permissions", "ok",
                      "%s is writable" % wp_dir)
    return _check("file permissions", "fail",
                  "%s is not writable" % wp_dir,
                  "fix permissions: chmod u+w %s" % wp_dir)


def _check_lab_url(lab_url):
    """Is the lab URL reachable? Uses lab_status() from lab.py (reuse)."""
    try:
        from .lab import lab_status
        status = lab_status(lab_url)
        http_code = status.get("http") or 0
        if status.get("wordpress"):
            return _check("lab url", "ok",
                          "%s responds (HTTP %s, wp-json OK)"
                          % (lab_url, http_code))
        if http_code:
            return _check("lab url", "fail",
                          "%s responds HTTP %s but /wp-json/ is not OK"
                          % (lab_url, http_code),
                          "check the WordPress install in the lab: wp-audit lab up")
        return _check("lab url", "fail",
                      "%s unreachable (HTTP 0)" % lab_url,
                      "start the lab: wp-audit lab up")
    except ValueError as exc:
        # lab_url is not localhost -> rejected by lab.py (deliberate).
        return _check("lab url", "fail",
                      "lab_url rejected: %s" % exc,
                      "use a localhost URL (http://127.0.0.1:8080)")
    except Exception as exc:  # never crash doctor
        return _check("lab url", "fail",
                      "failed to check %s: %s" % (lab_url, exc),
                      "start the lab: wp-audit lab up")


def diagnose(lab_url=None, wp_dir=None):
    """Diagnose the lab. Return {"checks": [...], "summary": {...}}.

    `lab_url` defaults to http://127.0.0.1:8080; `wp_dir` defaults to
    $HOME/wordpress (alternate home path fallback). All checks are best-effort.
    """
    lab_url = lab_url or "http://127.0.0.1:8080"
    wp_dir = wp_dir or default_wp_dir()
    checks = []
    # Each check is wrapped in its own try/except so one exploding check
    # does not cancel the other checks.
    steps = [
        _check_python,
        _check_php,
        _check_php_extensions,   # returns a list of checks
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
        except Exception as exc:  # pragma: no cover - last safeguard
            result = _check(getattr(step, "__name__", "check"), "fail",
                            "check crash: %s" % exc,
                            "report this bug (a check must not crash)")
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

    Print each check as `[OK]/[WARN]/[FAIL] name — detail`, then a
    "Fix-it list:" with fixes from all failed/warned checks (or "All OK.").
    Return 0 when there are no failures, 1 when there are failures.
    `args` has `lab_url` and `wp_dir`.
    """
    lab_url = getattr(args, "lab_url", None)
    wp_dir = getattr(args, "wp_dir", None)
    result = diagnose(lab_url=lab_url, wp_dir=wp_dir)
    for check in result["checks"]:
        print("[%s] %s — %s" % (check["status"].upper(), check["name"],
                                check["detail"]))
    summary = result["summary"]
    print("\nSummary: %d OK, %d WARN, %d FAIL"
          % (summary["ok"], summary["warn"], summary["fail"]))
    fixes = [c for c in result["checks"]
             if c["status"] in ("fail", "warn") and c.get("fix")]
    if not fixes:
        print("All OK.")
    else:
        print("\nFix-it list:")
        for check in fixes:
            print("  - [%s] %s: %s" % (check["status"].upper(),
                                       check["name"], check["fix"]))
    return 1 if summary["fail"] else 0


if __name__ == "__main__":
    # Manual usage: python3 -m wpaudit.doctor [--lab-url URL]
    #   [--wp-dir DIR]
    import argparse

    parser = argparse.ArgumentParser(prog="wp-audit lab doctor")
    parser.add_argument("--lab-url", default=None)
    parser.add_argument("--wp-dir", default=None)
    parsed = parser.parse_args()
    raise SystemExit(cmd_doctor(parsed))
