#!/usr/bin/env bash
# lab-up.sh — full bootstrap of the local WordPress lab (MariaDB + PHP server).
#
# Runs on Linux (Ubuntu/Debian), including inside proot/Termux environments
# and on other Linux hosts.
#
# Mode:
#   lab-up.sh check             — STEP 1 only: check each component, WITHOUT
#                                 install/start, WITHOUT creating any file/directory.
#                                 Exits 0 when all components are installed,
#                                 1 when any is missing.
#   lab-up.sh status            — only check whether services are running,
#                                 without starting anything.
#   lab-up.sh setup | up        — (default) full bootstrap: check → install
#                                 what is missing → verify → start stack.
#                                 Idempotent: what already exists/is running is skipped.
#   lab-up.sh setup --dry-run   — show the install plan without executing it.
#   lab-up.sh up --profile NAME — start the lab, then pre-install the
#                                 common dependencies for one class of
#                                 audit targets (NAME is woocommerce,
#                                 multisite, or lms). Plugin installs
#                                 use wp-cli; the multisite profile runs
#                                 `wp core multisite-convert`. The
#                                 profile contents live in
#                                 wpaudit/lab_profiles.py — this script
#                                 mirrors that list for standalone use.
#                                 Without wp-cli the profile step fails
#                                 with a clear message; run
#                                 `wp-audit lab up --profile NAME`
#                                 instead, which also has the wp-admin
#                                 upload fallback.
#   lab-up.sh help              — show help.
#
# Idempotent: if a service is ALREADY running, do NOT restart it — just
# print "OK!" for that service. If a component is ALREADY installed,
# do NOT reinstall it.
#
# Lab facts (do NOT re-guess):
#   - MariaDB runs as `sh .../mysqld_safe` (no arguments)
#   - PHP server runs as `php -d upload_max_filesize=64M -d post_max_size=64M
#     -d memory_limit=512M -S 127.0.0.1:8080` with cwd ~/wordpress
#     (no -t flag; docroot = cwd). The -d overrides matter: the
#     system php.ini defaults (upload_max_filesize 2M) reject big
#     plugin zips at upload (AMP 2.5.5, 2026-12-07: HTTP 500 "The
#     uploaded file exceeds the upload_max_filesize directive").
#   - wp-config: DB_NAME=wordpress, DB_USER=wp, DB_HOST=127.0.0.1
#   - Lab URL http://127.0.0.1:8080/ (HTTP 200 when running)
#   - /tmp may not be writable in some environments — temp/log files go in ~/workspace/...
#     (logs in $WP_AUDIT_LOG_DIR, temp downloads in $WP_AUDIT_LOG_DIR/tmp)
#   - The lab process can be killed on its own, so this script must be idempotent.
#
# Runtime notes:
#   - Ubuntu/Debian via proot-distro is a supported runtime.
#   - proot-distro installed, `ubuntu` container exists (Ubuntu 26.04.1 LTS,
#     Python 3.14.4 inside proot).
#   - Inside proot: HOME=/root, no $PREFIX, NO systemd —
#     MariaDB still via mysqld_safe, PHP still via `php -S` (same as
#     Termux). Termux binaries (php, mysqld_safe, mariadbd, mysql) are visible
#     inside proot at /data/data/com.termux/files/usr/bin/.
#   - WordPress is NOT at /root/wordpress (inside proot) — its location is
#     /data/data/com.termux/files/home/wordpress. This script detects
#     that automatically (see WP_DIR resolution below).
#   - pgrep from inside proot sees Termux processes (same PID namespace),
#     so the "already running" detection stays correct across Termux/proot.
# Plain Termux and VM remain supported as fallbacks.
#
# DUMMY CREDENTIALS — LAB-ONLY, do NOT use anywhere else:
#   - Lab WordPress admin: admin / labadmin123 (see WP_ADMIN_USER/PASS)
#   - Lab database password: wp-lab-pass (see WP_DB_PASS)
#   - This account is only for the local WordPress at 127.0.0.1, dummy data.
#
# Env override:
#   WP_DIR          WordPress directory (default ~/wordpress)
#   WP_HOST         PHP server host (default 127.0.0.1)
#   WP_PORT         PHP server port (default 8080)
#   LAB_URL         lab URL (default http://127.0.0.1:8080)
#   MYSQL_HOST      MariaDB host (default 127.0.0.1)
#   MYSQL_PORT      MariaDB port (default 3306)
#   WP_AUDIT_LOG_DIR log directory (default ~/workspace/wp-audit/lab)
#   MYSQLD_CMD      MariaDB start command (default "mysqld_safe").
#                   For testing in a VM, set it to a stub path, e.g.
#                   MYSQLD_CMD="/tmp/stubs/mysqld_safe".
#   PHP_CMD         PHP server start command
#                   (default "php -S <WP_HOST>:<WP_PORT>").
#                   For testing in a VM, set it to a stub path, e.g.
#                   PHP_CMD="/tmp/stubs/php -S 127.0.0.1:18080".
#   MYSQLD_PATTERN  pgrep pattern for MariaDB (default "mysqld_safe").
#   PHP_PATTERN     pgrep pattern for PHP server
#                   (default "php -S <WP_HOST>:<WP_PORT>").
#                   If PHP_CMD is overridden to another stub/port, also override
#                   this pattern so the "already running" detection still matches.
#   LAB_UP_WAIT     max seconds to wait for each service (default 30)
#   WP_ADMIN_USER   lab WordPress admin user (default admin, DUMMY LAB-ONLY)
#   WP_ADMIN_PASS   lab WordPress admin password (default labadmin123,
#                   DUMMY LAB-ONLY)
#   WP_DB_PASS      password of DB user 'wp' (default wp-lab-pass,
#                   DUMMY LAB-ONLY)
#
# Exit: 0 when all OK (check: all components installed; up/setup: lab
# ready), 1 when something failed/is missing, 2 when the command is unknown.

set -u

# --- WP_DIR resolution (proot-aware) ---------------------------------------
# Order: env WP_DIR first; then $HOME/wordpress if it exists; then the Termux home
# visible from inside proot (/data/data/com.termux/files/home/wordpress)
# — inside proot Ubuntu $HOME=/root and /root/wordpress does NOT exist, but
# the Termux WordPress is visible at that full Termux path. If none matches,
# use $HOME/wordpress (old default) so the error message is clear.
if [ -z "${WP_DIR:-}" ]; then
    if [ -d "$HOME/wordpress" ]; then
        WP_DIR="$HOME/wordpress"
    elif [ -d /data/data/com.termux/files/home/wordpress ]; then
        WP_DIR="/data/data/com.termux/files/home/wordpress"
    else
        WP_DIR="$HOME/wordpress"
    fi
fi

# --- environment detection (for logging only) ----------------------------------
detect_env() {
    if [ -d /data/data/com.termux/files/home ] && [ "${HOME:-}" = "/root" ] \
        && [ -f /etc/os-release ]; then
        # Inside proot-distro Ubuntu: Termux home is visible, HOME=/root.
        echo "proot Ubuntu (Termux home readable)"
    elif [ -n "${PREFIX:-}" ] && [ -d "$PREFIX/bin" ]; then
        echo "Termux (Android)"
    elif [ -f /etc/os-release ]; then
        # shellcheck disable=SC1091
        . /etc/os-release 2>/dev/null || true
        echo "${PRETTY_NAME:-Debian/Ubuntu}"
    else
        echo "unknown"
    fi
}

WP_HOST="${WP_HOST:-127.0.0.1}"
WP_PORT="${WP_PORT:-8080}"
LAB_URL="${LAB_URL:-http://127.0.0.1:8080}"
MYSQL_HOST="${MYSQL_HOST:-127.0.0.1}"
MYSQL_PORT="${MYSQL_PORT:-3306}"
LOG_DIR="${WP_AUDIT_LOG_DIR:-$HOME/workspace/wp-audit/lab}"
WAIT_SECS="${LAB_UP_WAIT:-30}"
# Dummy credentials — LAB-ONLY (see file header).
WP_ADMIN_USER="${WP_ADMIN_USER:-admin}"
WP_ADMIN_PASS="${WP_ADMIN_PASS:-labadmin123}"
WP_DB_PASS="${WP_DB_PASS:-wp-lab-pass}"

MYSQLD_CMD="${MYSQLD_CMD:-mysqld_safe}"
# -d flags go BEFORE -S (php -d ... -S addr:port). 64M covers the
# largest wordpress.org plugin zips; post_max_size must be >=
# upload_max_filesize, and memory_limit covers the unzip.
PHP_CMD="${PHP_CMD:-php -d upload_max_filesize=64M -d post_max_size=64M -d memory_limit=512M -S ${WP_HOST}:${WP_PORT}}"
MYSQLD_PATTERN="${MYSQLD_PATTERN:-mysqld_safe}"
# Pattern (not literal): "php.*-S" matches both the old `php -S ...`
# cmdline and the new `php -d ... -S ...` one.
PHP_PATTERN="${PHP_PATTERN:-php.*-S ${WP_HOST}:${WP_PORT}}"

MARIADB_LOG="$LOG_DIR/mariadb.log"
PHP_LOG="$LOG_DIR/php-server.log"
# Temp downloads (NOT /tmp — /tmp may not be writable in some environments).
TMP_DIR="$LOG_DIR/tmp"

# wp-cli refuses to run as root unless told otherwise; the lab runs as
# root inside a proot container, so allow it (lab-only, dummy data).
if [ "$(id -u 2>/dev/null)" = "0" ]; then
    export WP_CLI_ALLOW_ROOT=1
fi

# --dry-run flag (filled in by the argument parser below).
DRY_RUN="${DRY_RUN:-0}"

# Required PHP extensions + the apt packages that provide them.
PHP_EXTS="curl mysqli zip mbstring xml gd"

# --- helper ---------------------------------------------------------------

# find a command in PATH + extra locations (Termux binaries are visible from proot
# at /data/data/com.termux/files/usr/bin, but are not necessarily in the proot PATH)
find_cmd() { # $1 = command name; print path if found
    local name="$1" d
    if command -v "$name" >/dev/null 2>&1; then
        command -v "$name"
        return 0
    fi
    for d in /data/data/com.termux/files/usr/bin "${PREFIX:-}/bin" /usr/local/bin /usr/sbin /usr/bin; do
        if [ -n "$d" ] && [ -x "$d/$name" ]; then
            echo "$d/$name"
            return 0
        fi
    done
    return 1
}

# check whether a process with a given cmdline pattern is running
is_running() { # $1 = pgrep -f pattern
    pgrep -f "$1" >/dev/null 2>&1
}

# wait until TCP host:port can be opened (max $3 seconds); 0 = success
wait_tcp() { # $1 host, $2 port, $3 timeout
    local host="$1" port="$2" timeout="$3" i=0
    while [ "$i" -lt "$timeout" ]; do
        if (exec 3<>"/dev/tcp/${host}/${port}") 2>/dev/null; then
            exec 3>&- 3<&-
            return 0
        fi
        sleep 1
        i=$((i + 1))
    done
    return 1
}

# wait until LAB_URL returns HTTP 200 (max $1 seconds); 0 = success
wait_http200() { # $1 timeout
    local timeout="$1" i=0 code=""
    while [ "$i" -lt "$timeout" ]; do
        code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 3 "$LAB_URL" 2>/dev/null || true)"
        if [ "$code" = "200" ]; then
            return 0
        fi
        sleep 1
        i=$((i + 1))
    done
    return 1
}

http_code() {
    # curl prints 000 itself when the connection fails; do not add another echo 000
    curl -s -o /dev/null -w '%{http_code}' --max-time 5 "$LAB_URL" 2>/dev/null || true
}

# run a command (string) — or just display it with --dry-run.
# Used by ALL install steps so --dry-run never executes anything.
run_cmd() { # $1 = command string
    if [ "$DRY_RUN" = "1" ]; then
        echo "  [dry-run] $1"
        return 0
    fi
    echo "  + $1"
    eval "$1"
}

# sudo prefix: root does not need it; non-root + sudo available -> use sudo;
# non-root without sudo -> empty, the caller must print the manual command.
SUDO=""
if [ "$(id -u 2>/dev/null || echo 1000)" != "0" ]; then
    if command -v sudo >/dev/null 2>&1; then
        SUDO="sudo"
    fi
fi

# detect package manager: apt (Ubuntu/Debian/proot) or pkg (Termux).
detect_pkg_mgr() {
    if [ -n "${PREFIX:-}" ] && command -v pkg >/dev/null 2>&1; then
        echo "pkg"
        return 0
    fi
    if [ -f /etc/os-release ]; then
        # shellcheck disable=SC1091
        . /etc/os-release 2>/dev/null || true
        case "${ID:-}" in
            ubuntu|debian) echo "apt"; return 0 ;;
        esac
    fi
    if command -v apt-get >/dev/null 2>&1; then echo "apt"; return 0; fi
    if command -v pkg >/dev/null 2>&1; then echo "pkg"; return 0; fi
    echo "none"
}

# --- STEP 1: CHECK components (read-only, without creating any file) -------
# Fills variables: PHP_OK (0/1), PHP_EXT_MISSING (list), MARIADB_OK (0/1),
# WP_OK (0/1), WPCLI_OK (0/1, optional — does not affect the check exit code),
# MARIADB_RUNNING, PHP_RUNNING, WP_HTTP (extra info, not a check requirement).
# Prints one status line per component. Returns 0 when all three required
# components are installed, 1 when any is missing.

check_components() {
    PHP_OK=0; PHP_EXT_MISSING=""; MARIADB_OK=0; WP_OK=0; WPCLI_OK=0
    MARIADB_RUNNING=0; PHP_RUNNING=0; WP_HTTP=""

    # --- PHP: binary + version + required extensions ---
    local php_bin="" php_ver="" ext="" missing=""
    php_bin="$(find_cmd php || true)"
    if [ -z "$php_bin" ]; then
        echo "PHP ... Not installed ('php' command not found)"
    else
        php_ver="$("$php_bin" -v 2>/dev/null | head -n 1)"
        for ext in $PHP_EXTS; do
            if ! "$php_bin" -m 2>/dev/null | grep -qi "^${ext}$"; then
                missing="$missing $ext"
            fi
        done
        # trim leading space
        missing="${missing# }"
        PHP_EXT_MISSING="$missing"
        if [ -n "$missing" ]; then
            echo "PHP ... Not installed (complete) — $php_ver; missing extensions: $missing"
        else
            PHP_OK=1
            echo "PHP ... OK ($php_ver; extensions: $PHP_EXTS)"
        fi
    fi

    # --- MariaDB/MySQL server: ONE component, two names ---
    # In this lab MySQL = MariaDB server 13.x; the mariadb-server package
    # provides the mysql/mariadb commands. Check its server binary.
    local mysqld_bin="" mariadbd_bin=""
    mysqld_bin="$(find_cmd mysqld_safe || true)"
    mariadbd_bin="$(find_cmd mariadbd || true)"
    if [ -n "$mysqld_bin" ] || [ -n "$mariadbd_bin" ]; then
        MARIADB_OK=1
        local run_info=""
        if is_running "$MYSQLD_PATTERN"; then
            MARIADB_RUNNING=1
            run_info="; running"
        elif command -v mysqladmin >/dev/null 2>&1 \
            && mysqladmin ping -h "$MYSQL_HOST" -P "$MYSQL_PORT" --silent 2>/dev/null; then
            MARIADB_RUNNING=1
            run_info="; running (mysqladmin ping OK)"
        fi
        echo "MariaDB/MySQL server ... OK (${mysqld_bin:-$mariadbd_bin}${run_info})"
    else
        echo "MariaDB/MySQL server ... Not installed (mysqld_safe/mariadbd not found)"
    fi

    # --- WordPress: directory + wp-config.php + HTTP ---
    if [ ! -d "$WP_DIR" ]; then
        echo "WordPress ... Not installed (directory does not exist: $WP_DIR)"
    elif [ ! -f "$WP_DIR/wp-config.php" ]; then
        echo "WordPress ... Not installed (wp-config.php not found in $WP_DIR)"
    else
        WP_OK=1
        local http_info=""
        if command -v curl >/dev/null 2>&1; then
            WP_HTTP="$(http_code)"
            if [ "$WP_HTTP" = "200" ]; then
                http_info="; HTTP 200 di $LAB_URL"
            else
                http_info="; HTTP $WP_HTTP at $LAB_URL (server not running yet)"
            fi
        else
            http_info="; (curl not available — HTTP cannot be checked)"
        fi
        echo "WordPress ... OK (wp-config.php found in $WP_DIR${http_info})"
    fi

    # --- wp-cli: optional (there is a heredoc fallback for wp-config.php) ---
    if find_cmd wp >/dev/null 2>&1; then
        WPCLI_OK=1
        echo "wp-cli ... OK ($(wp --version 2>/dev/null || echo wp))"
    else
        echo "wp-cli ... Not installed (optional — WordPress install still works via fallback)"
    fi

    # Running/not-running info for the PHP server (not a check requirement).
    if is_running "$PHP_PATTERN"; then
        PHP_RUNNING=1
    fi

    if [ "$PHP_OK" = "1" ] && [ "$MARIADB_OK" = "1" ] && [ "$WP_OK" = "1" ]; then
        return 0
    fi
    return 1
}

# --- running-status check (used by `status` and `up`) --------------------------
# Fills variables: MARIADB_OK (0/1), PHP_OK (0/1), WP_OK (0/1)
# (same variable names as check_components but meaning "currently running").

check_all() {
    MARIADB_OK=0; PHP_OK=0; WP_OK=0
    if is_running "$MYSQLD_PATTERN"; then
        MARIADB_OK=1
    elif command -v mysqladmin >/dev/null 2>&1 && mysqladmin ping -h "$MYSQL_HOST" -P "$MYSQL_PORT" --silent 2>/dev/null; then
        MARIADB_OK=1
    elif wait_tcp "$MYSQL_HOST" "$MYSQL_PORT" 2; then
        MARIADB_OK=1
    fi
    if is_running "$PHP_PATTERN"; then
        PHP_OK=1
    fi
    if [ "$(http_code)" = "200" ]; then
        WP_OK=1
    fi
}

# --- per-service start (used by `up` and `setup`) --------------------------

start_mariadb() {
    # 0 = running (already running or started successfully), 1 = failed
    if is_running "$MYSQLD_PATTERN"; then
        echo "MariaDB ... OK!"
        return 0
    fi
    echo "MariaDB ... STARTING ($MYSQLD_CMD)"
    # nohup + background; log to a file (not /tmp — /tmp may not be writable in some environments)
    nohup bash -c "$MYSQLD_CMD" >>"$MARIADB_LOG" 2>&1 &
    disown 2>/dev/null || true
    if wait_tcp "$MYSQL_HOST" "$MYSQL_PORT" "$WAIT_SECS" || is_running "$MYSQLD_PATTERN"; then
        echo "MariaDB ... STARTED"
        echo "MariaDB ... OK!"
        return 0
    fi
    echo "MariaDB ... FAILED (check $MARIADB_LOG)"
    return 1
}

start_php() {
    # 0 = running (already running or started successfully), 1 = failed
    if is_running "$PHP_PATTERN"; then
        echo "PHP server ... OK!"
        return 0
    fi
    if [ ! -d "$WP_DIR" ]; then
        echo "PHP server ... FAILED (WP_DIR does not exist: $WP_DIR)"
        return 1
    fi
    echo "PHP server ... STARTING ($PHP_CMD in $WP_DIR)"
    nohup bash -c "cd \"$WP_DIR\" && $PHP_CMD" >>"$PHP_LOG" 2>&1 &
    disown 2>/dev/null || true
    if wait_http200 "$WAIT_SECS" || is_running "$PHP_PATTERN"; then
        echo "PHP server ... STARTED"
        echo "PHP server ... OK!"
        return 0
    fi
    echo "PHP server ... FAILED (check $PHP_LOG)"
    return 1
}

# --- STEP 2: INSTALL only what is missing (idempotent) -------------------------
# Each sub-step first checks whether the component already exists; if so,
# skip it. All commands go through run_cmd() so --dry-run is safe.

install_php() {
    local php_bin="" missing="$PHP_EXT_MISSING" mgr="" rc=0
    php_bin="$(find_cmd php || true)"
    if [ -n "$php_bin" ] && [ -z "$missing" ]; then
        echo "PHP ... already fully installed, skipping."
        return 0
    fi
    mgr="$(detect_pkg_mgr)"
    echo "PHP ... installing (missing: ${missing:-php + all extensions}) via $mgr"
    case "$mgr" in
        apt)
            if [ -z "$SUDO" ] && [ "$(id -u 2>/dev/null || echo 1000)" != "0" ]; then
                echo "  MANUAL COMMAND (not root, no sudo):"
                echo "    sudo apt-get update && sudo apt-get install -y php php-curl php-mysql php-zip php-mbstring php-xml php-gd"
                return 1
            fi
            if [ -z "$php_bin" ]; then
                run_cmd "$SUDO apt-get update" || rc=1
                run_cmd "$SUDO apt-get install -y php php-curl php-mysql php-zip php-mbstring php-xml php-gd" || rc=1
            else
                # Only packages for the missing extensions.
                local pkgs="" ext=""
                for ext in $missing; do
                    case "$ext" in
                        curl) pkgs="$pkgs php-curl" ;;
                        mysqli) pkgs="$pkgs php-mysql" ;;
                        zip) pkgs="$pkgs php-zip" ;;
                        mbstring) pkgs="$pkgs php-mbstring" ;;
                        xml) pkgs="$pkgs php-xml" ;;
                        gd) pkgs="$pkgs php-gd" ;;
                    esac
                done
                run_cmd "$SUDO apt-get update" || rc=1
                run_cmd "$SUDO apt-get install -y$pkgs" || rc=1
            fi
            ;;
        pkg)
            # Termux: php already ships most extensions built-in.
            run_cmd "pkg install -y php" || rc=1
            echo "  Termux note: most PHP extensions are built-in; if any"
            echo "  extension is still missing after install, check 'pkg list-installed | grep php'."
            ;;
        *)
            echo "  CANNOT install automatically: unknown package manager."
            echo "  Install manually: php + extensions curl mysqli zip mbstring xml gd,"
            echo "  then run again: $0 setup"
            return 1
            ;;
    esac
    return "$rc"
}

install_mariadb() {
    # Do NOT install a second MariaDB inside proot when the Termux binary is
    # already visible (CHECK already found it) — just skip.
    if [ -n "$(find_cmd mysqld_safe || true)" ] || [ -n "$(find_cmd mariadbd || true)" ]; then
        echo "MariaDB/MySQL server ... already exists ($(find_cmd mysqld_safe || find_cmd mariadbd)), skipping."
        return 0
    fi
    local mgr="" rc=0
    mgr="$(detect_pkg_mgr)"
    echo "MariaDB/MySQL server ... installing via $mgr"
    case "$mgr" in
        apt)
            if [ -z "$SUDO" ] && [ "$(id -u 2>/dev/null || echo 1000)" != "0" ]; then
                echo "  MANUAL COMMAND (not root, no sudo):"
                echo "    sudo apt-get update && sudo apt-get install -y mariadb-server"
                return 1
            fi
            run_cmd "$SUDO apt-get update" || rc=1
            run_cmd "$SUDO apt-get install -y mariadb-server" || rc=1
            ;;
        pkg)
            run_cmd "pkg install -y mariadb" || rc=1
            ;;
        *)
            echo "  CANNOT install automatically: unknown package manager."
            echo "  Install manually: mariadb-server, then run again: $0 setup"
            return 1
            ;;
    esac
    return "$rc"
}

install_wpcli() {
    if find_cmd wp >/dev/null 2>&1; then
        echo "wp-cli ... already exists, skipping."
        return 0
    fi
    local dest=""
    if [ -n "${PREFIX:-}" ]; then
        dest="$PREFIX/bin/wp"          # Termux
    elif [ -w /usr/local/bin ] || [ "$(id -u 2>/dev/null || echo 1000)" = "0" ] \
        || [ -n "$SUDO" ]; then
        dest="/usr/local/bin/wp"
    else
        dest="$HOME/.local/bin/wp"     # fallback without root/sudo
        mkdir -p "$HOME/.local/bin" 2>/dev/null || true
        echo "  Note: /usr/local/bin cannot be written without root/sudo;"
        echo "  wp-cli installed to $dest — add ~/.local/bin to PATH if needed."
    fi
    echo "wp-cli ... downloading to $dest"
    if [ "$DRY_RUN" = "1" ]; then
        echo "  [dry-run] curl -fsSL https://raw.githubusercontent.com/wp-cli/builds/gh-pages/phar/wp-cli.phar -o $dest"
        echo "  [dry-run] chmod +x $dest"
        return 0
    fi
    if [ "$dest" = "/usr/local/bin/wp" ] && [ -n "$SUDO" ]; then
        $SUDO curl -fsSL https://raw.githubusercontent.com/wp-cli/builds/gh-pages/phar/wp-cli.phar -o "$dest" \
            && $SUDO chmod +x "$dest"
    else
        curl -fsSL https://raw.githubusercontent.com/wp-cli/builds/gh-pages/phar/wp-cli.phar -o "$dest" \
            && chmod +x "$dest"
    fi
    if find_cmd wp >/dev/null 2>&1 || [ -x "$dest" ]; then
        echo "wp-cli ... OK ($dest)"
        return 0
    fi
    echo "wp-cli ... FAILED (download failed — check the connection, then run again: $0 setup)"
    return 1
}

# create the lab database + user (idempotent: IF NOT EXISTS).
create_lab_db() {
    local mysql_bin=""
    mysql_bin="$(find_cmd mysql || find_cmd mariadb || true)"
    if [ -z "$mysql_bin" ]; then
        echo "  Database: mysql/mariadb client not found — skipping DB creation."
        echo "  MANUAL COMMAND after MariaDB is running:"
        echo "    mysql -u root -e \"CREATE DATABASE IF NOT EXISTS wordpress; CREATE USER IF NOT EXISTS 'wp'@'127.0.0.1' IDENTIFIED BY 'wp-lab-pass'; GRANT ALL PRIVILEGES ON wordpress.* TO 'wp'@'127.0.0.1'; FLUSH PRIVILEGES;\""
        return 1
    fi
    # Escape ' for SQL by doubling it.
    local db_pass_esc="${WP_DB_PASS//\'/\'\'}"
    local sql="CREATE DATABASE IF NOT EXISTS wordpress; CREATE USER IF NOT EXISTS 'wp'@'127.0.0.1' IDENTIFIED BY '$db_pass_esc'; GRANT ALL PRIVILEGES ON wordpress.* TO 'wp'@'127.0.0.1'; FLUSH PRIVILEGES;"
    if [ "$DRY_RUN" = "1" ]; then
        echo "  [dry-run] $mysql_bin -u root -e \"$sql\""
        return 0
    fi
    if "$mysql_bin" -u root -e "$sql" 2>/dev/null; then
        echo "  Database 'wordpress' + user 'wp'@'127.0.0.1' ... OK"
        return 0
    fi
    echo "  Database ... FAILED (mysql -u root was refused — check whether MariaDB is running and root has no password)"
    return 1
}

# write wp-config.php — use wp-cli if available, heredoc fallback.
write_wp_config() {
    if find_cmd wp >/dev/null 2>&1; then
        echo "  wp-config.php ... creating via wp-cli"
        if [ "$DRY_RUN" = "1" ]; then
            echo "  [dry-run] wp config create --path=\"$WP_DIR\" --dbname=wordpress --dbuser=wp --dbpass='***' --dbhost=127.0.0.1"
            return 0
        fi
        if (cd "$WP_DIR" && wp config create --dbname=wordpress --dbuser=wp --dbpass="$WP_DB_PASS" --dbhost=127.0.0.1 --force 2>/dev/null); then
            echo "  wp-config.php ... OK (via wp-cli)"
            return 0
        fi
        echo "  wp-cli config create failed — falling back to heredoc."
    fi
    echo "  wp-config.php ... writing via heredoc fallback"
    if [ "$DRY_RUN" = "1" ]; then
        echo "  [dry-run] write $WP_DIR/wp-config.php (DB wordpress/wp/127.0.0.1 + salts)"
        return 0
    fi
    # Salts: try the WordPress API, local random fallback (base64 is safe inside '...').
    local salts="" i=""
    salts="$(curl -fsSL --max-time 10 https://api.wordpress.org/secret-key/1.1/salt/ 2>/dev/null || true)"
    if [ -z "$salts" ]; then
        salts=""
        for i in 1 2 3 4 5 6 7 8; do
            salts="${salts}define( 'KEY_$i', '$(head -c 48 /dev/urandom 2>/dev/null | base64 | tr -d '\n')' );"$'\n'
        done
        # The fallback key names above are not standard; replace them with the real names.
        salts="$(printf '%s' "$salts" | sed -e 's/KEY_1/AUTH_KEY/' -e 's/KEY_2/SECURE_AUTH_KEY/' -e 's/KEY_3/LOGGED_IN_KEY/' -e 's/KEY_4/NONCE_KEY/' -e 's/KEY_5/AUTH_SALT/' -e 's/KEY_6/SECURE_AUTH_SALT/' -e 's/KEY_7/LOGGED_IN_SALT/' -e 's/KEY_8/NONCE_SALT/')"
    fi
    cat > "$WP_DIR/wp-config.php" <<EOF
<?php
// wp-config.php lab — AUTO-GENERATED by lab-up.sh. DUMMY credentials, LAB-ONLY.
define( 'DB_NAME', 'wordpress' );
define( 'DB_USER', 'wp' );
define( 'DB_PASSWORD', '$WP_DB_PASS' );
define( 'DB_HOST', '127.0.0.1' );
define( 'DB_CHARSET', 'utf8mb4' );
define( 'DB_COLLATE', '' );
$salts
\$table_prefix = 'wp_';
define( 'WP_DEBUG', false );
if ( ! defined( 'ABSPATH' ) ) {
	define( 'ABSPATH', __DIR__ . '/' );
}
require_once ABSPATH . 'wp-settings.php';
EOF
    if [ -f "$WP_DIR/wp-config.php" ]; then
        echo "  wp-config.php ... OK (fallback heredoc)"
        return 0
    fi
    echo "  wp-config.php ... FAILED"
    return 1
}

# run wp core install (needs the DB, not the PHP server). 0 = installed OK.
run_core_install() {
    echo "  WARNING: the following admin credentials are DUMMY, LAB-ONLY — do not use them anywhere else."
    echo "  wp core install --url=http://127.0.0.1:8080 --title=\"WP Audit Lab\" --admin_user=$WP_ADMIN_USER --admin_email=admin@lab.local"
    if ! find_cmd wp >/dev/null 2>&1; then
        echo "  WordPress ... files + wp-config.php OK, but wp-cli is not available — core install"
        echo "  must be run manually after wp-cli is installed:"
        echo "    wp core install --url=http://127.0.0.1:8080 --title=\"WP Audit Lab\" --admin_user=$WP_ADMIN_USER --admin_password=labadmin123 --admin_email=admin@lab.local"
        return 1
    fi
    if (cd "$WP_DIR" && wp core install --url="http://${WP_HOST}:${WP_PORT}" --title="WP Audit Lab" --admin_user="$WP_ADMIN_USER" --admin_password="$WP_ADMIN_PASS" --admin_email=admin@lab.local 2>&1 | tail -n 5); then
        echo "  WordPress ... core install OK (admin: $WP_ADMIN_USER / password DUMMY lab-only)"
        return 0
    fi
    echo "  WordPress ... core install FAILED (check the output above; the DB may not be ready yet)"
    return 1
}

install_wordpress() {
    # wp-config.php exists but the DB may still be empty: a previous run
    # can stop after writing it, so check whether core install completed
    # instead of assuming "already installed" from the file alone.
    if [ -f "$WP_DIR/wp-config.php" ]; then
        if find_cmd wp >/dev/null 2>&1 && (cd "$WP_DIR" && wp core is-installed 2>/dev/null); then
            echo "WordPress ... already exists (wp-config.php found, core installed), skipping."
            return 0
        fi
        echo "WordPress ... files exist but core install is incomplete — running core install now."
        run_core_install
        return $?
    fi
    echo "WordPress ... installing to $WP_DIR"
    if [ "$DRY_RUN" = "1" ]; then
        echo "  [dry-run] download https://wordpress.org/latest.tar.gz -> $TMP_DIR, extract to $WP_DIR"
        echo "  [dry-run] create the lab database + user (mysql -u root)"
        echo "  [dry-run] write wp-config.php (wp-cli or heredoc)"
        echo "  [dry-run] wp core install --url=http://127.0.0.1:8080 --title=\"WP Audit Lab\" --admin_user=$WP_ADMIN_USER --admin_email=admin@lab.local (DUMMY password, not shown)"
        return 0
    fi
    if ! command -v curl >/dev/null 2>&1; then
        echo "  WordPress ... FAILED (curl not available — cannot download latest.tar.gz)"
        return 1
    fi
    mkdir -p "$TMP_DIR" "$WP_DIR" 2>/dev/null || true
    echo "  Downloading the latest WordPress ..."
    if ! curl -fsSL --max-time 120 https://wordpress.org/latest.tar.gz -o "$TMP_DIR/latest.tar.gz"; then
        echo "  WordPress ... FAILED (latest.tar.gz download failed — check the connection)"
        return 1
    fi
    if ! tar -xzf "$TMP_DIR/latest.tar.gz" -C "$TMP_DIR"; then
        echo "  WordPress ... FAILED (failed to extract latest.tar.gz)"
        return 1
    fi
    cp -a "$TMP_DIR/wordpress/." "$WP_DIR/"
    rm -rf "$TMP_DIR/wordpress" "$TMP_DIR/latest.tar.gz" 2>/dev/null || true
    if [ ! -f "$WP_DIR/wp-load.php" ]; then
        echo "  WordPress ... FAILED (extracted files incomplete in $WP_DIR)"
        return 1
    fi
    echo "  WordPress ... files OK (extracted to $WP_DIR)"
    # The database needs MariaDB running — start it first if it is not running yet.
    mkdir -p "$LOG_DIR" 2>/dev/null || true
    if ! is_running "$MYSQLD_PATTERN"; then
        echo "  MariaDB not running yet — starting it first for database creation ..."
        start_mariadb || { echo "  WordPress ... FAILED (MariaDB cannot run)"; return 1; }
    fi
    create_lab_db || echo "  (continuing without DB — wp core install will likely fail; fix manually)"
    write_wp_config || { echo "  WordPress ... FAILED (wp-config.php could not be created)"; return 1; }
    # Core install (needs the DB, does not need the PHP server running).
    run_core_install
    return $?
}

# --- STEP 3: VERIFY — re-check ALL components after install/start ------
# Print "OK!" per component ONLY when it is installed AND running; the final
# "Lab ready OK!" line ONLY when everything passes. If anything fails, print
# which component + the log/command to check. NEVER print
# OK! for a failed component.

verify_all() {
    # 0 = everything passed, 1 = something failed
    local fail=0
    echo "== STEP 3 — VERIFY =="
    check_components || fail=1
    # check_components already printed each component's install status; here
    # add the "running" requirement for the final verdict.
    check_all
    echo "--- running status ---"
    if [ "$MARIADB_OK" = "1" ]; then echo "MariaDB ... OK!"; else echo "MariaDB ... FAILED (not running)"; fail=1; fi
    if [ "$PHP_OK" = "1" ]; then echo "PHP server ... OK!"; else echo "PHP server ... FAILED (not running)"; fail=1; fi
    if [ "$WP_OK" = "1" ]; then echo "WordPress ... OK!"; else echo "WordPress ... FAILED (HTTP $(http_code) at $LAB_URL)"; fail=1; fi
    if [ "$fail" = "1" ]; then
        echo "Lab NOT ready yet. Check:"
        echo "  - log MariaDB: $MARIADB_LOG"
        echo "  - log PHP server: $PHP_LOG"
        echo "  - run again: $0 setup"
        echo "  - or check manually: $0 status"
        return 1
    fi
    echo "Lab ready OK!"
    return 0
}

# --- lab profile: pre-install common dependencies for one class of targets ---
# Source of truth for the profile contents is wpaudit/lab_profiles.py;
# the lists below mirror it for standalone use of this script (wp-cli
# only). The Python path (`wp-audit lab up --profile NAME`) additionally
# falls back to the wp-admin upload path when wp-cli is missing.
#   woocommerce: WooCommerce + official Stripe + PayPal gateways
#   multisite:   no plugins — converts the lab into a network via
#                `wp core multisite-convert` (subdirectory mode)
#   lms:         LearnPress + official Course Review add-on
profile_plugins() { # $1 = profile name; print space-separated plugin slugs
    case "$1" in
        woocommerce) echo "woocommerce woocommerce-gateway-stripe woocommerce-paypal-payments" ;;
        lms) echo "learnpress learnpress-course-review" ;;
        multisite) echo "" ;;
        *) return 1 ;;
    esac
}

install_profile() { # $1 = profile name; assumes the stack is already up
    local profile="$1" slug rc=0
    echo "== PROFILE — $profile =="
    if [ "$DRY_RUN" = "1" ]; then
        echo "(--dry-run: only shows the plan, does NOT execute anything)"
        for slug in $(profile_plugins "$profile"); do
            echo "  [dry-run] wp plugin install $slug --activate --path=\"$WP_DIR\""
        done
        if [ "$profile" = "multisite" ]; then
            echo "  [dry-run] wp core multisite-convert --title=\"Lab Network\" --base=/ --path=\"$WP_DIR\""
        fi
        return 0
    fi
    if ! find_cmd wp >/dev/null 2>&1; then
        echo "Profile $profile needs wp-cli, which is not installed."
        echo "Install it first (lab-up.sh setup installs wp-cli), or run:"
        echo "  wp-audit lab up --profile $profile"
        echo "(that path also has the wp-admin upload fallback)."
        return 1
    fi
    if [ "$profile" = "multisite" ]; then
        if [ "$(wp config get MULTISITE --path="$WP_DIR" 2>/dev/null)" = "1" ]; then
            echo "Multisite ... already a network, skipping convert."
            return 0
        fi
        echo "Converting the lab into a multisite network (subdirectory mode) ..."
        if (cd "$WP_DIR" && wp core multisite-convert --title="Lab Network" --base=/ 2>&1 | tail -n 10); then
            echo "Multisite ... OK (network created; log in again, then create a subsite at /site2/)"
        else
            echo "Multisite ... FAILED (see above; or convert by hand: Tools -> Network Setup in the lab admin)"
            return 1
        fi
        return 0
    fi
    for slug in $(profile_plugins "$profile"); do
        if wp plugin is-installed "$slug" --path="$WP_DIR" >/dev/null 2>&1; then
            if wp plugin is-active "$slug" --path="$WP_DIR" >/dev/null 2>&1; then
                echo "  $slug ... already installed and active, skipping."
            elif wp plugin activate "$slug" --path="$WP_DIR" >/dev/null 2>&1; then
                echo "  $slug ... activated OK"
            else
                echo "  $slug ... FAILED to activate"
                rc=1
            fi
        elif wp plugin install "$slug" --activate --path="$WP_DIR" 2>&1 | tail -n 3; then
            echo "  $slug ... OK"
        else
            echo "  $slug ... FAILED to install"
            rc=1
        fi
    done
    return "$rc"
}

# --- commands --------------------------------------------------------------

cmd_check() {
    # STEP 1 only. Read-only: no install, no start, no creating
    # any file/directory.
    echo "== STEP 1 — CHECK =="
    echo "Environment: $(detect_env)"
    echo "WP_DIR: $WP_DIR"
    if check_components; then
        echo "All components are installed."
        return 0
    fi
    echo "Some components are Not installed — run: $0 setup"
    return 1
}

cmd_status() {
    echo "Environment: $(detect_env)"
    echo "WP_DIR: $WP_DIR"
    check_all
    if [ "$MARIADB_OK" = "1" ]; then echo "MariaDB ... OK!"; else echo "MariaDB ... DOWN"; fi
    if [ "$PHP_OK" = "1" ]; then echo "PHP server ... OK!"; else echo "PHP server ... DOWN"; fi
    if [ "$WP_OK" = "1" ]; then echo "WordPress ... OK!"; else echo "WordPress ... DOWN"; fi
    if [ "$MARIADB_OK" = "1" ] && [ "$PHP_OK" = "1" ] && [ "$WP_OK" = "1" ]; then
        return 0
    fi
    return 1
}

# NOTE: there is deliberately NO start-only `up` path anymore. `up` used to
# just start the stack without checking or installing anything, so on a
# fresh machine it printed MariaDB FAILED / WP_DIR missing / WordPress DOWN
# instead of installing. `up` and `setup` are now the same full bootstrap
# (CHECK -> INSTALL missing -> START -> VERIFY); see cmd_setup.

cmd_setup() {
    echo "Environment: $(detect_env)"
    echo "WP_DIR: $WP_DIR"
    if [ "$DRY_RUN" = "1" ]; then
        echo "(--dry-run: only shows the plan, does NOT execute anything)"
    fi

    # --- STEP 1: CHECK ---
    echo "== STEP 1 — CHECK =="
    local all_installed=0
    if check_components; then
        all_installed=1
    fi

    # --- STEP 2: INSTALL what is missing ---
    echo "== STEP 2 — INSTALL =="
    local install_fail=0
    if [ "$all_installed" = "1" ]; then
        echo "All components are already installed — skipping install."
    else
        install_php || install_fail=1
        install_mariadb || install_fail=1
        install_wpcli || install_fail=1
        # WordPress needs MariaDB running for DB creation; install_wordpress
        # starts MariaDB itself if needed.
        install_wordpress || install_fail=1
    fi
    if [ "$DRY_RUN" = "1" ]; then
        if [ -n "$PROFILE" ]; then
            install_profile "$PROFILE"
        fi
        echo "== PLAN COMPLETE (dry-run) =="
        echo "Nothing was installed/changed. Run without --dry-run to execute:"
        echo "  $0 setup"
        return 0
    fi
    if [ "$install_fail" = "1" ]; then
        echo "STEP 2 did not fully succeed — continuing to start/verify, but"
        echo "the lab is probably not ready yet. Check the FAILED messages above."
    fi

    # --- START stack (what is not running yet) ---
    echo "== START STACK =="
    mkdir -p "$LOG_DIR" 2>/dev/null || true
    start_mariadb || true
    start_php || true

    # --- STEP 3: VERIFY ---
    verify_all
    local rc=$?
    if [ -n "$PROFILE" ] && [ "$rc" = "0" ]; then
        install_profile "$PROFILE" || rc=1
    fi
    return "$rc"
}

usage() {
    echo "Usage: lab-up.sh [check|status|setup|up|help] [--dry-run] [--profile NAME]"
    echo "  check      STEP 1 only: check each component (PHP, MariaDB/MySQL,"
    echo "             WordPress, wp-cli), without install/start and without"
    echo "             creating files. Exits 0 when all are installed, 1 when any is"
    echo "             Not installed."
    echo "  status     only check whether services are running, without starting anything"
    echo "  setup, up  (default) full bootstrap: check → install what is missing"
    echo "             → start stack → verify. Idempotent."
    echo "  --dry-run  with setup/up: show the install plan without executing"
    echo "  --profile NAME  with up/setup: after the lab is up, pre-install the"
    echo "             common dependencies for one class of targets:"
    echo "             woocommerce (store + Stripe + PayPal gateways),"
    echo "             multisite (convert the lab into a network),"
    echo "             lms (LearnPress + Course Review add-on)."
    echo "             Needs wp-cli; without it, use wp-audit lab up --profile NAME."
    echo "  help       show this help"
    echo "Env: WP_DIR WP_HOST WP_PORT LAB_URL MYSQL_HOST MYSQL_PORT"
    echo "     WP_AUDIT_LOG_DIR MYSQLD_CMD PHP_CMD MYSQLD_PATTERN PHP_PATTERN"
    echo "     LAB_UP_WAIT WP_ADMIN_USER WP_ADMIN_PASS WP_DB_PASS"
    echo "Default credentials DUMMY, LAB-ONLY: admin/labadmin123, DB wp-lab-pass."
}

# --- argument parser ---------------------------------------------------------
MODE=""
PROFILE=""
PROFILE_NEXT=0
for arg in "$@"; do
    if [ "$PROFILE_NEXT" = "1" ]; then
        PROFILE="$arg"
        PROFILE_NEXT=0
        continue
    fi
    case "$arg" in
        --dry-run) DRY_RUN=1 ;;
        --profile) PROFILE_NEXT=1 ;;
        --profile=*) PROFILE="${arg#--profile=}" ;;
        check|status|setup|up|help|--help|-h)
            if [ -z "$MODE" ]; then MODE="$arg"; else
                echo "Unknown command: $arg" >&2; usage >&2; exit 2
            fi
            ;;
        *)
            echo "Unknown command: $arg" >&2; usage >&2; exit 2
            ;;
    esac
done
if [ "$PROFILE_NEXT" = "1" ]; then
    echo "Missing profile name after --profile" >&2; usage >&2; exit 2
fi
MODE="${MODE:-up}"
case "$PROFILE" in
    ""|woocommerce|multisite|lms) ;;
    *)
        echo "Unknown lab profile: $PROFILE (available: woocommerce, multisite, lms)" >&2
        usage >&2; exit 2
        ;;
esac

case "$MODE" in
    check)  cmd_check ;;
    status) cmd_status ;;
    up|setup) cmd_setup ;;
    help|--help|-h) usage ;;
esac
