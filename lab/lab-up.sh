#!/usr/bin/env bash
# lab-up.sh — bootstrap lengkap lab WordPress lokal (MariaDB + PHP server).
#
# Dipakai di Termux (HP Arief), di dalam proot-distro Ubuntu (runtime utama),
# maupun di VM untuk pengujian.
#
# Mode:
#   lab-up.sh check             — STEP 1 saja: cek tiap komponen, TANPA
#                                 install/start, TANPA membuat file/direktori.
#                                 Keluar 0 bila semua komponen terinstal,
#                                 1 bila ada yang hilang.
#   lab-up.sh status            — hanya cek service jalan/tidak, tanpa
#                                 menyalakan apa pun.
#   lab-up.sh setup | up        — (default) bootstrap penuh: check → install
#                                 yang hilang → verify → start stack.
#                                 Idempotent: yang sudah ada/jalan dilewati.
#   lab-up.sh setup --dry-run   — tampilkan rencana install tanpa eksekusi.
#   lab-up.sh help              — tampilkan bantuan.
#
# Idempotent: bila sebuah service SUDAH jalan, JANGAN di-restart — cukup
# cetak "OK!" untuk service itu. Bila sebuah komponen SUDAH terinstal,
# JANGAN diinstal ulang.
#
# Fakta lab HP (hasil observasi langsung 2026-12-06, JANGAN ditebak ulang):
#   - MariaDB jalan sebagai `sh .../mysqld_safe` (tanpa argumen)
#   - PHP server jalan sebagai `php -S 127.0.0.1:8080` dengan cwd ~/wordpress
#     (tanpa flag -t; docroot = cwd)
#   - wp-config: DB_NAME=wordpress, DB_USER=wp, DB_HOST=127.0.0.1
#   - Lab URL http://127.0.0.1:8080/ (HTTP 200 saat jalan)
#   - /tmp di HP TIDAK bisa ditulis — file temp/log di ~/workspace/...
#     (log di $WP_AUDIT_LOG_DIR, temp download di $WP_AUDIT_LOG_DIR/tmp)
#   - Termux bisa mati sendiri (Android kill), jadi script ini harus idempotent.
#
# Runtime utama (spec update #4, 2026-12-06): Ubuntu via proot-distro.
# Terverifikasi langsung di HP 2026-12-06:
#   - proot-distro terpasang, container `ubuntu` ada (Ubuntu 26.04.1 LTS,
#     Python 3.14.4 di dalam proot).
#   - Di dalam proot: HOME=/root, $PREFIX tidak ada, TIDAK ADA systemd —
#     MariaDB tetap via mysqld_safe, PHP tetap via `php -S` (sama seperti
#     Termux). Binary Termux (php, mysqld_safe, mariadbd, mysql) terlihat
#     di dalam proot di /data/data/com.termux/files/usr/bin/.
#   - WordPress TIDAK ada di /root/wordpress (di dalam proot) — lokasinya
#     /data/data/com.termux/files/home/wordpress. Script ini mendeteksi
#     itu otomatis (lihat resolusi WP_DIR di bawah).
#   - pgrep dari dalam proot melihat proses Termux (PID namespace sama),
#     jadi deteksi "sudah jalan" tetap benar lintas Termux/proot.
# Termux biasa dan VM tetap didukung sebagai fallback.
#
# KREDENSIAL DUMMY — LAB-ONLY, JANGAN dipakai di tempat lain:
#   - Admin WordPress lab: admin / labadmin123 (lihat WP_ADMIN_USER/PASS)
#   - Password database lab: wp-lab-pass (lihat WP_DB_PASS)
#   - Akun ini hanya untuk WordPress lokal di 127.0.0.1, data dummy.
#
# Env override:
#   WP_DIR          direktori WordPress (default ~/wordpress)
#   WP_HOST         host PHP server (default 127.0.0.1)
#   WP_PORT         port PHP server (default 8080)
#   LAB_URL         URL lab (default http://127.0.0.1:8080)
#   MYSQL_HOST      host MariaDB (default 127.0.0.1)
#   MYSQL_PORT      port MariaDB (default 3306)
#   WP_AUDIT_LOG_DIR direktori log (default ~/workspace/wp-audit/lab)
#   MYSQLD_CMD      perintah start MariaDB (default "mysqld_safe").
#                   Untuk pengujian di VM, isi dengan path stub, mis.
#                   MYSQLD_CMD="/tmp/stubs/mysqld_safe".
#   PHP_CMD         perintah start PHP server
#                   (default "php -S <WP_HOST>:<WP_PORT>").
#                   Untuk pengujian di VM, isi dengan path stub, mis.
#                   PHP_CMD="/tmp/stubs/php -S 127.0.0.1:18080".
#   MYSQLD_PATTERN  pola pgrep untuk MariaDB (default "mysqld_safe").
#   PHP_PATTERN     pola pgrep untuk PHP server
#                   (default "php -S <WP_HOST>:<WP_PORT>").
#                   Bila PHP_CMD di-override ke stub/port lain, override juga
#                   pola ini supaya deteksi "sudah jalan" tetap cocok.
#   LAB_UP_WAIT     detik maksimum menunggu tiap service (default 30)
#   WP_ADMIN_USER   user admin WordPress lab (default admin, DUMMY LAB-ONLY)
#   WP_ADMIN_PASS   password admin WordPress lab (default labadmin123,
#                   DUMMY LAB-ONLY)
#   WP_DB_PASS      password user DB 'wp' (default wp-lab-pass,
#                   DUMMY LAB-ONLY)
#
# Keluar: 0 bila semua OK (check: semua komponen terinstal; up/setup: lab
# ready), 1 bila ada yang gagal/hilang, 2 bila perintah tidak dikenal.

set -u

# --- resolusi WP_DIR (proot-aware) ---------------------------------------
# Urutan: env WP_DIR dulu; lalu $HOME/wordpress bila ada; lalu home Termux
# yang terlihat dari dalam proot (/data/data/com.termux/files/home/wordpress)
# — di dalam proot Ubuntu $HOME=/root dan /root/wordpress TIDAK ada, tapi
# WordPress Termux terlihat di path Termux lengkap itu. Bila tidak ada yang
# cocok, pakai $HOME/wordpress (default lama) supaya pesan error jelas.
if [ -z "${WP_DIR:-}" ]; then
    if [ -d "$HOME/wordpress" ]; then
        WP_DIR="$HOME/wordpress"
    elif [ -d /data/data/com.termux/files/home/wordpress ]; then
        WP_DIR="/data/data/com.termux/files/home/wordpress"
    else
        WP_DIR="$HOME/wordpress"
    fi
fi

# --- deteksi environment (untuk log saja) ----------------------------------
detect_env() {
    if [ -d /data/data/com.termux/files/home ] && [ "${HOME:-}" = "/root" ] \
        && [ -f /etc/os-release ]; then
        # Di dalam proot-distro Ubuntu: home Termux terlihat, HOME=/root.
        echo "proot Ubuntu (Termux home terbaca)"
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
# Kredensial dummy — LAB-ONLY (lihat header file).
WP_ADMIN_USER="${WP_ADMIN_USER:-admin}"
WP_ADMIN_PASS="${WP_ADMIN_PASS:-labadmin123}"
WP_DB_PASS="${WP_DB_PASS:-wp-lab-pass}"

MYSQLD_CMD="${MYSQLD_CMD:-mysqld_safe}"
PHP_CMD="${PHP_CMD:-php -S ${WP_HOST}:${WP_PORT}}"
MYSQLD_PATTERN="${MYSQLD_PATTERN:-mysqld_safe}"
PHP_PATTERN="${PHP_PATTERN:-php -S ${WP_HOST}:${WP_PORT}}"

MARIADB_LOG="$LOG_DIR/mariadb.log"
PHP_LOG="$LOG_DIR/php-server.log"
# Temp download (BUKAN /tmp — di HP /tmp tidak bisa ditulis).
TMP_DIR="$LOG_DIR/tmp"

# Flag --dry-run (diisi parser argumen di bawah).
DRY_RUN="${DRY_RUN:-0}"

# Ekstensi PHP wajib + paket apt yang menyediakannya.
PHP_EXTS="curl mysqli zip mbstring xml gd"

# --- helper ---------------------------------------------------------------

# cari perintah di PATH + lokasi tambahan (binary Termux terlihat dari proot
# di /data/data/com.termux/files/usr/bin, tapi belum tentu ada di PATH proot)
find_cmd() { # $1 = nama perintah; cetak path bila ketemu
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

# cek apakah sebuah proses dengan pola cmdline tertentu sedang jalan
is_running() { # $1 = pola pgrep -f
    pgrep -f "$1" >/dev/null 2>&1
}

# tunggu sampai TCP host:port bisa dibuka (maks $3 detik); 0 = berhasil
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

# tunggu sampai LAB_URL mengembalikan HTTP 200 (maks $1 detik); 0 = berhasil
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
    # curl mencetak 000 sendiri bila koneksi gagal; jangan tambah echo 000
    curl -s -o /dev/null -w '%{http_code}' --max-time 5 "$LAB_URL" 2>/dev/null || true
}

# jalankan perintah (string) — atau tampilkan saja bila --dry-run.
# Dipakai SEMUA langkah install supaya --dry-run tidak mengeksekusi apa pun.
run_cmd() { # $1 = string perintah
    if [ "$DRY_RUN" = "1" ]; then
        echo "  [dry-run] $1"
        return 0
    fi
    echo "  + $1"
    eval "$1"
}

# prefix sudo: root tidak butuh; bukan root + ada sudo -> pakai sudo;
# bukan root tanpa sudo -> kosong, pemanggil harus cetak perintah manual.
SUDO=""
if [ "$(id -u 2>/dev/null || echo 1000)" != "0" ]; then
    if command -v sudo >/dev/null 2>&1; then
        SUDO="sudo"
    fi
fi

# deteksi package manager: apt (Ubuntu/Debian/proot) atau pkg (Termux).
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

# --- STEP 1: CHECK komponen (read-only, tanpa membuat file apa pun) -------
# Mengisi variabel: PHP_OK (0/1), PHP_EXT_MISSING (daftar), MARIADB_OK (0/1),
# WP_OK (0/1), WPCLI_OK (0/1, opsional — tidak memengaruhi exit code check),
# MARIADB_RUNNING, PHP_RUNNING, WP_HTTP (info tambahan, bukan syarat check).
# Mencetak satu baris status per komponen. Return 0 bila ketiga komponen
# wajib terinstal, 1 bila ada yang hilang.

check_components() {
    PHP_OK=0; PHP_EXT_MISSING=""; MARIADB_OK=0; WP_OK=0; WPCLI_OK=0
    MARIADB_RUNNING=0; PHP_RUNNING=0; WP_HTTP=""

    # --- PHP: binary + versi + ekstensi wajib ---
    local php_bin="" php_ver="" ext="" missing=""
    php_bin="$(find_cmd php || true)"
    if [ -z "$php_bin" ]; then
        echo "PHP ... Not installed (perintah 'php' tidak ditemukan)"
    else
        php_ver="$("$php_bin" -v 2>/dev/null | head -n 1)"
        for ext in $PHP_EXTS; do
            if ! "$php_bin" -m 2>/dev/null | grep -qi "^${ext}$"; then
                missing="$missing $ext"
            fi
        done
        # trim spasi depan
        missing="${missing# }"
        PHP_EXT_MISSING="$missing"
        if [ -n "$missing" ]; then
            echo "PHP ... Not installed (lengkap) — $php_ver; ekstensi hilang: $missing"
        else
            PHP_OK=1
            echo "PHP ... OK ($php_ver; ekstensi: $PHP_EXTS)"
        fi
    fi

    # --- MariaDB/MySQL server: SATU komponen, dua nama ---
    # Di lab ini MySQL = MariaDB server 13.x; paket mariadb-server
    # menyediakan perintah mysql/mariadb. Cek binary server-nya.
    local mysqld_bin="" mariadbd_bin=""
    mysqld_bin="$(find_cmd mysqld_safe || true)"
    mariadbd_bin="$(find_cmd mariadbd || true)"
    if [ -n "$mysqld_bin" ] || [ -n "$mariadbd_bin" ]; then
        MARIADB_OK=1
        local run_info=""
        if is_running "$MYSQLD_PATTERN"; then
            MARIADB_RUNNING=1
            run_info="; sedang berjalan"
        elif command -v mysqladmin >/dev/null 2>&1 \
            && mysqladmin ping -h "$MYSQL_HOST" -P "$MYSQL_PORT" --silent 2>/dev/null; then
            MARIADB_RUNNING=1
            run_info="; sedang berjalan (mysqladmin ping OK)"
        fi
        echo "MariaDB/MySQL server ... OK (${mysqld_bin:-$mariadbd_bin}${run_info})"
    else
        echo "MariaDB/MySQL server ... Not installed (mysqld_safe/mariadbd tidak ditemukan)"
    fi

    # --- WordPress: direktori + wp-config.php + HTTP ---
    if [ ! -d "$WP_DIR" ]; then
        echo "WordPress ... Not installed (direktori tidak ada: $WP_DIR)"
    elif [ ! -f "$WP_DIR/wp-config.php" ]; then
        echo "WordPress ... Not installed (wp-config.php belum ada di $WP_DIR)"
    else
        WP_OK=1
        local http_info=""
        if command -v curl >/dev/null 2>&1; then
            WP_HTTP="$(http_code)"
            if [ "$WP_HTTP" = "200" ]; then
                http_info="; HTTP 200 di $LAB_URL"
            else
                http_info="; HTTP $WP_HTTP di $LAB_URL (server belum jalan)"
            fi
        else
            http_info="; (curl tidak ada — HTTP tidak bisa dicek)"
        fi
        echo "WordPress ... OK (wp-config.php ada di $WP_DIR${http_info})"
    fi

    # --- wp-cli: opsional (ada fallback heredoc untuk wp-config.php) ---
    if find_cmd wp >/dev/null 2>&1; then
        WPCLI_OK=1
        echo "wp-cli ... OK ($(wp --version 2>/dev/null || echo wp))"
    else
        echo "wp-cli ... Not installed (opsional — install WordPress tetap bisa via fallback)"
    fi

    # Info jalan/tidak untuk PHP server (bukan syarat check).
    if is_running "$PHP_PATTERN"; then
        PHP_RUNNING=1
    fi

    if [ "$PHP_OK" = "1" ] && [ "$MARIADB_OK" = "1" ] && [ "$WP_OK" = "1" ]; then
        return 0
    fi
    return 1
}

# --- cek status jalan (dipakai `status` dan `up`) --------------------------
# Mengisi variabel: MARIADB_OK (0/1), PHP_OK (0/1), WP_OK (0/1)
# (nama variabel sama seperti check_components tapi artinya "sedang jalan").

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

# --- start per-service (dipakai `up` dan `setup`) --------------------------

start_mariadb() {
    # 0 = jalan (sudah jalan atau berhasil start), 1 = gagal
    if is_running "$MYSQLD_PATTERN"; then
        echo "MariaDB ... OK!"
        return 0
    fi
    echo "MariaDB ... STARTING ($MYSQLD_CMD)"
    # nohup + background; log ke file (bukan /tmp — di HP /tmp tak bisa ditulis)
    nohup bash -c "$MYSQLD_CMD" >>"$MARIADB_LOG" 2>&1 &
    disown 2>/dev/null || true
    if wait_tcp "$MYSQL_HOST" "$MYSQL_PORT" "$WAIT_SECS" || is_running "$MYSQLD_PATTERN"; then
        echo "MariaDB ... STARTED"
        echo "MariaDB ... OK!"
        return 0
    fi
    echo "MariaDB ... FAILED (cek $MARIADB_LOG)"
    return 1
}

start_php() {
    # 0 = jalan (sudah jalan atau berhasil start), 1 = gagal
    if is_running "$PHP_PATTERN"; then
        echo "PHP server ... OK!"
        return 0
    fi
    if [ ! -d "$WP_DIR" ]; then
        echo "PHP server ... FAILED (WP_DIR tidak ada: $WP_DIR)"
        return 1
    fi
    echo "PHP server ... STARTING ($PHP_CMD di $WP_DIR)"
    nohup bash -c "cd \"$WP_DIR\" && $PHP_CMD" >>"$PHP_LOG" 2>&1 &
    disown 2>/dev/null || true
    if wait_http200 "$WAIT_SECS" || is_running "$PHP_PATTERN"; then
        echo "PHP server ... STARTED"
        echo "PHP server ... OK!"
        return 0
    fi
    echo "PHP server ... FAILED (cek $PHP_LOG)"
    return 1
}

# --- STEP 2: INSTALL yang hilang saja (idempotent) -------------------------
# Setiap sub-langkah mengecek dulu apakah komponen sudah ada; bila sudah,
# lewati. Semua perintah lewat run_cmd() supaya --dry-run aman.

install_php() {
    local php_bin="" missing="$PHP_EXT_MISSING" mgr="" rc=0
    php_bin="$(find_cmd php || true)"
    if [ -n "$php_bin" ] && [ -z "$missing" ]; then
        echo "PHP ... sudah terinstal lengkap, lewati."
        return 0
    fi
    mgr="$(detect_pkg_mgr)"
    echo "PHP ... menginstal (yang hilang: ${missing:-php + semua ekstensi}) via $mgr"
    case "$mgr" in
        apt)
            if [ -z "$SUDO" ] && [ "$(id -u 2>/dev/null || echo 1000)" != "0" ]; then
                echo "  PERINTAH MANUAL (bukan root, tanpa sudo):"
                echo "    sudo apt-get update && sudo apt-get install -y php php-curl php-mysql php-zip php-mbstring php-xml php-gd"
                return 1
            fi
            if [ -z "$php_bin" ]; then
                run_cmd "$SUDO apt-get update" || rc=1
                run_cmd "$SUDO apt-get install -y php php-curl php-mysql php-zip php-mbstring php-xml php-gd" || rc=1
            else
                # Hanya paket untuk ekstensi yang hilang.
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
            # Termux: php sudah membawa sebagian besar ekstensi built-in.
            run_cmd "pkg install -y php" || rc=1
            echo "  Catatan Termux: ekstensi PHP sebagian besar built-in; bila ada"
            echo "  ekstensi yang tetap hilang setelah install, cek 'pkg list-installed | grep php'."
            ;;
        *)
            echo "  TIDAK BISA install otomatis: package manager tidak dikenal."
            echo "  Instal manual: php + ekstensi curl mysqli zip mbstring xml gd,"
            echo "  lalu jalankan lagi: $0 setup"
            return 1
            ;;
    esac
    return "$rc"
}

install_mariadb() {
    # JANGAN instal MariaDB kedua di dalam proot bila binary Termux sudah
    # terlihat (CHECK sudah menemukannya) — cukup lewati.
    if [ -n "$(find_cmd mysqld_safe || true)" ] || [ -n "$(find_cmd mariadbd || true)" ]; then
        echo "MariaDB/MySQL server ... sudah ada ($(find_cmd mysqld_safe || find_cmd mariadbd)), lewati."
        return 0
    fi
    local mgr="" rc=0
    mgr="$(detect_pkg_mgr)"
    echo "MariaDB/MySQL server ... menginstal via $mgr"
    case "$mgr" in
        apt)
            if [ -z "$SUDO" ] && [ "$(id -u 2>/dev/null || echo 1000)" != "0" ]; then
                echo "  PERINTAH MANUAL (bukan root, tanpa sudo):"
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
            echo "  TIDAK BISA install otomatis: package manager tidak dikenal."
            echo "  Instal manual: mariadb-server, lalu jalankan lagi: $0 setup"
            return 1
            ;;
    esac
    return "$rc"
}

install_wpcli() {
    if find_cmd wp >/dev/null 2>&1; then
        echo "wp-cli ... sudah ada, lewati."
        return 0
    fi
    local dest=""
    if [ -n "${PREFIX:-}" ]; then
        dest="$PREFIX/bin/wp"          # Termux
    elif [ -w /usr/local/bin ] || [ "$(id -u 2>/dev/null || echo 1000)" = "0" ] \
        || [ -n "$SUDO" ]; then
        dest="/usr/local/bin/wp"
    else
        dest="$HOME/.local/bin/wp"     # fallback tanpa root/sudo
        mkdir -p "$HOME/.local/bin" 2>/dev/null || true
        echo "  Catatan: /usr/local/bin tidak bisa ditulis tanpa root/sudo;"
        echo "  wp-cli dipasang ke $dest — tambahkan ~/.local/bin ke PATH bila perlu."
    fi
    echo "wp-cli ... mengunduh ke $dest"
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
    echo "wp-cli ... FAILED (unduhan gagal — cek koneksi, lalu jalankan lagi: $0 setup)"
    return 1
}

# buat database + user lab (idempotent: IF NOT EXISTS).
create_lab_db() {
    local mysql_bin=""
    mysql_bin="$(find_cmd mysql || find_cmd mariadb || true)"
    if [ -z "$mysql_bin" ]; then
        echo "  Database: client mysql/mariadb tidak ditemukan — lewati pembuatan DB."
        echo "  PERINTAH MANUAL setelah MariaDB jalan:"
        echo "    mysql -u root -e \"CREATE DATABASE IF NOT EXISTS wordpress; CREATE USER IF NOT EXISTS 'wp'@'127.0.0.1' IDENTIFIED BY 'wp-lab-pass'; GRANT ALL PRIVILEGES ON wordpress.* TO 'wp'@'127.0.0.1'; FLUSH PRIVILEGES;\""
        return 1
    fi
    # Escape ' untuk SQL dengan menggandakannya.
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
    echo "  Database ... FAILED (mysql -u root ditolak — cek apakah MariaDB jalan dan root tanpa password)"
    return 1
}

# tulis wp-config.php — pakai wp-cli bila ada, fallback heredoc.
write_wp_config() {
    if find_cmd wp >/dev/null 2>&1; then
        echo "  wp-config.php ... membuat via wp-cli"
        if [ "$DRY_RUN" = "1" ]; then
            echo "  [dry-run] wp config create --path=\"$WP_DIR\" --dbname=wordpress --dbuser=wp --dbpass='***' --dbhost=127.0.0.1"
            return 0
        fi
        if (cd "$WP_DIR" && wp config create --dbname=wordpress --dbuser=wp --dbpass="$WP_DB_PASS" --dbhost=127.0.0.1 --force 2>/dev/null); then
            echo "  wp-config.php ... OK (via wp-cli)"
            return 0
        fi
        echo "  wp-cli config create gagal — fallback ke heredoc."
    fi
    echo "  wp-config.php ... menulis via fallback heredoc"
    if [ "$DRY_RUN" = "1" ]; then
        echo "  [dry-run] tulis $WP_DIR/wp-config.php (DB wordpress/wp/127.0.0.1 + salts)"
        return 0
    fi
    # Salts: coba API WordPress, fallback acak lokal (base64 aman di '...').
    local salts="" i=""
    salts="$(curl -fsSL --max-time 10 https://api.wordpress.org/secret-key/1.1/salt/ 2>/dev/null || true)"
    if [ -z "$salts" ]; then
        salts=""
        for i in 1 2 3 4 5 6 7 8; do
            salts="${salts}define( 'KEY_$i', '$(head -c 48 /dev/urandom 2>/dev/null | base64 | tr -d '\n')' );"$'\n'
        done
        # Nama key fallback di atas tidak standar; ganti dengan nama asli.
        salts="$(printf '%s' "$salts" | sed -e 's/KEY_1/AUTH_KEY/' -e 's/KEY_2/SECURE_AUTH_KEY/' -e 's/KEY_3/LOGGED_IN_KEY/' -e 's/KEY_4/NONCE_KEY/' -e 's/KEY_5/AUTH_SALT/' -e 's/KEY_6/SECURE_AUTH_SALT/' -e 's/KEY_7/LOGGED_IN_SALT/' -e 's/KEY_8/NONCE_SALT/')"
    fi
    cat > "$WP_DIR/wp-config.php" <<EOF
<?php
// wp-config.php lab — DIBUAT OTOMATIS oleh lab-up.sh. Kredensial DUMMY, LAB-ONLY.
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

install_wordpress() {
    # HANYA bila WP_DIR/wp-config.php belum ada.
    if [ -f "$WP_DIR/wp-config.php" ]; then
        echo "WordPress ... sudah ada (wp-config.php ditemukan), lewati."
        return 0
    fi
    echo "WordPress ... menginstal ke $WP_DIR"
    if [ "$DRY_RUN" = "1" ]; then
        echo "  [dry-run] unduh https://wordpress.org/latest.tar.gz -> $TMP_DIR, ekstrak ke $WP_DIR"
        echo "  [dry-run] buat database + user lab (mysql -u root)"
        echo "  [dry-run] tulis wp-config.php (wp-cli atau heredoc)"
        echo "  [dry-run] wp core install --url=http://127.0.0.1:8080 --title=\"WP Audit Lab\" --admin_user=$WP_ADMIN_USER --admin_email=admin@lab.local (password DUMMY, tidak ditampilkan)"
        return 0
    fi
    if ! command -v curl >/dev/null 2>&1; then
        echo "  WordPress ... FAILED (curl tidak ada — tidak bisa unduh latest.tar.gz)"
        return 1
    fi
    mkdir -p "$TMP_DIR" "$WP_DIR" 2>/dev/null || true
    echo "  Mengunduh WordPress terbaru ..."
    if ! curl -fsSL --max-time 120 https://wordpress.org/latest.tar.gz -o "$TMP_DIR/latest.tar.gz"; then
        echo "  WordPress ... FAILED (unduhan latest.tar.gz gagal — cek koneksi)"
        return 1
    fi
    if ! tar -xzf "$TMP_DIR/latest.tar.gz" -C "$TMP_DIR"; then
        echo "  WordPress ... FAILED (ekstrak latest.tar.gz gagal)"
        return 1
    fi
    cp -a "$TMP_DIR/wordpress/." "$WP_DIR/"
    rm -rf "$TMP_DIR/wordpress" "$TMP_DIR/latest.tar.gz" 2>/dev/null || true
    if [ ! -f "$WP_DIR/wp-load.php" ]; then
        echo "  WordPress ... FAILED (file hasil ekstrak tidak lengkap di $WP_DIR)"
        return 1
    fi
    echo "  WordPress ... file OK (diekstrak ke $WP_DIR)"
    # Database butuh MariaDB jalan — nyalakan dulu bila belum jalan.
    mkdir -p "$LOG_DIR" 2>/dev/null || true
    if ! is_running "$MYSQLD_PATTERN"; then
        echo "  MariaDB belum jalan — menyalakan dulu untuk pembuatan database ..."
        start_mariadb || { echo "  WordPress ... FAILED (MariaDB tidak bisa jalan)"; return 1; }
    fi
    create_lab_db || echo "  (lanjut tanpa DB — wp core install kemungkinan gagal; perbaiki manual)"
    write_wp_config || { echo "  WordPress ... FAILED (wp-config.php gagal dibuat)"; return 1; }
    # Core install (butuh DB, tidak butuh PHP server jalan).
    echo "  PERINGATAN: kredensial admin berikut DUMMY, LAB-ONLY — jangan dipakai di tempat lain."
    echo "  wp core install --url=http://127.0.0.1:8080 --title=\"WP Audit Lab\" --admin_user=$WP_ADMIN_USER --admin_email=admin@lab.local"
    if find_cmd wp >/dev/null 2>&1; then
        if (cd "$WP_DIR" && wp core install --url="http://${WP_HOST}:${WP_PORT}" --title="WP Audit Lab" --admin_user="$WP_ADMIN_USER" --admin_password="$WP_ADMIN_PASS" --admin_email=admin@lab.local 2>&1 | tail -n 5); then
            echo "  WordPress ... core install OK (admin: $WP_ADMIN_USER / password DUMMY lab-only)"
            return 0
        fi
        echo "  WordPress ... core install GAGAL (cek output di atas; mungkin DB belum siap)"
        return 1
    fi
    echo "  WordPress ... file + wp-config.php OK, tapi wp-cli tidak ada — core install"
    echo "  harus dijalankan manual setelah wp-cli terpasang:"
    echo "    wp core install --url=http://127.0.0.1:8080 --title=\"WP Audit Lab\" --admin_user=$WP_ADMIN_USER --admin_password=labadmin123 --admin_email=admin@lab.local"
    return 1
}

# --- STEP 3: VERIFY — cek ulang SEMUA komponen setelah install/start ------
# Cetak "OK!" per komponen HANYA bila terinstal DAN berjalan; baris akhir
# "Lab ready OK!" HANYA bila semuanya lolos. Bila ada yang gagal, cetak
# komponen mana + log/perintah yang harus diperiksa. JANGAN PERNAH cetak
# OK! untuk komponen yang gagal.

verify_all() {
    # 0 = semua lolos, 1 = ada yang gagal
    local fail=0
    echo "== STEP 3 — VERIFY =="
    check_components || fail=1
    # check_components sudah mencetak status instalasi tiap komponen; di
    # sini tambah syarat "berjalan" untuk vonis akhir.
    check_all
    echo "--- status jalan ---"
    if [ "$MARIADB_OK" = "1" ]; then echo "MariaDB ... OK!"; else echo "MariaDB ... GAGAL (tidak berjalan)"; fail=1; fi
    if [ "$PHP_OK" = "1" ]; then echo "PHP server ... OK!"; else echo "PHP server ... GAGAL (tidak berjalan)"; fail=1; fi
    if [ "$WP_OK" = "1" ]; then echo "WordPress ... OK!"; else echo "WordPress ... GAGAL (HTTP $(http_code) di $LAB_URL)"; fail=1; fi
    if [ "$fail" = "1" ]; then
        echo "Lab BELUM ready. Periksa:"
        echo "  - log MariaDB: $MARIADB_LOG"
        echo "  - log PHP server: $PHP_LOG"
        echo "  - jalankan lagi: $0 setup"
        echo "  - atau cek manual: $0 status"
        return 1
    fi
    echo "Lab ready OK!"
    return 0
}

# --- perintah --------------------------------------------------------------

cmd_check() {
    # STEP 1 saja. Read-only: tidak install, tidak start, tidak membuat
    # file/direktori apa pun.
    echo "== STEP 1 — CHECK =="
    echo "Environment: $(detect_env)"
    echo "WP_DIR: $WP_DIR"
    if check_components; then
        echo "Semua komponen terinstal."
        return 0
    fi
    echo "Ada komponen yang Not installed — jalankan: $0 setup"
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

# start stack saja (perilaku `up` lama): nyalakan yang belum jalan.
cmd_up() {
    echo "Environment: $(detect_env)"
    echo "WP_DIR: $WP_DIR"
    mkdir -p "$LOG_DIR" 2>/dev/null || true
    local rc=0
    start_mariadb || rc=1
    start_php || rc=1

    # --- WordPress (verifikasi akhir) ---
    if [ "$(http_code)" = "200" ]; then
        echo "WordPress ... OK!"
    else
        echo "WordPress ... DOWN (HTTP $(http_code) di $LAB_URL)"
        rc=1
    fi
    return "$rc"
}

cmd_setup() {
    echo "Environment: $(detect_env)"
    echo "WP_DIR: $WP_DIR"
    if [ "$DRY_RUN" = "1" ]; then
        echo "(--dry-run: hanya menampilkan rencana, TIDAK mengeksekusi apa pun)"
    fi

    # --- STEP 1: CHECK ---
    echo "== STEP 1 — CHECK =="
    local all_installed=0
    if check_components; then
        all_installed=1
    fi

    # --- STEP 2: INSTALL yang hilang ---
    echo "== STEP 2 — INSTALL =="
    local install_fail=0
    if [ "$all_installed" = "1" ]; then
        echo "Semua komponen sudah terinstal — lewati install."
    else
        install_php || install_fail=1
        install_mariadb || install_fail=1
        install_wpcli || install_fail=1
        # WordPress butuh MariaDB jalan untuk pembuatan DB; install_wordpress
        # menyalakan MariaDB sendiri bila perlu.
        install_wordpress || install_fail=1
    fi
    if [ "$DRY_RUN" = "1" ]; then
        echo "== RENCANA SELESAI (dry-run) =="
        echo "Tidak ada yang diinstal/diubah. Jalankan tanpa --dry-run untuk eksekusi:"
        echo "  $0 setup"
        return 0
    fi
    if [ "$install_fail" = "1" ]; then
        echo "STEP 2 tidak sepenuhnya berhasil — lanjut ke start/verify, tapi"
        echo "lab kemungkinan belum ready. Periksa pesan FAILED di atas."
    fi

    # --- START stack (yang belum jalan) ---
    echo "== START STACK =="
    mkdir -p "$LOG_DIR" 2>/dev/null || true
    start_mariadb || true
    start_php || true

    # --- STEP 3: VERIFY ---
    verify_all
}

usage() {
    echo "Pemakaian: lab-up.sh [check|status|setup|up|help] [--dry-run]"
    echo "  check      STEP 1 saja: cek tiap komponen (PHP, MariaDB/MySQL,"
    echo "             WordPress, wp-cli), tanpa install/start dan tanpa"
    echo "             membuat file. Keluar 0 bila semua terinstal, 1 bila ada"
    echo "             yang Not installed."
    echo "  status     hanya cek service jalan/tidak, tanpa menyalakan apa pun"
    echo "  setup, up  (default) bootstrap penuh: check → install yang hilang"
    echo "             → start stack → verify. Idempotent."
    echo "  --dry-run  dengan setup/up: tampilkan rencana install tanpa eksekusi"
    echo "  help       tampilkan bantuan ini"
    echo "Env: WP_DIR WP_HOST WP_PORT LAB_URL MYSQL_HOST MYSQL_PORT"
    echo "     WP_AUDIT_LOG_DIR MYSQLD_CMD PHP_CMD MYSQLD_PATTERN PHP_PATTERN"
    echo "     LAB_UP_WAIT WP_ADMIN_USER WP_ADMIN_PASS WP_DB_PASS"
    echo "Kredensial default DUMMY, LAB-ONLY: admin/labadmin123, DB wp-lab-pass."
}

# --- parser argumen ---------------------------------------------------------
MODE=""
for arg in "$@"; do
    case "$arg" in
        --dry-run) DRY_RUN=1 ;;
        check|status|setup|up|help|--help|-h)
            if [ -z "$MODE" ]; then MODE="$arg"; else
                echo "Perintah tidak dikenal: $arg" >&2; usage >&2; exit 2
            fi
            ;;
        *)
            echo "Perintah tidak dikenal: $arg" >&2; usage >&2; exit 2
            ;;
    esac
done
MODE="${MODE:-up}"

case "$MODE" in
    check)  cmd_check ;;
    status) cmd_status ;;
    setup)  cmd_setup ;;
    up)     cmd_up ;;
    help|--help|-h) usage ;;
esac
