#!/usr/bin/env bash
# install-tools.sh — instal tool pendukung WP bounty hunting gaya Kali-Linux
# untuk wp-audit. Bash + utilitas standar saja.
#
# RUNTIME UTAMA (spec update #4, 2026-12-06): Ubuntu via proot-distro di HP
# Arief (Ubuntu 26.04.1 LTS, Python 3.14.4 — terverifikasi langsung di HP).
# Target utama script ini adalah apt Ubuntu/Debian. Termux biasa dan VM
# Debian/Ubuntu tetap didukung sebagai fallback (deteksi otomatis di bawah).
#
# PENTING — TIDAK ADA REPO KALI: script ini TIDAK PERNAH menambahkan repo
# Kali ke Ubuntu — repo Kali merusak dependensi Ubuntu. Tool yang tidak ada
# di repo Ubuntu (mis. wpscan) diinstal lewat jalur lain yang sudah ada di
# script (gem / binary release / go install / git clone), BUKAN lewat repo
# Kali. Tool yang memang hanya ada di Kali dan tidak punya jalur instal
# lain akan tercatat FAILED dengan alasan jelas di ringkasan akhir.
#
# PENTING — LAB-ONLY: semua tool di sini hanya dipakai melawan lab WordPress
# lokal milik sendiri (127.0.0.1 / localhost) dengan data dummy. Jangan pernah
# mengarahkan tool ini ke situs live, dan jangan pernah memakai tool apa pun
# di sini dengan kredensial asli. Script ini TIDAK menginstal tool yang
# menelepon ke server dengan kredensial asli.
#
# Perilaku:
#   - Deteksi environment: proot Ubuntu (utama), Termux (Android),
#     Debian/Ubuntu/Kali/VM lain (fallback). Di dalam proot Ubuntu,
#     /etc/os-release = Ubuntu dan $PREFIX tidak ada, jadi terdeteksi
#     sebagai "debian" (apt) — itu yang benar.
#   - IDEMPOTENT: tool yang sudah ada dilewati dan dicetak "<tool> ... OK!".
#   - Bila satu tool gagal diinstal, dicatat sebagai failed lalu lanjut ke
#     tool berikutnya (script tidak berhenti di tengah).
#   - Ringkasan akhir: installed / skipped / failed + daftarnya.
#
# Pemakaian:
#   ./scripts/install-tools.sh                 # instal semua yang belum ada
#   ./scripts/install-tools.sh --check         # hanya laporkan status, tanpa instal
#   ./scripts/install-tools.sh --dry-run       # tampilkan rencana, tanpa instal
#   ./scripts/install-tools.sh --dry-run --tools ffuf,nmap
#   ./scripts/install-tools.sh --help
#
# Daftar tool dicerminkan dari data/tools.json — bila menambah tool, update
# KEDUA file. Beberapa metode instal di bawah ini masih PERKIRAAN (belum
# dites di proot Ubuntu/Termux); lihat scripts/README.md.
#
# CATATAN PASSWORD (LAB-ONLY): hashcat, john, dan hydra HANYA dipakai
# melawan lab WordPress sendiri (hash user dummy di wp_users, dan
# wp-login.php di 127.0.0.1). Jangan pernah mengarahkan ketiganya ke
# situs live atau memakai hash/kredensial asli. Di HP/VM tanpa GPU,
# hashcat jalan CPU-only (lambat) — pakai wordlist kecil.
#
# CATATAN HACKERONE-ONLY: gau dan waybackurls butuh target internet live
# (Wayback Machine / Common Crawl / OTX) — keduanya TIDAK dipakai untuk
# audit lab Patchstack, hanya untuk mode HackerOne. Script tetap
# menginstal keduanya supaya tersedia, tapi wp-audit tidak memanggilnya
# di Stage 3 lab.
#
# CATATAN KALI-ONLY YANG DILEWATI: tidak ada tool di daftar ini yang
# dilewati total — semuanya punya jalur instal di luar repo Kali
# (apt/pkg, go install, pip, binary release GitHub, atau git clone).
# Yang TIDAK diinstal script ini: exploitdb (dibutuhkan cmsmap untuk
# lookup CVE lengkap — paket apt `exploitdb` hanya praktis di Kali;
# cmsmap tetap jalan tanpanya, lihat scripts/README.md).
#
# Keluar: 0 bila semua tool yang diminta sudah ada/terinstal; 1 bila ada
# yang gagal (atau, pada --check, bila ada yang belum ada).

set -u
# Sengaja TIDAK pakai `set -e`: kegagalan satu tool tidak boleh menghentikan
# instalasi tool berikutnya.

# ---------------------------------------------------------------------------
# Daftar tool (urutan = urutan instal; dikelompokkan per tujuan).
# Isinya harus sama dengan data/tools.json (36 tool) — urutannya boleh
# beda, karena tools.json mempertahankan urutan entri lama + append.
#   dasar ......... curl jq python3 go git unzip
#   discovery ..... ffuf gobuster dirsearch arjun hakrawler katana httpx
#                   gau waybackurls
#   scanner ....... wpscan nuclei nikto nmap whatweb wafw00f cmsmap
#   injection ..... sqlmap commix xsstrike dalfox
#   secrets ....... trufflehog gitleaks
#   password ...... hashcat john hydra  (LAB-ONLY — lihat catatan di bawah)
#   static ........ semgrep phpstan psalm
#   wordlist ...... seclists
#   wp ............ wp-cli
# `go` sengaja diletakkan di awal: banyak tool discovery/injection hanya
# tersedia via `go install`, jadi go harus sudah ada sebelum mereka.
ALL_TOOLS="curl jq python3 go git unzip ffuf gobuster dirsearch arjun hakrawler katana httpx gau waybackurls wpscan nuclei nikto nmap whatweb wafw00f cmsmap sqlmap commix xsstrike dalfox trufflehog gitleaks hashcat john hydra semgrep phpstan psalm seclists wp-cli"

# ---------------------------------------------------------------------------
# Direktori tujuan binary & clone — beda Termux vs sistem biasa.
BIN_DIR="/usr/local/bin"
TOOLS_DIR="$HOME/.local/share/wp-audit-tools"
if [ -n "${PREFIX:-}" ] && [ -d "$PREFIX/bin" ]; then
    BIN_DIR="$PREFIX/bin"          # Termux: $PREFIX/bin
fi
# TOOLS_DIR sengaja TIDAK dibuat di sini: direktori baru dibuat hanya saat
# instal nyata (mode install), supaya --check/--dry-run tanpa efek samping.

# pip --user memasang binary ke ~/.local/bin — masukkan ke PATH supaya
# deteksi idempotency (tool_ada) menemukan tool pip seperti arjun/semgrep
# dan console script seperti cmsmap.
export PATH="$HOME/.local/bin:$PATH"

# ---------------------------------------------------------------------------
# State & mode
# ---------------------------------------------------------------------------
MODE="install"        # install | check | dry-run
ONLY_TOOLS=""         # daftar dipisah koma dari --tools
ENV="unknown"         # termux | debian | unknown
APT_UPDATED=0

INSTALLED=""          # nama tool, dipisah spasi
SKIPPED=""
FAILED=""
N_INSTALLED=0
N_SKIPPED=0
N_FAILED=0

# ---------------------------------------------------------------------------
# Utilitas kecil
# ---------------------------------------------------------------------------
log() { printf '%s\n' "$*"; }

# ada <cmd> — cek apakah sebuah perintah tersedia di PATH.
ada() { command -v "$1" >/dev/null 2>&1; }

# jalan <deskripsi> <perintah...> — jalankan perintah, atau hanya cetak bila dry-run.
# Return 0 bila sukses (atau dry-run), 1 bila gagal.
jalan() {
    local deskripsi="$1"; shift
    if [ "$MODE" = "dry-run" ]; then
        log "  [DRY-RUN] $*"
        return 0
    fi
    log "  $deskripsi..."
    if "$@"; then
        return 0
    else
        log "  GAGAL: $deskripsi"
        return 1
    fi
}

# catat_hasil <tool> <status> — status: installed | skipped | failed.
catat_hasil() {
    case "$2" in
        installed) INSTALLED="$INSTALLED $1"; N_INSTALLED=$((N_INSTALLED + 1)) ;;
        skipped)   SKIPPED="$SKIPPED $1";     N_SKIPPED=$((N_SKIPPED + 1)) ;;
        failed)    FAILED="$FAILED $1";       N_FAILED=$((N_FAILED + 1)) ;;
    esac
}

# ---------------------------------------------------------------------------
# Deteksi environment
# ---------------------------------------------------------------------------
deteksi_env() {
    # Termux di Android: `uname -o` = Android, atau $PREFIX mengandung com.termux.
    if [ "$(uname -o 2>/dev/null)" = "Android" ] || [[ "${PREFIX:-}" == *com.termux* ]]; then
        ENV="termux"
        return
    fi
    # Kali / Debian / Ubuntu / turunan Debian: baca /etc/os-release.
    if [ -f /etc/os-release ]; then
        # shellcheck disable=SC1091
        . /etc/os-release
        case "${ID:-} ${ID_LIKE:-}" in
            *debian*|*kali*|*ubuntu*) ENV="debian" ;;
        esac
    fi
    log "Environment terdeteksi: $ENV"
    if [ "$ENV" = "termux" ]; then
        log "  Termux (Android) — memakai pkg, gem, go, dan binary release."
    elif [ "$ENV" = "debian" ]; then
        log "  Debian/Ubuntu/Kali — memakai apt, gem, go, pip, dan binary release."
    else
        log "  Environment tidak dikenali — hanya metode generik (go/pip/git/binary) yang dicoba."
    fi
}

# ---------------------------------------------------------------------------
# Helper instalasi per metode
# ---------------------------------------------------------------------------

# apt_update_sekali — jalankan `apt-get update` sekali saja per run.
apt_update_sekali() {
    [ "$APT_UPDATED" = 1 ] && return 0
    if [ "$MODE" = "dry-run" ]; then
        log "  [DRY-RUN] apt-get update"
        APT_UPDATED=1
        return 0
    fi
    log "  apt-get update..."
    if [ "$(id -u)" = 0 ]; then
        apt-get update -qq && APT_UPDATED=1
    elif ada sudo; then
        sudo apt-get update -qq && APT_UPDATED=1
    else
        log "  GAGAL: butuh root/sudo untuk apt-get update."
        return 1
    fi
}

# apt_install <paket...> — instal paket apt (debian) atau pkg (termux).
paket_install() {
    if [ "$ENV" = "termux" ]; then
        jalan "pkg install -y $*" pkg install -y "$@"
    elif [ "$ENV" = "debian" ]; then
        apt_update_sekali || return 1
        if [ "$(id -u)" = 0 ]; then
            jalan "apt-get install -y $*" apt-get install -y "$@"
        elif ada sudo; then
            jalan "sudo apt-get install -y $*" sudo apt-get install -y "$@"
        else
            log "  GAGAL: butuh root/sudo untuk apt-get install."
            return 1
        fi
    else
        log "  GAGAL: tidak ada package manager yang dikenal untuk paket: $*"
        return 1
    fi
}

# go_install <import-path> — `go install` bila go tersedia.
go_install() {
    if ! ada go; then
        if [ "$MODE" = "dry-run" ]; then
            # Di dry-run ini bukan kegagalan: tunjukkan rencana, lalu biarkan
            # pemanggil lanjut ke fallback (binary release).
            log "  [DRY-RUN] go install $1 (go belum ada — fallback ke binary release)"
        else
            log "  GAGAL: go tidak tersedia, tidak bisa go install $1"
        fi
        return 1
    fi
    jalan "go install $1" env GOBIN="$BIN_DIR" go install "$1"
}

# gem_install <gem> — butuh ruby dulu (diinstal via paket bila belum ada).
gem_install() {
    if ! ada ruby || ! ada gem; then
        log "  ruby belum ada, instal dulu..."
        paket_install ruby ruby-dev build-essential || return 1
    fi
    jalan "gem install $1" gem install "$1"
}

# pip_install <paket> — pip user install (tanpa sudo, tanpa venv).
# --break-system-packages dibutuhkan di Debian 12+ / Ubuntu 24.04+ (PEP 668:
# pip menolak instal ke sistem tanpa flag ini); di Termux flag ini diterima
# dan tidak berpengaruh buruk.
pip_install() {
    ada python3 || { log "  GAGAL: python3 tidak tersedia untuk pip install $1"; return 1; }
    jalan "pip install --user $1" python3 -m pip install --user --break-system-packages "$1"
}

# arsitektur CPU -> amd64 / arm64 (untuk binary release GitHub).
arsitektur() {
    case "$(uname -m)" in
        x86_64|amd64) echo "amd64" ;;
        aarch64|arm64) echo "arm64" ;;
        *) echo "amd64" ;;   # fallback; rilis arm32 jarang tersedia
    esac
}

# github_binary <repo> <pola-asset> <nama-binary-di-dalam-arsip>
# Unduh rilis terbaru dari GitHub (tanpa token), ekstrak binary ke $BIN_DIR.
# Pola asset memakai placeholder {arch} yang diganti amd64/arm64.
github_binary() {
    local repo="$1" pola="$2" bin="$3"
    local arch asset_url tmpdir
    arch="$(arsitektur)"
    pola="${pola//\{arch\}/$arch}"
    ada curl || { log "  GAGAL: curl tidak tersedia untuk unduh binary $bin"; return 1; }
    if [ "$MODE" = "dry-run" ]; then
        log "  [DRY-RUN] unduh rilis terbaru $repo (asset: $pola) -> $BIN_DIR/$bin"
        return 0
    fi
    # Cari URL asset dari API GitHub tanpa jq (grep pola .browser_download_url).
    asset_url="$(curl -fsSL "https://api.github.com/repos/$repo/releases/latest" \
        | grep -o '"browser_download_url": *"[^"]*'"$pola"'[^"]*' \
        | head -n 1 | sed 's/.*"browser_download_url": *"//; s/"$//')"
    if [ -z "$asset_url" ]; then
        log "  GAGAL: tidak menemukan asset '$pola' pada rilis terbaru $repo"
        return 1
    fi
    tmpdir="$(mktemp -d)"
    log "  unduh $asset_url ..."
    if ! curl -fsSL -o "$tmpdir/asset" "$asset_url"; then
        log "  GAGAL: unduh $asset_url"
        rm -rf "$tmpdir"; return 1
    fi
    case "$asset_url" in
        *.tar.gz) tar -xzf "$tmpdir/asset" -C "$tmpdir" ;;
        *.zip)    ada unzip || { log "  GAGAL: unzip tidak tersedia"; rm -rf "$tmpdir"; return 1; }
                  unzip -q -o "$tmpdir/asset" -d "$tmpdir" ;;
        *)        cp "$tmpdir/asset" "$tmpdir/$bin" ;;
    esac
    if [ ! -f "$tmpdir/$bin" ]; then
        # Binary kadang ada di subdirektori arsip — cari satu level.
        local found
        found="$(find "$tmpdir" -type f -name "$bin" | head -n 1)"
        [ -n "$found" ] && cp "$found" "$tmpdir/$bin"
    fi
    if [ -f "$tmpdir/$bin" ]; then
        chmod +x "$tmpdir/$bin"
        cp "$tmpdir/$bin" "$BIN_DIR/$bin" && rm -rf "$tmpdir" && return 0
    fi
    log "  GAGAL: binary '$bin' tidak ditemukan di dalam arsip $repo"
    rm -rf "$tmpdir"; return 1
}

# git_clone_tool <url> <dir-tujuan> <wrapper: nama-binary|kosong>
# Clone repo tool ke $TOOLS_DIR; bila wrapper diberi, buat script peluncur di $BIN_DIR.
git_clone_tool() {
    local url="$1" dir="$2" wrapper="$3"
    local dest="$TOOLS_DIR/$dir"
    if [ -d "$dest/.git" ]; then
        log "  repo sudah ada di $dest, tarik update..."
        jalan "git pull di $dest" git -C "$dest" pull --ff-only
        return $?
    fi
    jalan "git clone $url -> $dest" git clone --depth 1 "$url" "$dest" || return 1
    if [ -n "$wrapper" ]; then
        # Wrapper kecil supaya tool bisa dipanggil langsung dari PATH.
        if [ "$MODE" = "dry-run" ]; then
            log "  [DRY-RUN] buat wrapper $BIN_DIR/$(basename "$wrapper" .py) -> $dest"
            return 0
        fi
        printf '#!/usr/bin/env bash\nexec python3 "%s" "$@"\n' "$dest/$wrapper" > "$BIN_DIR/$(basename "$wrapper" .py)"
        chmod +x "$BIN_DIR/$(basename "$wrapper" .py)"
    fi
    return 0
}

# pip_requirements <dir-di-TOOLS_DIR> — instal requirements.txt sebuah repo
# tool yang sudah di-clone (mis. XSStrike).
pip_requirements() {
    local dir="$1"
    ada python3 || { log "  GAGAL: python3 tidak tersedia untuk pip install -r $dir/requirements.txt"; return 1; }
    # Di dry-run repo belum benar-benar di-clone, jadi cek file dilewati
    # (rencana tetap ditampilkan); di instal nyata file harus ada.
    if [ "$MODE" != "dry-run" ] && [ ! -f "$TOOLS_DIR/$dir/requirements.txt" ]; then
        log "  (tidak ada requirements.txt di $dir — dilewati)"; return 0
    fi
    jalan "pip install -r $dir/requirements.txt" python3 -m pip install --user --break-system-packages -r "$TOOLS_DIR/$dir/requirements.txt"
}

# git_clone_pip_install <url> <dir-tujuan> — clone repo lalu `pip install .`
# dari dalam repo, supaya console script-nya (mis. `cmsmap`) tersedia di
# PATH. Dipakai tool yang tidak ada di PyPI/apt (cmsmap).
git_clone_pip_install() {
    local url="$1" dir="$2"
    git_clone_tool "$url" "$dir" "" || return 1
    if [ "$MODE" = "dry-run" ]; then
        log "  [DRY-RUN] pip install --user $TOOLS_DIR/$dir (pasang console script)"
        return 0
    fi
    jalan "pip install --user . ($dir)" python3 -m pip install --user --break-system-packages "$TOOLS_DIR/$dir"
}

# pastikan_php — php runtime wajib untuk phpstan/psalm (keduanya .phar).
pastikan_php() {
    ada php && return 0
    log "  php belum ada, instal dulu (dibutuhkan phpstan/psalm)..."
    if [ "$ENV" = "termux" ]; then
        paket_install php
    elif [ "$ENV" = "debian" ]; then
        paket_install php-cli
    else
        log "  GAGAL: php tidak tersedia dan tidak bisa diinstal di env ini"
        return 1
    fi
}

# phar_install <repo> <nama-phar> <nama-binary>
# Unduh .phar dari rilis terbaru GitHub (asset harus bernama persis
# <nama-phar> — pola di-jangkar ke akhir URL supaya `phpstan.phar` tidak
# tertukar dengan `phpstan.phar.asc`) lalu letakkan di $BIN_DIR.
# Phar phpstan/psalm punya shebang php jadi bisa dieksekusi langsung,
# tapi php runtime tetap wajib (lihat pastikan_php).
phar_install() {
    local repo="$1" phar="$2" bin="$3"
    local asset_url tmpphar
    ada curl || { log "  GAGAL: curl tidak tersedia untuk unduh $bin"; return 1; }
    if [ "$MODE" = "dry-run" ]; then
        log "  [DRY-RUN] unduh rilis terbaru $repo (asset: $phar) -> $BIN_DIR/$bin"
        return 0
    fi
    asset_url="$(curl -fsSL "https://api.github.com/repos/$repo/releases/latest" \
        | grep -o '"browser_download_url": *"[^"]*/'"$phar"'"' \
        | head -n 1 | sed 's/.*"browser_download_url": *"//; s/"$//')"
    if [ -z "$asset_url" ]; then
        log "  GAGAL: tidak menemukan asset '$phar' pada rilis terbaru $repo"
        return 1
    fi
    tmpphar="$(mktemp)"
    log "  unduh $asset_url ..."
    if curl -fsSL -o "$tmpphar" "$asset_url"; then
        chmod +x "$tmpphar"
        cp "$tmpphar" "$BIN_DIR/$bin" && rm -f "$tmpphar" && return 0
        log "  GAGAL: tidak bisa menulis $BIN_DIR/$bin (butuh root/sudo?)"
        rm -f "$tmpphar"; return 1
    fi
    log "  GAGAL: unduh $asset_url"
    rm -f "$tmpphar"; return 1
}

# go_install_only <import-path> — tool yang HANYA tersedia via `go install`
# (tanpa binary release: hakrawler, gau, waybackurls). Di dry-run tampilkan
# rencana (bukan gagal) walau go belum ada; di instal nyata gagal bila go
# tidak ada — pesan gagalnya menyebut go sebagai prasyarat.
go_install_only() {
    if [ "$MODE" = "dry-run" ] && ! ada go; then
        log "  [DRY-RUN] go install $1 (go belum ada — instal go dulu)"
        return 0
    fi
    go_install "$1"
}

# ---------------------------------------------------------------------------
# Cek keberadaan tool (dipakai --check dan idempotency)
# ---------------------------------------------------------------------------
# tool_ada <nama> — 0 bila tool sudah terinstal.
tool_ada() {
    case "$1" in
        seclists)
            # seclists bukan binary: ada bila direktori wordlist ditemukan.
            [ -d "$HOME/seclists/Discovery/Web-Content" ] || [ -d /usr/share/seclists/Discovery/Web-Content ]
            ;;
        nuclei)
            ada nuclei
            ;;
        *) ada "$1" ;;
    esac
}

# tool_versi <nama> — cetak versi singkat (baris pertama) bila bisa, kalau tidak "-".
tool_versi() {
    local out
    case "$1" in
        ffuf)      out="$(ffuf -V 2>&1 | head -n 1)" ;;
        sqlmap)    out="$(sqlmap --version 2>&1 | head -n 1)" ;;
        wpscan)    out="$(wpscan --version 2>&1 | head -n 1)" ;;
        nuclei)    out="$(nuclei -version 2>&1 | head -n 1)" ;;
        nikto)     out="$(nikto -Version 2>&1 | head -n 1)" ;;
        dirsearch) out="$(dirsearch --version 2>&1 | head -n 1)" ;;
        nmap)      out="$(nmap --version 2>&1 | head -n 1 | cut -d' ' -f1-3)" ;;
        whatweb)   out="$(whatweb --version 2>&1 | head -n 1)" ;;
        wafw00f)   out="$(wafw00f --version 2>&1 | head -n 1)" ;;
        gobuster)  out="$(gobuster version 2>&1 | head -n 1)" ;;
        curl)      out="$(curl --version 2>&1 | head -n 1 | cut -d' ' -f1-2)" ;;
        jq)        out="$(jq --version 2>&1 | head -n 1)" ;;
        python3)   out="$(python3 --version 2>&1 | head -n 1)" ;;
        git)       out="$(git --version 2>&1 | head -n 1)" ;;
        unzip)     out="$(unzip -v 2>&1 | head -n 1 | cut -d' ' -f1-2)" ;;
        seclists)  out="$(ls "$HOME/seclists/Discovery/Web-Content" 2>/dev/null | head -n 1 || ls /usr/share/seclists/Discovery/Web-Content 2>/dev/null | head -n 1)"; [ -n "$out" ] && out="wordlist tersedia (contoh: $out)" ;;
        wp-cli)    out="$(wp --version 2>&1 | head -n 1)" ;;
        go)        out="$(go version 2>&1 | head -n 1)" ;;
        arjun)     out="$(arjun --version 2>&1 | head -n 1)" ;;
        hakrawler) out="$(hakrawler -h 2>&1 | head -n 1)" ;;
        katana)    out="$(katana -version 2>&1 | head -n 1)" ;;
        httpx)     out="$(httpx -version 2>&1 | head -n 1)" ;;
        gau)       out="$(gau --version 2>&1 | head -n 1)" ;;
        waybackurls) out="$(waybackurls -h 2>&1 | head -n 1)" ;;
        cmsmap)    out="$(cmsmap -h 2>&1 | head -n 1)" ;;
        commix)    out="$(commix --version 2>&1 | head -n 1)" ;;
        xsstrike)  out="$(xsstrike --version 2>&1 | head -n 1)" ;;
        dalfox)    out="$(dalfox version 2>&1 | head -n 1)" ;;
        trufflehog) out="$(trufflehog --version 2>&1 | head -n 1)" ;;
        gitleaks)  out="$(gitleaks version 2>&1 | head -n 1)" ;;
        hashcat)   out="$(hashcat --version 2>&1 | head -n 1)" ;;
        john)      out="$(john --help 2>&1 | head -n 1)" ;;
        hydra)     out="$(hydra -h 2>&1 | head -n 1)" ;;
        semgrep)   out="$(semgrep --version 2>&1 | head -n 1)" ;;
        phpstan)   out="$(phpstan --version 2>&1 | head -n 1)" ;;
        psalm)     out="$(psalm --version 2>&1 | head -n 1)" ;;
        *)         out="" ;;
    esac
    printf '%s' "${out:-versi tidak diketahui}"
}

# ---------------------------------------------------------------------------
# Instalasi per tool
# ---------------------------------------------------------------------------
# instal_tool <nama> — 0 sukses, 1 gagal. Di dry-run selalu 0 (rencana saja).
instal_tool() {
    local t="$1"
    log "== $t =="
    case "$t" in
        ffuf)
            if [ "$ENV" = "termux" ]; then paket_install ffuf;
            else go_install github.com/ffuf/ffuf/v2@latest \
                 || github_binary ffuf/ffuf 'ffuf_[0-9.]*_linux_{arch}.tar.gz' ffuf; fi ;;
        sqlmap)
            if [ "$ENV" = "termux" ]; then paket_install sqlmap;
            elif [ "$ENV" = "debian" ]; then paket_install sqlmap;
            else git_clone_tool https://github.com/sqlmapproject/sqlmap.git sqlmap sqlmap.py; fi ;;
        wpscan)
            if [ "$ENV" = "debian" ]; then paket_install wpscan || gem_install wpscan;
            else gem_install wpscan; fi ;;
        nuclei)
            if [ "$ENV" = "termux" ]; then paket_install nuclei;
            else github_binary projectdiscovery/nuclei 'nuclei_[0-9.]*_linux_{arch}.zip' nuclei; fi
            # Template nuclei selalu diupdate sesudah binary ada (best effort).
            if ada nuclei && [ "$MODE" != "dry-run" ]; then
                log "  update template nuclei..."
                nuclei -update-templates >/dev/null 2>&1 || log "  (update template nuclei gagal — bisa dijalankan manual: nuclei -update-templates)"
            elif [ "$MODE" = "dry-run" ]; then
                log "  [DRY-RUN] nuclei -update-templates"
            fi ;;
        nikto)
            if [ "$ENV" = "debian" ]; then paket_install nikto;
            elif [ "$ENV" = "termux" ]; then paket_install nikto;
            else git_clone_tool https://github.com/sullo/nikto.git nikto program/nikto.pl; fi ;;
        dirsearch)
            if [ "$ENV" = "termux" ]; then paket_install dirsearch;
            elif [ "$ENV" = "debian" ]; then pip_install dirsearch;
            else git_clone_tool https://github.com/maurosoria/dirsearch.git dirsearch dirsearch.py; fi ;;
        nmap)
            paket_install nmap ;;
        whatweb)
            if [ "$ENV" = "debian" ]; then paket_install whatweb;
            else git_clone_tool https://github.com/urbanadventurer/WhatWeb.git WhatWeb whatweb; fi ;;
        wafw00f)
            if [ "$ENV" = "termux" ]; then paket_install wafw00f;
            elif [ "$ENV" = "debian" ]; then paket_install wafw00f || pip_install wafw00f;
            else pip_install wafw00f; fi ;;
        gobuster)
            if [ "$ENV" = "termux" ]; then paket_install gobuster;
            else go_install github.com/OJ/gobuster/v3@latest \
                 || github_binary OJ/gobuster 'gobuster_Linux_{arch}.tar.gz' gobuster; fi ;;
        curl)     paket_install curl ;;
        jq)       paket_install jq ;;
        python3)
            if [ "$ENV" = "termux" ]; then paket_install python;
            else paket_install python3; fi ;;
        git)      paket_install git ;;
        unzip)    paket_install unzip ;;
        seclists)
            if [ "$ENV" = "termux" ]; then
                git_clone_tool https://github.com/danielmiessler/SecLists.git seclists ""
            elif [ "$ENV" = "debian" ]; then
                paket_install seclists \
                || git_clone_tool https://github.com/danielmiessler/SecLists.git seclists ""
            else
                git_clone_tool https://github.com/danielmiessler/SecLists.git seclists ""
            fi ;;
        wp-cli)
            # Unduh wp-cli.phar resmi lalu letakkan di $BIN_DIR sebagai `wp`.
            if [ "$MODE" = "dry-run" ]; then
                log "  [DRY-RUN] unduh wp-cli.phar -> $BIN_DIR/wp"
            else
                ada curl || { log "  GAGAL: curl tidak tersedia untuk unduh wp-cli"; return 1; }
                local tmpwp
                tmpwp="$(mktemp)"
                if curl -fsSL -o "$tmpwp" https://raw.githubusercontent.com/wp-cli/builds/gh-pages/phar/wp-cli.phar; then
                    chmod +x "$tmpwp"
                    if [ -w "$BIN_DIR" ]; then
                        mv "$tmpwp" "$BIN_DIR/wp"
                    elif ada sudo; then
                        sudo mv "$tmpwp" "$BIN_DIR/wp"
                    else
                        log "  GAGAL: $BIN_DIR tidak bisa ditulis dan sudo tidak tersedia."
                        rm -f "$tmpwp"; return 1
                    fi
                else
                    log "  GAGAL: unduh wp-cli.phar"
                    rm -f "$tmpwp"; return 1
                fi
            fi ;;
        # --- Dasar (go wajib untuk semua tool Go di bawah) ----------------
        go)
            if [ "$ENV" = "termux" ]; then paket_install golang;
            elif [ "$ENV" = "debian" ]; then paket_install golang-go;
            else log "  GAGAL: go tidak bisa diinstal di env ini (butuh apt/pkg)"; return 1; fi ;;
        # --- Discovery / fuzzing ------------------------------------------
        arjun)
            pip_install arjun ;;
        hakrawler)
            go_install_only github.com/hakluke/hakrawler@latest ;;
        katana)
            go_install github.com/projectdiscovery/katana/cmd/katana@latest \
            || github_binary projectdiscovery/katana 'katana_[0-9.]*_linux_{arch}.zip' katana ;;
        httpx)
            go_install github.com/projectdiscovery/httpx/cmd/httpx@latest \
            || github_binary projectdiscovery/httpx 'httpx_[0-9.]*_linux_{arch}.zip' httpx ;;
        gau)
            # HackerOne-mode only (butuh Wayback/Common Crawl live) — tetap
            # diinstal supaya tersedia, tapi tidak dipakai di lab Patchstack.
            log "  CATATAN: gau HackerOne-mode only (butuh internet live) — bukan untuk lab Patchstack."
            go_install_only github.com/lc/gau/v2/cmd/gau@latest ;;
        waybackurls)
            # HackerOne-mode only (butuh Wayback Machine live).
            log "  CATATAN: waybackurls HackerOne-mode only (butuh internet live) — bukan untuk lab Patchstack."
            go_install_only github.com/tomnomnom/waybackurls@latest ;;
        # --- Scanner --------------------------------------------------------
        cmsmap)
            # Tidak ada di PyPI/apt — clone + pip install . (pasang `cmsmap`).
            # Lookup CVE lengkap butuh exploitdb (apt, praktisnya Kali-only);
            # tanpa exploitdb cmsmap tetap jalan, hanya tanpa lookup CVE.
            git_clone_pip_install https://github.com/Dionach/CMSmap.git CMSmap ;;
        # --- Injection ------------------------------------------------------
        commix)
            git_clone_tool https://github.com/commixproject/commix.git commix commix.py ;;
        xsstrike)
            git_clone_tool https://github.com/s0md3v/XSStrike.git XSStrike xsstrike.py \
            && pip_requirements XSStrike ;;
        dalfox)
            go_install github.com/hahwul/dalfox/v2@latest \
            || github_binary hahwul/dalfox 'dalfox_[0-9.]*_linux_{arch}.tar.gz' dalfox ;;
        # --- Secrets (pindai kode plugin, lokal) ----------------------------
        trufflehog)
            github_binary trufflesecurity/trufflehog 'trufflehog_[0-9.]*_linux_{arch}.tar.gz' trufflehog ;;
        gitleaks)
            github_binary gitleaks/gitleaks 'gitleaks_[0-9.]*_linux_{arch}.tar.gz' gitleaks ;;
        # --- Password (LAB-ONLY: hash & login lab sendiri saja) -------------
        hashcat)
            log "  CATATAN: hashcat LAB-ONLY (hash user dummy lab sendiri); tanpa GPU = CPU-only, lambat."
            paket_install hashcat ;;
        john)
            log "  CATATAN: john LAB-ONLY (hash user dummy lab sendiri)."
            paket_install john ;;
        hydra)
            log "  CATATAN: hydra LAB-ONLY (hanya wp-login.php lab lokal 127.0.0.1) — jangan ke situs live."
            paket_install hydra ;;
        # --- Static ---------------------------------------------------------
        semgrep)
            log "  CATATAN: semgrep via pip (berat); di Termux wheel manylinux bisa gagal — bila gagal, pakai proot Ubuntu."
            pip_install semgrep ;;
        phpstan)
            pastikan_php || return 1
            phar_install phpstan/phpstan phpstan.phar phpstan ;;
        psalm)
            pastikan_php || return 1
            phar_install vimeo/psalm psalm.phar psalm ;;
        *) log "  GAGAL: tool tidak dikenal: $t"; return 1 ;;
    esac
}

# ---------------------------------------------------------------------------
# Mode --check: hanya laporkan status, tanpa instal apa pun.
# ---------------------------------------------------------------------------
mode_check() {
    local t n_ada=0 n_tidak=0
    log "Status tool wp-audit (environment: $ENV):"
    for t in $ALL_TOOLS; do
        if tool_ada "$t"; then
            log "  $t ... ADA ($(tool_versi "$t"))"
            n_ada=$((n_ada + 1))
        else
            log "  $t ... TIDAK ADA"
            n_tidak=$((n_tidak + 1))
        fi
    done
    log "Ringkasan: $n_ada ada, $n_tidak belum ada."
    [ "$n_tidak" = 0 ]
}

# ---------------------------------------------------------------------------
# Bantuan
# ---------------------------------------------------------------------------
tampil_help() {
    cat <<'EOF'
install-tools.sh — instal tool pendukung WP bounty hunting (lab-only)

Pemakaian:
  install-tools.sh                 Instal semua tool yang belum ada
  install-tools.sh --check         Hanya laporkan status tiap tool (tanpa instal)
  install-tools.sh --dry-run       Tampilkan rencana instal (tanpa instal)
  install-tools.sh --tools a,b,c   Hanya instal tool yang disebut (pisah koma)
  install-tools.sh --help          Tampilkan bantuan ini

Flag bisa digabung, mis. --dry-run --tools ffuf,nmap.

CATATAN LAB-ONLY: tool di sini hanya untuk lab WordPress lokal milik sendiri
(127.0.0.1). Jangan arahkan ke situs live dan jangan pakai kredensial asli.
Khusus hashcat/john/hydra: hanya hash & login lab sendiri (user dummy).
gau & waybackurls HackerOne-mode only (butuh internet live) — bukan untuk
lab Patchstack.
EOF
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
main() {
    local t daftar=""
    # Parse argumen.
    while [ $# -gt 0 ]; do
        case "$1" in
            --check)   MODE="check" ;;
            --dry-run) MODE="dry-run" ;;
            --tools)
                shift
                [ $# -gt 0 ] || { log "ERROR: --tools butuh daftar, contoh: --tools ffuf,nmap"; exit 2; }
                ONLY_TOOLS="$1" ;;
            --tools=*) ONLY_TOOLS="${1#--tools=}" ;;
            --help|-h) tampil_help; exit 0 ;;
            *) log "ERROR: argumen tidak dikenal: $1 (lihat --help)"; exit 2 ;;
        esac
        shift
    done

    deteksi_env

    # Susun daftar tool yang diproses.
    if [ -n "$ONLY_TOOLS" ]; then
        daftar="$(printf '%s' "$ONLY_TOOLS" | tr ',' ' ')"
        # Validasi nama tool.
        for t in $daftar; do
            case " $ALL_TOOLS " in
                *" $t "*) ;;
                *) log "ERROR: tool tidak dikenal: $t"; log "Tool yang tersedia: $ALL_TOOLS"; exit 2 ;;
            esac
        done
    else
        daftar="$ALL_TOOLS"
    fi

    # Mode --check: selesai di sini (tanpa instal).
    if [ "$MODE" = "check" ]; then
        mode_check
        exit $?
    fi

    if [ "$MODE" = "dry-run" ]; then
        log "DRY-RUN — rencana instal (tidak ada yang diinstal):"
    else
        mkdir -p "$TOOLS_DIR" 2>/dev/null || true
    fi
    log "Binary tujuan: $BIN_DIR | Repo clone: $TOOLS_DIR"
    log ""

    # Proses tiap tool: lewati bila sudah ada, instal bila belum.
    for t in $daftar; do
        if tool_ada "$t"; then
            log "$t ... OK!"
            catat_hasil "$t" skipped
            continue
        fi
        if instal_tool "$t"; then
            # Verifikasi ulang: binary benar-benar ada sesudah instal.
            if [ "$MODE" = "dry-run" ]; then
                log "$t ... (akan diinstal)"
                catat_hasil "$t" installed
            elif tool_ada "$t"; then
                log "$t ... OK!"
                catat_hasil "$t" installed
            else
                log "$t ... GAGAL (instal jalan tapi tool tetap tidak ditemukan)"
                catat_hasil "$t" failed
            fi
        else
            log "$t ... GAGAL"
            catat_hasil "$t" failed
        fi
        log ""
    done

    # Ringkasan akhir.
    log "================ RINGKASAN ================"
    log "Terinstal : $N_INSTALLED${INSTALLED:+  ->$INSTALLED}"
    log "Sudah ada : $N_SKIPPED${SKIPPED:+  ->$SKIPPED}"
    log "Gagal     : $N_FAILED${FAILED:+  ->$FAILED}"
    if [ "$MODE" = "dry-run" ]; then
        log "(dry-run: tidak ada yang benar-benar diinstal)"
    fi
    log "CATATAN LAB-ONLY: hashcat/john/hydra hanya untuk hash & login lab WordPress sendiri (127.0.0.1, user dummy) — jangan pernah ke situs live atau pakai kredensial asli."
    log "CATATAN HACKERONE-ONLY: gau & waybackurls butuh internet live (Wayback/Common Crawl) — bukan untuk lab Patchstack."
    if [ "$N_FAILED" -gt 0 ]; then
        log "Ada tool yang gagal — cek pesan GAGAL di atas, lalu jalankan ulang hanya tool itu: --tools <nama>"
        exit 1
    fi
    exit 0
}

main "$@"
