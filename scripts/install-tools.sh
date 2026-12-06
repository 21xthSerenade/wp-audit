#!/usr/bin/env bash
# install-tools.sh — install supporting tools for Kali-Linux-style WP bounty hunting
# for wp-audit. Bash + standard utilities only.
#
# MAIN RUNTIME: Linux (Debian family, incl. Kali/Ubuntu); also usable inside
# a proot Linux container or the Android terminal app.
# This script's main target is Debian-family apt. The Android terminal app and
# Debian/Ubuntu VMs remain supported as fallbacks (auto-detected below).
#
# IMPORTANT — NO KALI REPO: this script NEVER adds the Kali repo
# to Ubuntu — the Kali repo breaks Ubuntu dependencies. Tools not present
# in the Ubuntu repos (e.g. wpscan) are installed via other paths already
# in the script (gem / binary release / go install / git clone), NOT via the Kali
# repo. Tools that only exist in Kali and have no other install path
# will be recorded as FAILED with a clear reason in the final summary.
#
# IMPORTANT — LAB-ONLY: every tool here is only used against your own local WordPress lab
# (127.0.0.1 / localhost) with dummy data. Never point
# these tools at live sites, and never use any tool
# here with real credentials. This script does NOT install any tool that
# phones home to a server with real credentials.
#
# Behavior:
#   - Environment detection: proot Linux container (main), Android terminal app,
#     other Debian/Ubuntu/Kali/VMs (fallback). Inside a proot container,
#     /etc/os-release names the distro and $PREFIX is absent, so it is detected
#     as "debian" (apt) — which is correct.
#   - IDEMPOTENT: tools already present are skipped and printed as "<tool> ... OK!".
#   - If one tool fails to install, it is recorded as failed and the script moves on to
#     the next tool (the script does not stop halfway).
#   - Final summary: installed / skipped / failed + the lists.
#
# Usage:
#   ./scripts/install-tools.sh                 # install everything not yet present
#   ./scripts/install-tools.sh --check         # only report status, without installing
#   ./scripts/install-tools.sh --dry-run       # show the plan, without installing
#   ./scripts/install-tools.sh --dry-run --tools ffuf,nmap
#   ./scripts/install-tools.sh --help
#
# The tool list mirrors data/tools.json — when adding a tool, update
# BOTH files. Some install methods below are still ESTIMATES (not yet
# tested in proot Linux containers / the Android terminal app); see scripts/README.md.
#
# PASSWORD NOTE (LAB-ONLY): hashcat, john, and hydra are ONLY used
# against your own WordPress lab (dummy user hashes in wp_users, and
# wp-login.php at 127.0.0.1). Never point any of the three at
# live sites or use real hashes/credentials. On a lab machine without a GPU,
# hashcat runs CPU-only (slow) — use a small wordlist.
#
# HACKERONE-ONLY NOTE: gau and waybackurls need a live internet target
# (Wayback Machine / Common Crawl / OTX) — neither is used for
# Patchstack lab audits, only for HackerOne mode. The script still
# installs both so they are available, but wp-audit does not call them
# in lab Stage 3.
#
# SKIPPED KALI-ONLY NOTE: no tool in this list is
# skipped entirely — all of them have an install path outside the Kali repo
# (apt/pkg, go install, pip, GitHub binary release, or git clone).
# What this script does NOT install: exploitdb (needed by cmsmap for
# full CVE lookup — the apt package `exploitdb` is only practical on Kali;
# cmsmap still runs without it, see scripts/README.md).
#
# Exit: 0 if all requested tools are already present/installed; 1 if any
# failed (or, with --check, if any are not yet present).

set -u
# Deliberately NOT using `set -e`: one tool's failure must not stop
# the installation of the next tool.

# ---------------------------------------------------------------------------
# Tool list (order = install order; grouped by purpose).
# Contents must match data/tools.json (36 tools) — the order may
# differ, because tools.json keeps the old entry order + appends.
#   basics ........ curl jq python3 go git unzip
#   discovery ..... ffuf gobuster dirsearch arjun hakrawler katana httpx
#                   gau waybackurls
#   scanner ....... wpscan nuclei nikto nmap whatweb wafw00f cmsmap
#   injection ..... sqlmap commix xsstrike dalfox
#   secrets ....... trufflehog gitleaks
#   password ...... hashcat john hydra  (LAB-ONLY — see the note below)
#   static ........ semgrep phpstan psalm
#   wordlist ...... seclists
#   wp ............ wp-cli
# `go` is deliberately placed first: many discovery/injection tools are only
# available via `go install`, so go must already exist before them.
ALL_TOOLS="curl jq python3 go git unzip ffuf gobuster dirsearch arjun hakrawler katana httpx gau waybackurls wpscan nuclei nikto nmap whatweb wafw00f cmsmap sqlmap commix xsstrike dalfox trufflehog gitleaks hashcat john hydra semgrep phpstan psalm seclists wp-cli"

# ---------------------------------------------------------------------------
# Binary & clone destination directories — the Android terminal app differs from a regular system.
# BIN_DIR defaults to /usr/local/bin; the $PREFIX/bin override for the
# terminal app itself is applied after environment detection in main
# (inside a proot container $PREFIX leaks in from the host, but the
# container's binaries belong in /usr/local/bin).
BIN_DIR="/usr/local/bin"
TOOLS_DIR="$HOME/.local/share/wp-audit-tools"
# TOOLS_DIR is deliberately NOT created here: the directory is only created during a
# real install (install mode), so --check/--dry-run have no side effects.

# pip --user installs binaries to ~/.local/bin — add it to PATH so that
# idempotency detection (tool_ada) finds pip tools like arjun/semgrep
# and console scripts like cmsmap.
export PATH="$HOME/.local/bin:$PATH"

# ---------------------------------------------------------------------------
# State & mode
# ---------------------------------------------------------------------------
MODE="install"        # install | check | dry-run
ONLY_TOOLS=""         # comma-separated list from --tools
ENV="unknown"         # termux | debian | unknown
APT_UPDATED=0
PIP_READY=0           # set to 1 once `python3 -m pip` is verified working

INSTALLED=""          # tool names, space-separated
SKIPPED=""
FAILED=""
N_INSTALLED=0
N_SKIPPED=0
N_FAILED=0

# ---------------------------------------------------------------------------
# Small utilities
# ---------------------------------------------------------------------------
log() { printf '%s\n' "$*"; }

# ada <cmd> — check whether a command is available in PATH.
ada() { command -v "$1" >/dev/null 2>&1; }

# jalan <description> <command...> — run the command, or only print it in dry-run.
# Return 0 on success (or dry-run), 1 on failure.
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
        log "  FAILED: $deskripsi"
        return 1
    fi
}

# Record a tool result: <tool> <status> — status: installed | skipped | failed.
catat_hasil() {
    case "$2" in
        installed) INSTALLED="$INSTALLED $1"; N_INSTALLED=$((N_INSTALLED + 1)) ;;
        skipped)   SKIPPED="$SKIPPED $1";     N_SKIPPED=$((N_SKIPPED + 1)) ;;
        failed)    FAILED="$FAILED $1";       N_FAILED=$((N_FAILED + 1)) ;;
    esac
}

# ---------------------------------------------------------------------------
# Environment detection
# ---------------------------------------------------------------------------
deteksi_env() {
    # Proot containers leak the host's Android markers (uname -o =
    # Android, $PREFIX into the terminal app's files), so check proot
    # FIRST: terminal-app home readable + HOME=/root + a distro
    # os-release means we are inside a proot container, not in the
    # terminal app itself — fall through to the os-release branch.
    local in_proot=0
    if [ -d /data/data/com.termux/files/home ] && [ "${HOME:-}" = "/root" ] \
        && [ -f /etc/os-release ]; then
        in_proot=1
    fi
    # Android terminal app: `uname -o` = Android, or $PREFIX points into the app's private files.
    if [ "$in_proot" -eq 0 ] && [ "$(uname -o 2>/dev/null)" = "Android" ]; then
        ENV="termux"
        return
    fi
    if [ "$in_proot" -eq 0 ] && [[ "${PREFIX:-}" == *com.termux* ]]; then
        ENV="termux"
        return
    fi
    # Kali / Debian / Ubuntu / Debian derivatives: read /etc/os-release.
    if [ -f /etc/os-release ]; then
        # shellcheck disable=SC1091
        . /etc/os-release
        case "${ID:-} ${ID_LIKE:-}" in
            *debian*|*kali*|*ubuntu*) ENV="debian" ;;
        esac
    fi
    log "Environment detected: $ENV"
    if [ "$ENV" = "termux" ]; then
        log "  Android terminal — using pkg, gem, go, and binary releases."
    elif [ "$ENV" = "debian" ]; then
        log "  Debian/Ubuntu/Kali — using apt, gem, go, pip, and binary releases."
    else
        log "  Environment not recognized — only generic methods (go/pip/git/binary) will be tried."
    fi
}

# ---------------------------------------------------------------------------
# Install helpers, one per method
# ---------------------------------------------------------------------------

# apt_update_sekali — run `apt-get update` only once per run.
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
        log "  FAILED: root/sudo required for apt-get update."
        return 1
    fi
}

# apt_install <package...> — install an apt package (debian) or pkg package (Android terminal).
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
            log "  FAILED: root/sudo required for apt-get install."
            return 1
        fi
    else
        log "  FAILED: no known package manager for package: $*"
        return 1
    fi
}

# go_install <import-path> — `go install` when go is available.
go_install() {
    if ! ada go; then
        if [ "$MODE" = "dry-run" ]; then
            # In dry-run this is not a failure: show the plan, then let
            # the caller continue to the fallback (binary release).
            log "  [DRY-RUN] go install $1 (go not present yet — falling back to binary release)"
        else
            log "  FAILED: go not available, cannot go install $1"
        fi
        return 1
    fi
    jalan "go install $1" env GOBIN="$BIN_DIR" go install "$1"
}

# gem_install <gem> — needs ruby first (installed via package if not present yet).
gem_install() {
    if ! ada ruby || ! ada gem; then
        log "  ruby not present yet, installing it first..."
        paket_install ruby ruby-dev build-essential || return 1
    fi
    jalan "gem install $1" gem install "$1"
}

# ensure_pip — make sure `python3 -m pip` works before any pip install.
# On a minimal Kali/Debian the `python3-pip` package is NOT installed, so
# `python3 -m pip` fails with "No module named pip" and every pip tool
# (dirsearch, wafw00f, arjun, semgrep, CMSmap, XSStrike, ...) is reported
# FAILED — even though python3 itself is present.
# The fix is the distro package (apt: python3-pip / pkg: python, which
# ships pip on Android). NEVER `pip install pip` or `pip3 install pip`:
# installing pip with pip overwrites the distro-managed pip and can break
# python3-pip itself. As a last resort, `python3 -m ensurepip --user`
# bootstraps pip into ~/.local only, without touching the system.
# Cached per run via PIP_READY (idempotent).
ensure_pip() {
    [ "$PIP_READY" = 1 ] && return 0
    ada python3 || { log "  FAILED: python3 not available, cannot ensure pip"; return 1; }
    if python3 -m pip --version >/dev/null 2>&1; then
        PIP_READY=1
        return 0
    fi
    if [ "$MODE" = "dry-run" ]; then
        log "  [DRY-RUN] ensure pip: python3 -m pip --version, else install python3-pip (apt) / ensurepip --user"
        PIP_READY=1
        return 0
    fi
    log "  pip module missing — installing the distro pip package (never 'pip install pip')..."
    if [ "$ENV" = "debian" ]; then
        paket_install python3-pip || log "  (apt install python3-pip failed — will try ensurepip)"
    fi
    if python3 -m pip --version >/dev/null 2>&1; then
        PIP_READY=1
        return 0
    fi
    log "  trying python3 -m ensurepip --user (user-local bootstrap, no system files touched)..."
    if python3 -m ensurepip --user >/dev/null 2>&1 && python3 -m pip --version >/dev/null 2>&1; then
        PIP_READY=1
        return 0
    fi
    log "  FAILED: pip is not available. Install it by hand, then run again:"
    log "    Debian/Kali: sudo apt-get install -y python3-pip"
    log "    Android terminal: pkg install -y python   # ships pip"
    return 1
}

# pip_install <package> — pip user install (no sudo, no venv).
# --break-system-packages is needed on Debian 12+ / Ubuntu 24.04+ (PEP 668:
# pip refuses to install to the system without this flag); on the Android terminal this flag is accepted
# and has no harmful effect.
pip_install() {
    ada python3 || { log "  FAILED: python3 not available for pip install $1"; return 1; }
    ensure_pip || return 1
    jalan "pip install --user $1" python3 -m pip install --user --break-system-packages "$1"
}

# CPU architecture -> amd64 / arm64 (for GitHub binary releases).
arsitektur() {
    case "$(uname -m)" in
        x86_64|amd64) echo "amd64" ;;
        aarch64|arm64) echo "arm64" ;;
        *) echo "amd64" ;;   # fallback; arm32 releases are rarely available
    esac
}

# github_binary <repo> <asset-pattern> <binary-name-inside-archive>
# Download the latest release from GitHub (no token), extract the binary to $BIN_DIR.
# The asset pattern uses the {arch} placeholder, replaced with amd64/arm64.
github_binary() {
    local repo="$1" pola="$2" bin="$3"
    local arch asset_url tmpdir
    arch="$(arsitektur)"
    pola="${pola//\{arch\}/$arch}"
    ada curl || { log "  FAILED: curl not available to download binary $bin"; return 1; }
    if [ "$MODE" = "dry-run" ]; then
        log "  [DRY-RUN] download latest release $repo (asset: $pola) -> $BIN_DIR/$bin"
        return 0
    fi
    # Find the asset URL from the GitHub API without jq (grep the .browser_download_url pattern).
    asset_url="$(curl -fsSL "https://api.github.com/repos/$repo/releases/latest" \
        | grep -o '"browser_download_url": *"[^"]*'"$pola"'[^"]*' \
        | head -n 1 | sed 's/.*"browser_download_url": *"//; s/"$//')"
    if [ -z "$asset_url" ]; then
        log "  FAILED: asset '$pola' not found in the latest release of $repo"
        return 1
    fi
    tmpdir="$(mktemp -d)"
    log "  downloading $asset_url ..."
    if ! curl -fsSL -o "$tmpdir/asset" "$asset_url"; then
        log "  FAILED: download $asset_url"
        rm -rf "$tmpdir"; return 1
    fi
    case "$asset_url" in
        *.tar.gz) tar -xzf "$tmpdir/asset" -C "$tmpdir" ;;
        *.zip)    ada unzip || { log "  FAILED: unzip not available"; rm -rf "$tmpdir"; return 1; }
                  unzip -q -o "$tmpdir/asset" -d "$tmpdir" ;;
        *)        cp "$tmpdir/asset" "$tmpdir/$bin" ;;
    esac
    if [ ! -f "$tmpdir/$bin" ]; then
        # The binary is sometimes in an archive subdirectory — search one level deep.
        local found
        found="$(find "$tmpdir" -type f -name "$bin" | head -n 1)"
        [ -n "$found" ] && cp "$found" "$tmpdir/$bin"
    fi
    if [ -f "$tmpdir/$bin" ]; then
        chmod +x "$tmpdir/$bin"
        cp "$tmpdir/$bin" "$BIN_DIR/$bin" && rm -rf "$tmpdir" && return 0
    fi
    log "  FAILED: binary '$bin' not found inside the $repo archive"
    rm -rf "$tmpdir"; return 1
}

# git_clone_tool <url> <destination-dir> <wrapper: binary-name|empty>
# Clone the tool repo to $TOOLS_DIR; if a wrapper is given, create a launcher script in $BIN_DIR.
git_clone_tool() {
    local url="$1" dir="$2" wrapper="$3"
    local dest="$TOOLS_DIR/$dir"
    if [ -d "$dest/.git" ]; then
        log "  repo already exists at $dest, pulling updates..."
        jalan "git pull in $dest" git -C "$dest" pull --ff-only
        return $?
    fi
    jalan "git clone $url -> $dest" git clone --depth 1 "$url" "$dest" || return 1
    if [ -n "$wrapper" ]; then
        # Small wrapper so the tool can be called directly from PATH.
        if [ "$MODE" = "dry-run" ]; then
            log "  [DRY-RUN] create wrapper $BIN_DIR/$(basename "$wrapper" .py) -> $dest"
            return 0
        fi
        printf '#!/usr/bin/env bash\nexec python3 "%s" "$@"\n' "$dest/$wrapper" > "$BIN_DIR/$(basename "$wrapper" .py)"
        chmod +x "$BIN_DIR/$(basename "$wrapper" .py)"
    fi
    return 0
}

# pip_requirements <dir-in-TOOLS_DIR> — install the requirements.txt of a
# tool repo that was already cloned (e.g. XSStrike).
pip_requirements() {
    local dir="$1"
    ada python3 || { log "  FAILED: python3 not available for pip install -r $dir/requirements.txt"; return 1; }
    ensure_pip || return 1
    # In dry-run the repo has not actually been cloned yet, so the file check is skipped
    # (the plan is still shown); in a real install the file must exist.
    if [ "$MODE" != "dry-run" ] && [ ! -f "$TOOLS_DIR/$dir/requirements.txt" ]; then
        log "  (no requirements.txt in $dir — skipped)"; return 0
    fi
    jalan "pip install -r $dir/requirements.txt" python3 -m pip install --user --break-system-packages -r "$TOOLS_DIR/$dir/requirements.txt"
}

# git_clone_pip_install <url> <destination-dir> — clone the repo then `pip install .`
# from inside the repo, so its console script (e.g. `cmsmap`) becomes available in
# PATH. Used for tools not on PyPI/apt (cmsmap).
git_clone_pip_install() {
    local url="$1" dir="$2"
    git_clone_tool "$url" "$dir" "" || return 1
    ensure_pip || return 1
    if [ "$MODE" = "dry-run" ]; then
        log "  [DRY-RUN] pip install --user $TOOLS_DIR/$dir (install console script)"
        return 0
    fi
    jalan "pip install --user . ($dir)" python3 -m pip install --user --break-system-packages "$TOOLS_DIR/$dir"
}

# pastikan_php — the php runtime is required for phpstan/psalm (both are .phar).
pastikan_php() {
    ada php && return 0
    log "  php not present yet, installing it first (needed by phpstan/psalm)..."
    if [ "$ENV" = "termux" ]; then
        paket_install php
    elif [ "$ENV" = "debian" ]; then
        paket_install php-cli
    else
        log "  FAILED: php not available and cannot be installed in this environment"
        return 1
    fi
}

# phar_install <repo> <phar-name> <binary-name>
# Download the .phar from the latest GitHub release (the asset must be named exactly
# <phar-name> — the pattern is anchored to the end of the URL so `phpstan.phar` is not
# confused with `phpstan.phar.asc`) then place it in $BIN_DIR.
# The phpstan/psalm phars have a php shebang so they can be executed directly,
# but the php runtime is still required (see pastikan_php).
phar_install() {
    local repo="$1" phar="$2" bin="$3"
    local asset_url tmpphar
    ada curl || { log "  FAILED: curl not available to download $bin"; return 1; }
    if [ "$MODE" = "dry-run" ]; then
        log "  [DRY-RUN] download latest release $repo (asset: $phar) -> $BIN_DIR/$bin"
        return 0
    fi
    asset_url="$(curl -fsSL "https://api.github.com/repos/$repo/releases/latest" \
        | grep -o '"browser_download_url": *"[^"]*/'"$phar"'"' \
        | head -n 1 | sed 's/.*"browser_download_url": *"//; s/"$//')"
    if [ -z "$asset_url" ]; then
        log "  FAILED: asset '$phar' not found in the latest release of $repo"
        return 1
    fi
    tmpphar="$(mktemp)"
    log "  downloading $asset_url ..."
    if curl -fsSL -o "$tmpphar" "$asset_url"; then
        chmod +x "$tmpphar"
        cp "$tmpphar" "$BIN_DIR/$bin" && rm -f "$tmpphar" && return 0
        log "  FAILED: cannot write $BIN_DIR/$bin (root/sudo needed?)"
        rm -f "$tmpphar"; return 1
    fi
    log "  FAILED: download $asset_url"
    rm -f "$tmpphar"; return 1
}

# go_install_only <import-path> — tools ONLY available via `go install`
# (no binary release: hakrawler, gau, waybackurls). In dry-run show
# the plan (not a failure) even if go is not present yet; in a real install it fails if go
# is absent — the failure message names go as a prerequisite.
go_install_only() {
    if [ "$MODE" = "dry-run" ] && ! ada go; then
        log "  [DRY-RUN] go install $1 (go not present yet — install go first)"
        return 0
    fi
    go_install "$1"
}

# ---------------------------------------------------------------------------
# Check whether a tool exists (used by --check and idempotency)
# ---------------------------------------------------------------------------
# tool_ada <name> — 0 if the tool is already installed.
tool_ada() {
    case "$1" in
        seclists)
            # seclists is not a binary: present if the wordlist directory is found.
            [ -d "$HOME/seclists/Discovery/Web-Content" ] || [ -d /usr/share/seclists/Discovery/Web-Content ]
            ;;
        nuclei)
            ada nuclei
            ;;
        wp-cli)
            # The tool is called wp-cli but the binary is `wp`.
            ada wp
            ;;
        *) ada "$1" ;;
    esac
}

# tool_versi <name> — print a short version (first line) if possible, otherwise "-".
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
        seclists)  out="$(ls "$HOME/seclists/Discovery/Web-Content" 2>/dev/null | head -n 1 || ls /usr/share/seclists/Discovery/Web-Content 2>/dev/null | head -n 1)"; [ -n "$out" ] && out="wordlist available (example: $out)" ;;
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
    printf '%s' "${out:-version unknown}"
}

# ---------------------------------------------------------------------------
# Per-tool installation
# ---------------------------------------------------------------------------
# instal_tool <name> — 0 success, 1 failure. In dry-run always 0 (plan only).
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
            # The nuclei templates are always updated after the binary exists (best effort).
            if ada nuclei && [ "$MODE" != "dry-run" ]; then
                log "  updating nuclei templates..."
                nuclei -update-templates >/dev/null 2>&1 || log "  (nuclei template update failed — can be run manually: nuclei -update-templates)"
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
            # Download the official wp-cli.phar then place it in $BIN_DIR as `wp`.
            if [ "$MODE" = "dry-run" ]; then
                log "  [DRY-RUN] download wp-cli.phar -> $BIN_DIR/wp"
            else
                ada curl || { log "  FAILED: curl not available to download wp-cli"; return 1; }
                local tmpwp
                tmpwp="$(mktemp)"
                if curl -fsSL -o "$tmpwp" https://raw.githubusercontent.com/wp-cli/builds/gh-pages/phar/wp-cli.phar; then
                    chmod +x "$tmpwp"
                    if [ -w "$BIN_DIR" ]; then
                        mv "$tmpwp" "$BIN_DIR/wp"
                    elif ada sudo; then
                        sudo mv "$tmpwp" "$BIN_DIR/wp"
                    else
                        log "  FAILED: $BIN_DIR is not writable and sudo is not available."
                        rm -f "$tmpwp"; return 1
                    fi
                else
                    log "  FAILED: download wp-cli.phar"
                    rm -f "$tmpwp"; return 1
                fi
            fi ;;
        # --- Basics (go is required for all Go tools below) ----------------
        go)
            if [ "$ENV" = "termux" ]; then paket_install golang;
            elif [ "$ENV" = "debian" ]; then paket_install golang-go;
            else log "  FAILED: go cannot be installed in this environment (needs apt/pkg)"; return 1; fi ;;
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
            # HackerOne-mode only (needs live Wayback/Common Crawl) — still
            # installed so it is available, but not used in the Patchstack lab.
            log "  NOTE: gau is HackerOne-mode only (needs live internet) — not for the Patchstack lab."
            go_install_only github.com/lc/gau/v2/cmd/gau@latest ;;
        waybackurls)
            # HackerOne-mode only (needs the live Wayback Machine).
            log "  NOTE: waybackurls is HackerOne-mode only (needs live internet) — not for the Patchstack lab."
            go_install_only github.com/tomnomnom/waybackurls@latest ;;
        # --- Scanner --------------------------------------------------------
        cmsmap)
            # Not on PyPI/apt — clone + pip install . (installs `cmsmap`).
            # Full CVE lookup needs exploitdb (apt, practically Kali-only);
            # without exploitdb cmsmap still runs, just without CVE lookup.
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
        # --- Secrets (scan plugin code, locally) ----------------------------
        trufflehog)
            github_binary trufflesecurity/trufflehog 'trufflehog_[0-9.]*_linux_{arch}.tar.gz' trufflehog ;;
        gitleaks)
            github_binary gitleaks/gitleaks 'gitleaks_[0-9.]*_linux_{arch}.tar.gz' gitleaks ;;
        # --- Password (LAB-ONLY: only your own lab's hashes & logins) -------------
        hashcat)
            log "  NOTE: hashcat is LAB-ONLY (your own lab's dummy user hashes); without a GPU = CPU-only, slow."
            paket_install hashcat ;;
        john)
            log "  NOTE: john is LAB-ONLY (your own lab's dummy user hashes)."
            paket_install john ;;
        hydra)
            log "  NOTE: hydra is LAB-ONLY (only the local lab's wp-login.php at 127.0.0.1) — never against live sites."
            paket_install hydra ;;
        # --- Static ---------------------------------------------------------
        semgrep)
            log "  NOTE: semgrep via pip (heavy); on the Android terminal the manylinux wheel may fail — if it fails, use a proot Linux container."
            pip_install semgrep ;;
        phpstan)
            pastikan_php || return 1
            phar_install phpstan/phpstan phpstan.phar phpstan ;;
        psalm)
            pastikan_php || return 1
            phar_install vimeo/psalm psalm.phar psalm ;;
        *) log "  FAILED: unknown tool: $t"; return 1 ;;
    esac
}

# ---------------------------------------------------------------------------
# --check mode: only report status, without installing anything.
# ---------------------------------------------------------------------------
mode_check() {
    local t n_ada=0 n_tidak=0
    log "wp-audit tool status (environment: $ENV):"
    for t in $ALL_TOOLS; do
        if tool_ada "$t"; then
            log "  $t ... PRESENT ($(tool_versi "$t"))"
            n_ada=$((n_ada + 1))
        else
            log "  $t ... NOT PRESENT"
            n_tidak=$((n_tidak + 1))
        fi
    done
    log "Summary: $n_ada present, $n_tidak not yet present."
    [ "$n_tidak" = 0 ]
}

# ---------------------------------------------------------------------------
# Help
# ---------------------------------------------------------------------------
tampil_help() {
    cat <<'EOF'
install-tools.sh — install supporting tools for WP bounty hunting (lab-only)

Usage:
  install-tools.sh                 Install all tools not yet present
  install-tools.sh --check         Only report each tool's status (without installing)
  install-tools.sh --dry-run       Show the install plan (without installing)
  install-tools.sh --tools a,b,c   Only install the named tools (comma-separated)
  install-tools.sh --help          Show this help

Flags can be combined, e.g. --dry-run --tools ffuf,nmap.

LAB-ONLY NOTE: the tools here are only for your own local WordPress lab
(127.0.0.1). Do not point them at live sites and do not use real credentials.
For hashcat/john/hydra specifically: only your own lab's hashes & logins (dummy users).
gau & waybackurls are HackerOne-mode only (need live internet) — not for
the Patchstack lab.
EOF
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
main() {
    local t daftar=""
    # Parse arguments.
    while [ $# -gt 0 ]; do
        case "$1" in
            --check)   MODE="check" ;;
            --dry-run) MODE="dry-run" ;;
            --tools)
                shift
                [ $# -gt 0 ] || { log "ERROR: --tools needs a list, e.g. --tools ffuf,nmap"; exit 2; }
                ONLY_TOOLS="$1" ;;
            --tools=*) ONLY_TOOLS="${1#--tools=}" ;;
            --help|-h) tampil_help; exit 0 ;;
            *) log "ERROR: unknown argument: $1 (see --help)"; exit 2 ;;
        esac
        shift
    done

    deteksi_env

    # Binary destination: only the Android terminal app itself uses
    # $PREFIX/bin — inside a proot container $PREFIX leaks in from the
    # host, but the container's binaries belong in /usr/local/bin
    # (on the container's PATH; $PREFIX/bin is not).
    if [ "$ENV" = "termux" ] && [ -n "${PREFIX:-}" ] && [ -d "$PREFIX/bin" ]; then
        BIN_DIR="$PREFIX/bin"          # $PREFIX/bin inside the Android terminal app
    fi

    # Build the list of tools to process.
    if [ -n "$ONLY_TOOLS" ]; then
        daftar="$(printf '%s' "$ONLY_TOOLS" | tr ',' ' ')"
        # Validate tool names.
        for t in $daftar; do
            case " $ALL_TOOLS " in
                *" $t "*) ;;
                *) log "ERROR: unknown tool: $t"; log "Available tools: $ALL_TOOLS"; exit 2 ;;
            esac
        done
    else
        daftar="$ALL_TOOLS"
    fi

    # --check mode: done here (no install).
    if [ "$MODE" = "check" ]; then
        mode_check
        exit $?
    fi

    if [ "$MODE" = "dry-run" ]; then
        log "DRY-RUN — install plan (nothing will be installed):"
    else
        mkdir -p "$TOOLS_DIR" 2>/dev/null || true
    fi
    log "Binary destination: $BIN_DIR | Clone repos: $TOOLS_DIR"
    log ""

    # Process each tool: skip if already present, install if not.
    for t in $daftar; do
        if tool_ada "$t"; then
            log "$t ... OK!"
            catat_hasil "$t" skipped
            continue
        fi
        if instal_tool "$t"; then
            # Re-verify: the binary really exists after install.
            if [ "$MODE" = "dry-run" ]; then
                log "$t ... (will be installed)"
                catat_hasil "$t" installed
            elif tool_ada "$t"; then
                log "$t ... OK!"
                catat_hasil "$t" installed
            else
                log "$t ... FAILED (install ran but the tool was still not found)"
                catat_hasil "$t" failed
            fi
        else
            log "$t ... FAILED"
            catat_hasil "$t" failed
        fi
        log ""
    done

    # Final summary.
    log "================ SUMMARY ================"
    log "Installed : $N_INSTALLED${INSTALLED:+  ->$INSTALLED}"
    log "Already present : $N_SKIPPED${SKIPPED:+  ->$SKIPPED}"
    log "Failed    : $N_FAILED${FAILED:+  ->$FAILED}"
    if [ "$MODE" = "dry-run" ]; then
        log "(dry-run: nothing was actually installed)"
    fi
    log "LAB-ONLY NOTE: hashcat/john/hydra are only for your own WordPress lab's hashes & logins (127.0.0.1, dummy users) — never against live sites or with real credentials."
    log "HACKERONE-ONLY NOTE: gau & waybackurls need live internet (Wayback/Common Crawl) — not for the Patchstack lab."
    if [ "$N_FAILED" -gt 0 ]; then
        log "Some tools failed — check the FAILED messages above, then re-run only that tool: --tools <name>"
        exit 1
    fi
    exit 0
}

main "$@"
