#!/usr/bin/env bash
# install.sh — one-line installer for wp-audit.
#
#   curl -fsSL https://raw.githubusercontent.com/21xthSerenade/wp-audit/main/scripts/install.sh | bash
#
# What it does:
#   1. Detects the environment: Linux (Ubuntu/Debian), with proot/Termux
#      environments supported, or another Linux host (fallback).
#   2. Checks python3 (>= 3.8) and git are present; tells you how to
#      install them when they are missing (it never installs them
#      silently — package installs need your sudo / pkg decision).
#   3. Clones the repo to ~/wp-audit (or $WP_AUDIT_DIR), or updates it
#      with `git pull` when it already exists (asks first).
#   4. Symlinks `wp-audit` into ~/bin (or /usr/local/bin when that
#      directory is writable) so `wp-audit` works from any directory.
#   5. Runs `scripts/install-tools.sh --check` (CHECK ONLY — it never
#      auto-installs audit tools; pass --with-tools to run the full
#      install-tools.sh).
#   6. Prints next steps: `wp-audit init`, then `wp-audit lab up`.
#
# Safety:
#   - set -euo pipefail; no hardcoded tokens, no hidden downloads
#     beyond cloning this one public repo.
#   - Never overwrites an existing install without asking (interactive
#     prompt; non-interactive runs refuse and explain instead).
#   - No sudo is used by this script itself.
#
# Usage:
#   curl -fsSL .../scripts/install.sh | bash
#   bash scripts/install.sh [--with-tools] [--dir DIR] [--help]
#   WP_AUDIT_DIR=~/my-wp-audit bash scripts/install.sh
#
# Exit: 0 on success, 1 on error / refused overwrite / missing prereq.

set -euo pipefail

REPO_URL="https://github.com/21xthSerenade/wp-audit.git"
REPO_RAW="https://raw.githubusercontent.com/21xthSerenade/wp-audit/master"
DEFAULT_DIR="${HOME}/wp-audit"
WITH_TOOLS=0
INSTALL_DIR="${WP_AUDIT_DIR:-$DEFAULT_DIR}"

usage() {
    echo "Usage: bash install.sh [--with-tools] [--dir DIR] [--help]"
    echo ""
    echo "  --with-tools   also run scripts/install-tools.sh (full install;"
    echo "                 without it, only --check runs — nothing is"
    echo "                 auto-installed)"
    echo "  --dir DIR      install directory (default: \$WP_AUDIT_DIR or ~/wp-audit)"
    echo "  --help         show this help"
}

while [ $# -gt 0 ]; do
    case "$1" in
        --with-tools) WITH_TOOLS=1; shift ;;
        --dir) INSTALL_DIR="$2"; shift 2 ;;
        --dir=*) INSTALL_DIR="${1#--dir=}"; shift ;;
        --help|-h) usage; exit 0 ;;
        *) echo "install.sh: unknown option: $1" >&2; usage >&2; exit 1 ;;
    esac
done

# --- 1. Detect environment -----------------------------------------------
detect_env() {
    if [ -n "${PROOT_DISTRO:-}" ] || [ -f /.proot-info ] || grep -qs "proot" /proc/self/mountinfo 2>/dev/null; then
        echo "proot Ubuntu"
        return 0
    fi
    if [ -n "${TERMUX_VERSION:-}" ] || [ -d "${PREFIX:-/nonexistent}/lib" ] && [ "${PREFIX:-}" != "" ] && [ -f "$PREFIX/bin/pkg" ]; then
        echo "Termux"
        return 0
    fi
    if [ -f /etc/os-release ]; then
        # shellcheck disable=SC1091
        . /etc/os-release
        echo "${NAME:-Linux} ${VERSION_ID:-}(VM / Linux)"
        return 0
    fi
    echo "unknown Linux"
}

ENV_NAME="$(detect_env)"
echo "wp-audit installer — environment: $ENV_NAME"
echo "Install directory: $INSTALL_DIR"

# --- 2. Check prerequisites ------------------------------------------------
missing=""
command -v python3 >/dev/null 2>&1 || missing="$missing python3"
command -v git >/dev/null 2>&1 || missing="$missing git"
if [ -n "$missing" ]; then
    echo "ERROR: missing required tool(s):$missing" >&2
    case "$ENV_NAME" in
        Termux*) echo "Install with: pkg install python git" >&2 ;;
        *) echo "Install with: sudo apt update && sudo apt install python3 git" >&2 ;;
    esac
    exit 1
fi
PY_VER="$(python3 -c 'import sys; print("%d.%d" % sys.version_info[:2])')"
PY_OK="$(python3 -c 'import sys; print(1 if sys.version_info >= (3, 8) else 0)')"
if [ "$PY_OK" != "1" ]; then
    echo "ERROR: python3 $PY_VER is too old — wp-audit needs Python 3.8+." >&2
    exit 1
fi
echo "Prerequisites OK: python3 $PY_VER, git $(git --version | awk '{print $3}')"

# --- 3. Clone or update ------------------------------------------------------
if [ -d "$INSTALL_DIR/.git" ]; then
    echo "Existing wp-audit install found at $INSTALL_DIR."
    if [ -t 0 ]; then
        printf "Update it with 'git pull'? [y/N] "
        read -r answer
        case "$answer" in
            y|Y|yes|YES)
                echo "Updating..."
                git -C "$INSTALL_DIR" pull --ff-only
                ;;
            *)
                echo "Keeping existing install as-is (no update)."
                ;;
        esac
    else
        echo "Non-interactive run: refusing to change the existing install."
        echo "Re-run interactively, or remove $INSTALL_DIR first."
        exit 1
    fi
elif [ -e "$INSTALL_DIR" ]; then
    echo "ERROR: $INSTALL_DIR exists but is not a wp-audit git checkout." >&2
    echo "Move it aside or pass --dir to choose another directory." >&2
    exit 1
else
    echo "Cloning $REPO_URL ..."
    git clone "$REPO_URL" "$INSTALL_DIR"
fi

# --- 4. Symlink `wp-audit` into PATH ----------------------------------------
BIN_DIR=""
if [ -w /usr/local/bin ] 2>/dev/null; then
    BIN_DIR="/usr/local/bin"
elif [ -d "${HOME}/bin" ] || mkdir -p "${HOME}/bin" 2>/dev/null; then
    BIN_DIR="${HOME}/bin"
fi
if [ -n "$BIN_DIR" ]; then
    # The launcher must stay executable even when the file arrives without
    # its mode (raw download, copy from a phone, etc.).
    chmod +x "$INSTALL_DIR/wp-audit"
    ln -sf "$INSTALL_DIR/wp-audit" "$BIN_DIR/wp-audit"
    echo "Symlinked: $BIN_DIR/wp-audit -> $INSTALL_DIR/wp-audit"
    case ":$PATH:" in
        *":$BIN_DIR:"*) ;;
        *) echo "NOTE: $BIN_DIR is not on your PATH yet. Add this line to ~/.bashrc:"; echo "  export PATH=\"\$HOME/bin:\$PATH\"" ;;
    esac
else
    echo "NOTE: could not create a symlink (no writable bin dir)."
    echo "Run it directly: $INSTALL_DIR/wp-audit"
fi

# --- 5. Tool check (check only, unless --with-tools) -------------------------
if [ -x "$INSTALL_DIR/scripts/install-tools.sh" ]; then
    if [ "$WITH_TOOLS" = "1" ]; then
        echo "Running full tool install (scripts/install-tools.sh)..."
        bash "$INSTALL_DIR/scripts/install-tools.sh" || echo "WARNING: some tools failed to install (see above) — wp-audit itself still works."
    else
        echo "Checking audit tools (check only — nothing installed)..."
        bash "$INSTALL_DIR/scripts/install-tools.sh" --check || echo "Some tools are missing — run with --with-tools to install them, or run: $INSTALL_DIR/scripts/install-tools.sh"
    fi
else
    echo "NOTE: scripts/install-tools.sh not found in $INSTALL_DIR — skipping tool check."
fi

# --- 6. Next steps ------------------------------------------------------------
echo ""
echo "wp-audit installed OK!"
echo ""
echo "Next steps:"
echo "  1. wp-audit init          # first-run setup (config + Telegram, optional)"
echo "  2. wp-audit lab up        # start the local lab (MariaDB + PHP + WordPress)"
echo "  3. wp-audit <slug>        # audit one plugin (lab-only, localhost)"
echo ""
echo "Installer source (public repo): $REPO_RAW/scripts/install.sh"
