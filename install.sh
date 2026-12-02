#!/bin/sh
set -eu

REPO_URL="${QUARK_REPO_URL:-https://github.com/pjrpjr/quark-protocol}"
INSTALL_DIR="${QUARK_INSTALL_DIR:-$HOME/.local/share/quark-protocol}"
BIN_DIR="${QUARK_BIN_DIR:-$HOME/.local/bin}"

usage() {
    cat <<'EOF'
Usage: install.sh [--prefix DIR] [--bin-dir DIR] [-h|--help]

Install Quark-Protocol (QXP/1.0) CLI and offline SaaS-killer tools.
Requires Python >= 3.12 (stdlib only; zero pip dependencies).

Options:
  --prefix DIR    Target directory for repository checkout (default: $HOME/.local/share/quark-protocol)
  --bin-dir DIR   Target directory for quark executable wrapper (default: $HOME/.local/bin)
  -h, --help      Show this help message
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --prefix)
            if [ $# -lt 2 ]; then
                printf '%s\n' "error: --prefix requires a directory argument" >&2
                exit 2
            fi
            INSTALL_DIR="$2"
            shift 2
            ;;
        --prefix=*)
            INSTALL_DIR="${1#--prefix=}"
            shift
            ;;
        --bin-dir)
            if [ $# -lt 2 ]; then
                printf '%s\n' "error: --bin-dir requires a directory argument" >&2
                exit 2
            fi
            BIN_DIR="$2"
            shift 2
            ;;
        --bin-dir=*)
            BIN_DIR="${1#--bin-dir=}"
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            printf '%s\n' "error: unknown option: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

if ! command -v python3 >/dev/null 2>&1; then
    printf '%s\n' "error: python3 (>= 3.12) not found in PATH" >&2
    exit 1
fi

if ! python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 12) else 1)'; then
    printf '%s\n' "error: Python 3.12 or newer is required" >&2
    exit 1
fi

mkdir -p "$(dirname "$INSTALL_DIR")" "$BIN_DIR"

if command -v git >/dev/null 2>&1; then
    if [ -d "$INSTALL_DIR/.git" ]; then
        git -C "$INSTALL_DIR" pull --ff-only
    elif [ -e "$INSTALL_DIR" ] && [ -n "$(ls -A "$INSTALL_DIR" 2>/dev/null || true)" ]; then
        printf '%s\n' "error: install directory exists and is not a git repo: $INSTALL_DIR" >&2
        exit 1
    else
        git clone --depth 1 "$REPO_URL" "$INSTALL_DIR"
    fi
elif command -v curl >/dev/null 2>&1 && command -v tar >/dev/null 2>&1; then
    TMP_ARCHIVE_DIR="$(mktemp -d)"
    trap 'rm -rf "$TMP_ARCHIVE_DIR"' EXIT
    curl -fsSL "${REPO_URL%.git}/archive/refs/heads/main.tar.gz" -o "$TMP_ARCHIVE_DIR/quark.tar.gz"
    tar -xzf "$TMP_ARCHIVE_DIR/quark.tar.gz" -C "$TMP_ARCHIVE_DIR"
    EXTRACTED_DIR="$(find "$TMP_ARCHIVE_DIR" -mindepth 1 -maxdepth 1 -type d | head -n 1)"
    if [ -z "$EXTRACTED_DIR" ]; then
        printf '%s\n' "error: failed to extract quark-protocol archive" >&2
        exit 1
    fi
    rm -rf "$INSTALL_DIR"
    mv "$EXTRACTED_DIR" "$INSTALL_DIR"
else
    printf '%s\n' "error: git (or curl + tar) is required to download quark-protocol" >&2
    exit 1
fi

WRAPPER_PATH="$BIN_DIR/quark"
cat > "$WRAPPER_PATH" <<EOF
#!/bin/sh
PYTHONPATH="$INSTALL_DIR" exec python3 -B -m quark_cli "\$@"
EOF
chmod 0755 "$WRAPPER_PATH"

printf '%s\n' "Installed quark-protocol to: $INSTALL_DIR"
printf '%s\n' "Installed quark wrapper to: $WRAPPER_PATH"
printf '%s\n' "Run: $WRAPPER_PATH doctor"
