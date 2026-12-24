#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
PREFIX="${PREFIX:-$HOME/.local}"
SKIP_BUILD="${SKIP_BUILD:-0}"

usage() {
    cat <<'EOF'
Usage: ./install.sh [OPTIONS]

Build and install Enclave (binary, desktop entry, icon, and systemd user service).

Options:
  --prefix <DIR>   Installation prefix (default: $PREFIX or ~/.local; e.g. /usr/local)
  --skip-build     Install an already-built release binary without invoking cargo build
  -h, --help       Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --prefix)
            [[ $# -ge 2 ]] || { echo "error: --prefix requires a directory argument" >&2; exit 1; }
            PREFIX="$2"
            shift 2
            ;;
        --prefix=*)
            PREFIX="${1#*=}"
            shift
            ;;
        --skip-build)
            SKIP_BUILD=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "error: unknown option '$1' (run with --help)" >&2
            exit 1
            ;;
    esac
done

# Resolve relative PREFIX to an absolute path so the .desktop Exec= entry is always valid.
if [[ "$PREFIX" != /* ]]; then
    PREFIX="$(pwd)/$PREFIX"
fi
# Strip trailing slash unless PREFIX is "/".
if [[ "$PREFIX" != "/" ]]; then
    PREFIX="${PREFIX%/}"
fi

check_tool() {
    local tool="$1"
    local hint="$2"
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "error: required tool '$tool' was not found in PATH." >&2
        echo "hint: $hint" >&2
        exit 1
    fi
}

check_tool cargo "Install Rust 1.90+ via https://rustup.rs"
check_tool rustc "Install Rust 1.90+ via https://rustup.rs"
check_tool protoc "Install Protocol Buffers compiler (Arch: pacman -S protobuf, Debian/Ubuntu: apt install protobuf-compiler, Fedora: dnf install protobuf-compiler)"

TARGET_DIR="${CARGO_TARGET_DIR:-$SCRIPT_DIR/target}"
BIN_SRC="$TARGET_DIR/release/enclave-messages"

if [[ "$SKIP_BUILD" != "1" ]]; then
    echo "==> Building enclave-messages (release)..."
    (cd "$SCRIPT_DIR" && cargo build --release -p enclave-messages)
else
    echo "==> Skipping cargo build (--skip-build / SKIP_BUILD=1)"
fi

if [[ ! -x "$BIN_SRC" ]]; then
    echo "error: release binary not found at '$BIN_SRC'" >&2
    exit 1
fi

BIN_DST="$PREFIX/bin/enclave-messages"
APP_DIR="$PREFIX/share/applications"
ICON_DIR="$PREFIX/share/icons/hicolor/scalable/apps"
DESKTOP_DST="$APP_DIR/enclave-messages.desktop"
ICON_DST="$ICON_DIR/enclave-messages.svg"
SYSTEMD_USER_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
SERVICE_DST="$SYSTEMD_USER_DIR/enclave-messages.service"

echo "==> Installing binary to $BIN_DST"
install -Dm755 "$BIN_SRC" "$BIN_DST"

escape_desktop_exec() {
    local s="$1"
    s="${s//\\/\\\\}"
    s="${s//\"/\\\"}"
    s="${s//\`/\\\`}"
    s="${s//\$/\\\$}"
    s="${s//%/%%}"
    printf '"%s"' "$s"
}

escape_systemd_exec() {
    local s="$1"
    s="${s//\\/\\\\}"
    s="${s//\"/\\\"}"
    s="${s//\$/\$\$}"
    s="${s//%/%%}"
    printf '"%s"' "$s"
}

EXEC_QUOTED="$(escape_desktop_exec "$BIN_DST")"
SYSTEMD_EXEC_QUOTED="$(escape_systemd_exec "$BIN_DST")"

echo "==> Installing desktop entry to $DESKTOP_DST"
mkdir -p "$APP_DIR"
{
    while IFS= read -r line || [[ -n "$line" ]]; do
        if [[ "$line" == Exec=* ]]; then
            printf 'Exec=%s\n' "$EXEC_QUOTED"
        else
            printf '%s\n' "$line"
        fi
    done < "$SCRIPT_DIR/data/enclave-messages.desktop"
} > "$DESKTOP_DST"
chmod 644 "$DESKTOP_DST"

echo "==> Installing icon to $ICON_DST"
install -Dm644 "$SCRIPT_DIR/data/enclave-messages.svg" "$ICON_DST"

echo "==> Installing systemd user service to $SERVICE_DST"
mkdir -p "$SYSTEMD_USER_DIR"
{
    while IFS= read -r line || [[ -n "$line" ]]; do
        if [[ "$line" == ExecStart=* ]]; then
            printf 'ExecStart=%s --daemon\n' "$SYSTEMD_EXEC_QUOTED"
        else
            printf '%s\n' "$line"
        fi
    done < "$SCRIPT_DIR/contrib/enclave-messages.service"
} > "$SERVICE_DST"
chmod 644 "$SERVICE_DST"

# Clean up any legacy pre-rebrand systemd user unit so two daemons cannot compete.
LEGACY_SERVICE="$SYSTEMD_USER_DIR/aurora-messages.service"
if [[ -e "$LEGACY_SERVICE" ]]; then
    echo "==> Removing legacy systemd user service ($LEGACY_SERVICE)"
    if command -v systemctl >/dev/null 2>&1; then
        systemctl --user disable --now aurora-messages.service >/dev/null 2>&1 || true
    fi
    rm -f "$LEGACY_SERVICE"
fi

if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database "$APP_DIR" >/dev/null 2>&1 || true
fi

if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -f -t "$PREFIX/share/icons/hicolor" >/dev/null 2>&1 || true
fi

echo ""
echo "Installed Enclave:"
echo "  Binary:  $BIN_DST"
echo "  Desktop: $DESKTOP_DST"
echo "  Icon:    $ICON_DST"
echo "  Service: $SERVICE_DST"
echo ""
echo "To enable background sync & desktop notifications on login:"
echo "  systemctl --user daemon-reload"
echo "  systemctl --user enable --now enclave-messages.service"

case ":$PATH:" in
    *":$PREFIX/bin:"*) ;;
    *)
        echo ""
        echo "Note: '$PREFIX/bin' is not currently in your PATH."
        echo "Add it with: export PATH=\"$PREFIX/bin:\$PATH\""
        ;;
esac
