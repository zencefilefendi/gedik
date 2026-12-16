#!/usr/bin/env bash
# CVEDeck installer — builds the native app and installs it with an icon in your
# application menu. Works on Arch, Ubuntu/Debian, Fedora and friends.
#
#   ./install.sh            # build + install for the current user (~/.local)
#   ./install.sh --system   # build + install system-wide (/usr/local, needs sudo)
#   ./install.sh --uninstall # remove CVEDeck
#   ./install.sh --deps      # only print the required system packages
#   ./install.sh --yes       # install missing system packages / Rust without asking
#
# Supported: Arch / Manjaro / EndeavourOS, Ubuntu / Debian / Mint / Pop!_OS / Kali,
# Fedora. Windows: use install.ps1. Prebuilt packages (.deb, .rpm, .AppImage,
# .msi, .exe) are on the GitHub Releases page.
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP=cvedeck
BIN_NAME=cvedeck
SYSTEM=0
MODE=install
YES=0

for arg in "$@"; do
  case "$arg" in
    --system) SYSTEM=1 ;;
    --uninstall) MODE=uninstall ;;
    --deps) MODE=deps ;;
    -y|--yes) YES=1 ;;
    -h|--help) grep '^#' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "Unknown option: $arg"; exit 1 ;;
  esac
done

c_green='\033[1;32m'; c_yellow='\033[1;33m'; c_red='\033[1;31m'; c_reset='\033[0m'
info()  { printf "${c_green}==>${c_reset} %s\n" "$*"; }
warn()  { printf "${c_yellow}warn:${c_reset} %s\n" "$*"; }
die()   { printf "${c_red}error:${c_reset} %s\n" "$*" >&2; exit 1; }

# ---------- paths ----------
if [ "$SYSTEM" -eq 1 ]; then
  PREFIX=/usr/local
  SUDO=sudo
  [ "$(id -u)" -eq 0 ] && SUDO=""
else
  PREFIX="$HOME/.local"
  SUDO=""
fi
BIN_DIR="$PREFIX/bin"
APP_DIR="$PREFIX/share/applications"
ICON_ROOT="$PREFIX/share/icons/hicolor"

# ---------- dependency hint ----------
print_deps() {
  if   command -v pacman  >/dev/null; then
    echo "  Arch:    sudo pacman -S --needed rust webkit2gtk-4.1 gtk3 libappindicator-gtk3 librsvg base-devel"
  elif command -v apt-get >/dev/null; then
    echo "  Ubuntu/Debian: sudo apt install -y libwebkit2gtk-4.1-dev build-essential curl wget file \\"
    echo "                 libxdo-dev libssl-dev libayatana-appindicator3-dev librsvg2-dev   # + rustup"
  elif command -v dnf >/dev/null; then
    echo "  Fedora:  sudo dnf install -y webkit2gtk4.1-devel openssl-devel curl wget file \\"
    echo "           libappindicator-gtk3-devel librsvg2-devel rust cargo @development-tools"
  else
    echo "  Install: Rust/cargo, WebKitGTK 4.1, GTK3, libappindicator, librsvg."
  fi
}

if [ "$MODE" = deps ]; then
  info "CVEDeck build dependencies:"; print_deps; exit 0
fi

# ---------- uninstall ----------
if [ "$MODE" = uninstall ]; then
  info "Removing CVEDeck…"
  $SUDO rm -f "$BIN_DIR/$BIN_NAME"
  $SUDO rm -f "$APP_DIR/io.github.hacker2025998.$APP.desktop"
  for s in 32 128 256 512; do
    $SUDO rm -f "$ICON_ROOT/${s}x${s}/apps/$APP.png"
  done
  command -v update-desktop-database >/dev/null && $SUDO update-desktop-database "$APP_DIR" 2>/dev/null || true
  info "Done. (Your local database in ~/.local/share/$APP or XDG data dir was left untouched.)"
  exit 0
fi

# ---------- dependencies ----------
ask() { [ "$YES" -eq 1 ] && return 0; printf "%s [Y/n] " "$1"; read -r a; [ -z "$a" ] || [ "$a" = y ] || [ "$a" = Y ]; }

install_system_deps() {
  if command -v pacman >/dev/null; then
    sudo pacman -S --needed --noconfirm webkit2gtk-4.1 gtk3 libappindicator-gtk3 librsvg base-devel curl
  elif command -v apt-get >/dev/null; then
    sudo apt-get update
    sudo apt-get install -y libwebkit2gtk-4.1-dev build-essential curl wget file libxdo-dev libssl-dev \
      libayatana-appindicator3-dev librsvg2-dev pkg-config
  elif command -v dnf >/dev/null; then
    sudo dnf install -y webkit2gtk4.1-devel openssl-devel curl wget file libappindicator-gtk3-devel \
      librsvg2-devel pkgconf-pkg-config
    sudo dnf group install -y development-tools 2>/dev/null || sudo dnf groupinstall -y "Development Tools"
  else
    die "Unknown distribution. Install these yourself, then re-run:\n$(print_deps)"
  fi
}

if ! pkg-config --exists webkit2gtk-4.1 2>/dev/null; then
  warn "WebKitGTK 4.1 development files are missing."
  if ask "Install the system packages now (uses sudo)?"; then install_system_deps; else print_deps; exit 1; fi
fi

if ! command -v cargo >/dev/null; then
  [ -x "$HOME/.cargo/bin/cargo" ] && export PATH="$HOME/.cargo/bin:$PATH"
fi
if ! command -v cargo >/dev/null; then
  warn "Rust is not installed."
  if ask "Install Rust with rustup (https://rustup.rs, user-local)?"; then
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
    export PATH="$HOME/.cargo/bin:$PATH"
  else
    die "cargo (Rust) is required."
  fi
fi

# ---------- build ----------

info "Building CVEDeck (release)… this can take a few minutes on first build."
( cd "$REPO_DIR/src-tauri" && cargo build --release ) || {
  warn "Build failed. Make sure the system packages are installed:"; print_deps; exit 1;
}

BIN="$REPO_DIR/src-tauri/target/release/$BIN_NAME"
[ -x "$BIN" ] || die "Built binary not found at $BIN"

# ---------- install ----------
info "Installing to $PREFIX …"
$SUDO install -Dm755 "$BIN" "$BIN_DIR/$BIN_NAME"

for s in 32 128 256 512; do
  src="$REPO_DIR/src-tauri/icons/${s}x${s}.png"
  [ -f "$src" ] && $SUDO install -Dm644 "$src" "$ICON_ROOT/${s}x${s}/apps/$APP.png"
done

$SUDO install -Dm644 "$REPO_DIR/assets/io.github.hacker2025998.$APP.desktop" \
  "$APP_DIR/io.github.hacker2025998.$APP.desktop"
# Absolute Exec path: app launchers often run with a PATH that lacks ~/.local/bin.
$SUDO sed -i "s|^Exec=.*|Exec=$BIN_DIR/$BIN_NAME|" "$APP_DIR/io.github.hacker2025998.$APP.desktop"

command -v update-desktop-database >/dev/null && $SUDO update-desktop-database "$APP_DIR" 2>/dev/null || true
command -v gtk-update-icon-cache >/dev/null && $SUDO gtk-update-icon-cache -q "$ICON_ROOT" 2>/dev/null || true

info "CVEDeck installed."
echo "   • Binary:  $BIN_DIR/$BIN_NAME"
echo "   • Launcher: look for 'CVEDeck' in your app menu, or run: $BIN_NAME"
if [ "$SYSTEM" -eq 0 ]; then
  case ":$PATH:" in *":$BIN_DIR:"*) ;; *) warn "$BIN_DIR is not in your PATH — add it to run 'cvedeck' from a terminal.";; esac
fi
