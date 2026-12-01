#!/usr/bin/env bash
# UIIICRDE v4.3 — one-command Linux install.
# Usage: ./install.sh            (builds and installs for the current user)
#        PREFIX=/usr/local sudo ./install.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PREFIX="${PREFIX:-$HOME/.local}"
APP_DIR="$PREFIX/lib/uiiicrde"
BIN_DIR="$PREFIX/bin"
SHARE_DIR="$PREFIX/share/uiiicrde"
BUILD="$ROOT/build/install"

say() { printf "\033[1;36m==>\033[0m %s\n" "$*"; }
die() { printf "\033[1;31merror:\033[0m %s\n" "$*" >&2; exit 1; }

[ -f "$ROOT/CMakeLists.txt" ] || die "run this from the UIIICRDE source tree"

for tool in cmake ninja g++ gcc; do
  command -v "$tool" >/dev/null 2>&1 || die "$tool is required (apt install build-essential cmake ninja-build)"
done

say "Building UIIICRDE v4.3 (Release)"
cmake -S "$ROOT" -B "$BUILD" -G Ninja \
  -DCMAKE_BUILD_TYPE=Release \
  -DUIIICRDE_BUILD_DESKTOP=OFF \
  -DUIIICRDE_BUILD_TESTS=OFF >/dev/null
cmake --build "$BUILD" --parallel

say "Running governance self-check"
"$BUILD/uiiicrde_cli" --self-check-governance

say "Installing to $PREFIX"
mkdir -p "$APP_DIR" "$BIN_DIR" "$SHARE_DIR"
install -m 0755 "$BUILD/uiiicrde_cli" "$APP_DIR/uiiicrde_cli"
rm -rf "$SHARE_DIR/ui"
cp -a "$ROOT/ui" "$SHARE_DIR/ui"
ln -sf "$APP_DIR/uiiicrde_cli" "$BIN_DIR/uiiicrde"

# Desktop entry (menu launcher for the headless server + browser UI)
if [ -d "$HOME/.local/share/applications" ] || mkdir -p "$HOME/.local/share/applications" 2>/dev/null; then
  cat > "$HOME/.local/share/applications/uiiicrde.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=UIIICRDE v4.3
Comment=Local-first forensic workstation (AR-0427)
Exec=$BIN_DIR/uiiicrde --serve --port 8787
Terminal=true
Categories=Utility;Security;
EOF
  chmod 0644 "$HOME/.local/share/applications/uiiicrde.desktop"
fi

cat <<EOF

UIIICRDE installed.

  CLI:      uiiicrde --help
  Self test uiiicrde --self-check-governance
  Launch    uiiicrde --serve --port 8787
            then open the printed URL (token is printed once)

  Storage:  \$HOME/.local/share/uiiicrde/storage
  Sandbox:  install Docker or Podman for the isolated OSINT terminal
            (the app refuses to run terminal commands on the host disk)
EOF
