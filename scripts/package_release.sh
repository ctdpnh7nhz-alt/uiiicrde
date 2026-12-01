#!/usr/bin/env bash
# UIIICRDE v4.3 — build, test and package a reproducible source release on Linux/macOS.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

VERSION="$(grep -m1 -E '^[[:space:]]+VERSION[[:space:]]+[0-9]+\.[0-9]+\.[0-9]+' CMakeLists.txt | awk '{print $2}')"
VERSION="${VERSION:-4.3.0}"
DIST="$ROOT/dist"
BUILD="$ROOT/build/linux-cli"
STAGE="$DIST/UIIICRDE-v${VERSION}"

echo "== UIIICRDE v${VERSION} release packaging =="

cmake -S . -B "$BUILD" -G Ninja -DCMAKE_BUILD_TYPE=Release -DUIIICRDE_BUILD_DESKTOP=OFF
cmake --build "$BUILD" --parallel
ctest --test-dir "$BUILD" --output-on-failure
"$BUILD/uiiicrde_cli" --self-check-governance

if grep -RnE '\bTODO\b|\bFIXME\b|not implemented' src include ui; then
  echo "forbidden stub marker found" >&2
  exit 1
fi

rm -rf "$STAGE" "$DIST/UIIICRDE-v${VERSION}-source.zip"
mkdir -p "$STAGE"
for path in CMakeLists.txt CMakePresets.json vcpkg.json README.md LICENSE SECURITY.md \
            GOVERNANCE.md CHANGELOG.md .gitignore .clang-format .clang-tidy .editorconfig install.sh install.ps1 \
            include src ui tests docs scripts third_party .github; do
  [ -e "$path" ] && cp -a "$path" "$STAGE/"
done

find "$STAGE" -type d \( -name build -o -name node_modules -o -name __pycache__ \) -prune -exec rm -rf {} +
find "$STAGE" -type f \( -name '*.db' -o -name '*.vault' -o -name '*.vault.key' -o -name '*.log' \) -delete

( cd "$DIST" && zip -qr "UIIICRDE-v${VERSION}-source.zip" "UIIICRDE-v${VERSION}" )
(
  cd "$DIST"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "UIIICRDE-v${VERSION}-source.zip" > SHA256SUMS.txt
  else
    shasum -a 256 "UIIICRDE-v${VERSION}-source.zip" > SHA256SUMS.txt
  fi
)

echo
echo "Artefacts:"
ls -lh "$DIST"
echo
cat "$DIST/SHA256SUMS.txt"
