#!/bin/zsh
set -euo pipefail

VERSION="${1:-1.1.0}"
ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

./build.sh

DIST_DIR="$ROOT_DIR/dist"
STAGING_DIR="$DIST_DIR/dmg-staging"
DMG_PATH="$DIST_DIR/Docteur-Mac-${VERSION}.dmg"
ZIP_PATH="$DIST_DIR/Docteur-Mac-${VERSION}.zip"
SUMS_PATH="$DIST_DIR/SHA256SUMS.txt"

rm -rf "$DIST_DIR"
mkdir -p "$STAGING_DIR"

cp -R "$ROOT_DIR/Docteur Mac.app" "$STAGING_DIR/Docteur Mac.app"
ln -s /Applications "$STAGING_DIR/Applications"

echo "Création du DMG Universel..."
hdiutil create \
  -volname "Docteur Mac ${VERSION}" \
  -srcfolder "$STAGING_DIR" \
  -ov \
  -format UDZO \
  "$DMG_PATH"

echo "Création du ZIP Universel..."
ditto -c -k --sequesterRsrc --keepParent "$ROOT_DIR/Docteur Mac.app" "$ZIP_PATH"

rm -rf "$STAGING_DIR"

cd "$DIST_DIR"
shasum -a 256 "Docteur-Mac-${VERSION}.dmg" "Docteur-Mac-${VERSION}.zip" > "$SUMS_PATH"
cat "$SUMS_PATH"
