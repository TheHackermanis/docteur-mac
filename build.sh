#!/bin/zsh
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT_DIR"

echo "Génération de l'icône..."
SDK_PATH=$(DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer xcrun --sdk macosx --show-sdk-path)
if [ ! -f "Sources/Resources/Assets.xcassets/AppIcon.appiconset/icon_512x512@2x.png" ]; then
  swiftc -sdk "$SDK_PATH" scripts/generate_icon.swift -o /tmp/generate_icon
  /tmp/generate_icon "$ROOT_DIR/Sources/Resources/Assets.xcassets/AppIcon.appiconset"
  rm -f /tmp/generate_icon
fi

echo "Génération du projet Xcode..."
xcodegen generate

echo "Compilation Release de Docteur Mac..."
DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer xcodebuild \
  -project DocteurMac.xcodeproj \
  -scheme DocteurMac \
  -configuration Release \
  -sdk macosx \
  -derivedDataPath .build/DerivedData \
  CODE_SIGN_IDENTITY="-" \
  CODE_SIGNING_REQUIRED=NO \
  build

APP_SRC=".build/DerivedData/Build/Products/Release/Docteur Mac.app"
APP_DST="$ROOT_DIR/Docteur Mac.app"
rm -rf "$APP_DST"
cp -R "$APP_SRC" "$APP_DST"
echo "Build réussi : $APP_DST"
