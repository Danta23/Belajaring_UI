#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
PYTHON_BIN="${PYTHON_BIN:-$ROOT_DIR/.venv/bin/python}"
DIST_DIR="$SCRIPT_DIR/dist"
BUILD_DIR="$SCRIPT_DIR/build"

if [[ ! -x "$PYTHON_BIN" ]]; then
    PYTHON_BIN="$(command -v python3)"
fi

echo "Building Netmon_UI.app on $(uname -m)..."
"$PYTHON_BIN" "$ROOT_DIR/scripts/generate_icons.py"
"$PYTHON_BIN" -m PyInstaller --noconfirm --clean \
    --distpath "$DIST_DIR" \
    --workpath "$BUILD_DIR" \
    "$SCRIPT_DIR/netmon_ui.spec"

APP_PATH="$DIST_DIR/Netmon_UI.app"
SIGN_ID="${APPLE_SIGN_IDENTITY:--}"
echo "Signing $APP_PATH with identity: $SIGN_ID"
codesign --force --deep --options runtime \
    --entitlements "$SCRIPT_DIR/entitlements.plist" \
    --sign "$SIGN_ID" "$APP_PATH"

DMG_STAGING="$BUILD_DIR/dmg_staging"
DMG_OUT="$DIST_DIR/Netmon_UI-1.0.0-$(uname -m).dmg"
rm -rf "$DMG_STAGING" "$DMG_OUT"
mkdir -p "$DMG_STAGING"
cp -R "$APP_PATH" "$DMG_STAGING/"
ln -s /Applications "$DMG_STAGING/Applications"

hdiutil create -volname "Netmon_UI" \
    -srcfolder "$DMG_STAGING" \
    -ov -format UDZO \
    "$DMG_OUT"

echo "Built macOS bundle: $APP_PATH"
echo "Built macOS DMG:    $DMG_OUT"
