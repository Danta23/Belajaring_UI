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

HELPER_DIST="$DIST_DIR/privileged-helper"
"$PYTHON_BIN" -m PyInstaller --noconfirm --clean \
    --onefile \
    --distpath "$HELPER_DIST" \
    --workpath "$BUILD_DIR/privileged-helper" \
    "$SCRIPT_DIR/privileged_helper.spec"

APP_PATH="$DIST_DIR/Netmon_UI.app"
SIGN_ID="${APPLE_SIGN_IDENTITY:--}"
echo "Signing $APP_PATH with identity: $SIGN_ID"
codesign --force --deep --options runtime \
    --entitlements "$SCRIPT_DIR/entitlements.plist" \
    --sign "$SIGN_ID" "$APP_PATH"

HELPER_BIN="$HELPER_DIST/NetmonPrivilegedHelper"
HELPER_PKG_ROOT="$BUILD_DIR/helper_pkg_root"
HELPER_PKG="$DIST_DIR/Install-Netmon-Privileged-Helper.pkg"
rm -rf "$HELPER_PKG_ROOT" "$HELPER_PKG"
mkdir -p "$HELPER_PKG_ROOT"
codesign --force --options runtime --sign "$SIGN_ID" "$HELPER_BIN"
install -m 755 "$HELPER_BIN" "$HELPER_PKG_ROOT/org.netmonui.privileged-helper"
pkgbuild \
    --root "$HELPER_PKG_ROOT" \
    --identifier org.netmonui.privileged-helper \
    --version 1.0.0 \
    --install-location /Library/PrivilegedHelperTools \
    --ownership recommended \
    "$HELPER_PKG"

DMG_STAGING="$BUILD_DIR/dmg_staging"
DMG_OUT="$DIST_DIR/Netmon_UI-1.0.0-$(uname -m).dmg"
rm -rf "$DMG_STAGING" "$DMG_OUT"
mkdir -p "$DMG_STAGING"
cp -R "$APP_PATH" "$DMG_STAGING/"
cp "$HELPER_PKG" "$DMG_STAGING/"
ln -s /Applications "$DMG_STAGING/Applications"

hdiutil create -volname "Netmon_UI" \
    -srcfolder "$DMG_STAGING" \
    -ov -format UDZO \
    "$DMG_OUT"

echo "Built macOS bundle: $APP_PATH"
echo "Built macOS DMG:    $DMG_OUT"
echo "Built privileged helper installer: $HELPER_PKG"
