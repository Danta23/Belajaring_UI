#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
PKG_ROOT="$SCRIPT_DIR/build/netmon-ui_1.0.0_all"
OUT_DEB="$SCRIPT_DIR/dist/netmon-ui_1.0.0_all.deb"

rm -rf "$PKG_ROOT"
mkdir -p "$PKG_ROOT/DEBIAN" \
    "$PKG_ROOT/usr/lib/netmon-ui" \
    "$PKG_ROOT/usr/libexec/netmon-ui" \
    "$PKG_ROOT/usr/bin" \
    "$PKG_ROOT/usr/share/polkit-1/actions" \
    "$PKG_ROOT/usr/share/applications" \
    "$PKG_ROOT/usr/share/icons/hicolor/scalable/apps" \
    "$PKG_ROOT/usr/share/icons/hicolor/256x256/apps" \
    "$PKG_ROOT/usr/share/doc/netmon-ui" \
    "$SCRIPT_DIR/dist"

cp "$SCRIPT_DIR/control" "$PKG_ROOT/DEBIAN/control"
install -m 755 "$SCRIPT_DIR/postinst" "$PKG_ROOT/DEBIAN/postinst"
install -m 755 "$SCRIPT_DIR/prerm" "$PKG_ROOT/DEBIAN/prerm"
install -m 755 "$SCRIPT_DIR/postrm" "$PKG_ROOT/DEBIAN/postrm"

cp -R "$ROOT_DIR/desktop" "$ROOT_DIR/backend" "$ROOT_DIR/agents" "$PKG_ROOT/usr/lib/netmon-ui/"
find "$PKG_ROOT/usr/lib/netmon-ui" -name "__pycache__" -type d -exec rm -rf {} +
install -m 755 "$SCRIPT_DIR/../linux/privileged-helper" \
    "$PKG_ROOT/usr/libexec/netmon-ui/privileged-helper"
install -m 644 "$ROOT_DIR/backend/security/privileged_helper.py" \
    "$PKG_ROOT/usr/libexec/netmon-ui/privileged_helper.py"
install -m 644 "$SCRIPT_DIR/../linux/org.netmonui.privileged.policy" \
    "$PKG_ROOT/usr/share/polkit-1/actions/org.netmonui.privileged.policy"

cat > "$PKG_ROOT/usr/bin/netmon-ui" <<'EOF'
#!/bin/sh
PYTHONPATH=/usr/lib/netmon-ui exec python3 -m desktop.main "$@"
EOF
chmod 755 "$PKG_ROOT/usr/bin/netmon-ui"

cat > "$PKG_ROOT/usr/bin/netmon-server" <<'EOF'
#!/bin/sh
PYTHONPATH=/usr/lib/netmon-ui exec python3 -m backend.main "$@"
EOF
chmod 755 "$PKG_ROOT/usr/bin/netmon-server"

cat > "$PKG_ROOT/usr/bin/netmon-agent-linux" <<'EOF'
#!/bin/sh
PYTHONPATH=/usr/lib/netmon-ui exec python3 -m agents.linux.agent "$@"
EOF
chmod 755 "$PKG_ROOT/usr/bin/netmon-agent-linux"

cp "$ROOT_DIR/packaging/aur/netmon-ui.desktop" "$PKG_ROOT/usr/share/applications/netmon-ui.desktop"
cp "$ROOT_DIR/desktop/assets/netmon_ui.svg" "$PKG_ROOT/usr/share/icons/hicolor/scalable/apps/netmon-ui.svg"
if [[ -f "$ROOT_DIR/desktop/assets/netmon_ui_256.png" ]]; then
    cp "$ROOT_DIR/desktop/assets/netmon_ui_256.png" "$PKG_ROOT/usr/share/icons/hicolor/256x256/apps/netmon-ui.png"
fi
cp "$ROOT_DIR/LICENSE" "$PKG_ROOT/usr/share/doc/netmon-ui/copyright"

dpkg-deb --build --root-owner-group "$PKG_ROOT" "$OUT_DEB"
echo "Built Debian package: $OUT_DEB"
