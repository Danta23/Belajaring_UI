# macOS 27 Code Signing, Notarization & Permissions Guide

## 1. Architecture & Compatibility Notes
- Verified on macOS 27.3 (`arm64` Apple Silicon) using `PyQt5 5.15.11` (`PyQt5-Qt5 5.15.19` / Qt `5.15.14` arm64 Mach-O binary).
- Note on Intel (`x86_64`) Macs: `PyQt5-Qt5` ships separate `macosx_10_13_x86_64` and `macosx_11_0_arm64` wheels on PyPI; build on an Intel macOS runner (or `arch -x86_64`) to produce the `x86_64` DMG alongside the Apple Silicon DMG.

## 2. Production Signing & Notarization
1. Obtain an **Apple Developer ID Application** certificate in Keychain.
2. Export your identity and run:
   ```bash
   export APPLE_SIGN_IDENTITY="Developer ID Application: Your Name (TEAMID)"
   bash packaging/macos/build_macos.sh
   ```
3. Submit the DMG for notarization:
   ```bash
   xcrun notarytool submit packaging/macos/dist/Netmon_UI-1.0.0-arm64.dmg \
     --keychain-profile "AC_PASSWORD" --wait
   xcrun stapler staple packaging/macos/dist/Netmon_UI-1.0.0-arm64.dmg
   ```

## 3. macOS Privacy Permissions (TCC)
- **Local Network**: Requested cleanly via `NSLocalNetworkUsageDescription` in `Info.plist` when communicating with a LAN backend IP.
- **Accessibility** (only if enabling extended endpoint agent features): Netmon_UI's macOS agent inspects `AXIsProcessTrusted()` transparently and never attempts to bypass macOS TCC. Active foreground application tracking uses `lsappinfo` bundle metadata cleanly.
