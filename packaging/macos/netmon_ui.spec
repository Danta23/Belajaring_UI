# -*- mode: python ; coding: utf-8 -*-
from pathlib import Path

ROOT = Path(SPECPATH).resolve().parent.parent

a = Analysis(
    [str(ROOT / "desktop" / "main.py")],
    pathex=[str(ROOT)],
    datas=[
        (str(ROOT / "desktop" / "assets" / "netmon_ui.svg"), "desktop/assets"),
        (str(ROOT / "desktop" / "assets" / "netmon_ui.icns"), "desktop/assets"),
    ],
    hiddenimports=[
        "PyQt5.QtSvg",
        "websockets.sync.client",
    ],
    noarchive=False,
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="Netmon_UI",
    debug=False,
    strip=False,
    upx=False,
    console=False,
)
coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    name="Netmon_UI",
)
app = BUNDLE(
    coll,
    name="Netmon_UI.app",
    icon=str(ROOT / "desktop" / "assets" / "netmon_ui.icns"),
    bundle_identifier="org.netmonui.desktop",
    info_plist={
        "CFBundleShortVersionString": "1.0.0",
        "CFBundleVersion": "1.0.0",
        "NSHighResolutionCapable": True,
        "LSMinimumSystemVersion": "14.0",
        "NSLocalNetworkUsageDescription": "Netmon_UI connects to your authorized self-hosted Netmon_UI server on your local network.",
    },
)
