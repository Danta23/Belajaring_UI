# -*- mode: python ; coding: utf-8 -*-
from pathlib import Path

ROOT = Path(SPECPATH).resolve().parent.parent

a = Analysis(
    [str(ROOT / "desktop" / "main.py")],
    pathex=[str(ROOT)],
    datas=[
        (str(ROOT / "desktop" / "assets" / "netmon_ui.svg"), "desktop/assets"),
        (str(ROOT / "desktop" / "assets" / "netmon_ui.ico"), "desktop/assets"),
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
    icon=str(ROOT / "desktop" / "assets" / "netmon_ui.ico"),
)
coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    name="Netmon_UI",
)
