# -*- mode: python ; coding: utf-8 -*-
from pathlib import Path

ROOT = Path(SPECPATH).resolve().parent.parent

a = Analysis(
    [str(ROOT / "backend" / "security" / "privileged_helper.py")],
    pathex=[str(ROOT)],
    hiddenimports=[],
    noarchive=False,
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="NetmonPrivilegedHelper",
    debug=False,
    strip=False,
    upx=False,
    console=True,
)
