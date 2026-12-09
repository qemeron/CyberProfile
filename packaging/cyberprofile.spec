# -*- mode: python ; coding: utf-8 -*-
# Build with:  pyinstaller packaging/cyberprofile.spec --noconfirm
# (run from the project root inside the virtual environment, installed with ./install.sh --dev)
from pathlib import Path

root = Path(SPECPATH).parent

a = Analysis(
    [str(root / "packaging" / "entry.py")],
    pathex=[str(root / "src")],
    binaries=[],
    datas=[(str(root / "assets"), "assets")],
    hiddenimports=["dns.resolver", "dns.rdtypes.ANY", "dns.rdtypes.IN", "sqlalchemy.dialects.sqlite"],
    hookspath=[],
    runtime_hooks=[],
    excludes=["tkinter", "PySide6.QtWebEngineCore", "PySide6.QtWebEngineWidgets", "PySide6.Qt3DCore"],
    noarchive=False,
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="CyberProfile",
    debug=False,
    strip=False,
    upx=False,
    console=False,
)
coll = COLLECT(exe, a.binaries, a.datas, strip=False, upx=False, name="CyberProfile")
