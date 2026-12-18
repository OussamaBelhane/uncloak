# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller one-file build definition for the Uncloak unified CLI/agent."""

from pathlib import Path
from PyInstaller.utils.hooks import collect_all, collect_submodules

ROOT = Path(SPECPATH).resolve().parent
MODEL = ROOT / "src" / "uncloak" / "detection" / "c2_model_v2.json"

scapy_datas, scapy_binaries, scapy_hidden = collect_all("scapy")
hidden_imports = sorted(set(collect_submodules("uncloak") + scapy_hidden))
datas = [(str(MODEL), "uncloak/detection")] + list(scapy_datas)
binaries = list(scapy_binaries)

a = Analysis(
    [str(ROOT / "src" / "uncloak" / "__main__.py")],
    pathex=[str(ROOT / "src")],
    binaries=binaries,
    datas=datas,
    hiddenimports=hidden_imports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["tkinter", "matplotlib", "scipy", "sklearn", "joblib", "pytest"],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="uncloak",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
