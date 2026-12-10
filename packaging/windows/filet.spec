# -*- mode: python ; coding: utf-8 -*-
# Fabrication de Filet.exe :  pyinstaller --noconfirm packaging/windows/filet.spec
import os
from PyInstaller.utils.hooks import collect_submodules

ROOT = os.path.abspath(os.path.join(SPECPATH, "..", ".."))

# Scapy charge ses couches dynamiquement : on les inclut explicitement.
hidden = []
for pkg in ("scapy.layers", "scapy.arch", "scapy.libs", "scapy.modules"):
    hidden += collect_submodules(pkg, on_error="ignore")

a = Analysis(
    [os.path.join(SPECPATH, "lancement.py")],
    pathex=[ROOT],
    datas=[
        (os.path.join(ROOT, "icones", "filet.svg"), "icones"),
        (os.path.join(ROOT, "icones", "filet.ico"), "icones"),
        (os.path.join(ROOT, "captures-ecran", "demo.pcap"), "captures-ecran"),
    ],
    hiddenimports=hidden,
    excludes=["tkinter", "matplotlib", "IPython", "numpy", "pyx", "cryptography"],
    noarchive=False,
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz, a.scripts, [],
    exclude_binaries=True,
    name="Filet",
    icon=os.path.join(ROOT, "icones", "filet.ico"),
    console=False,
    version=os.path.join(SPECPATH, "version.txt") if os.path.exists(os.path.join(SPECPATH, "version.txt")) else None,
)
coll = COLLECT(exe, a.binaries, a.datas, name="Filet")
