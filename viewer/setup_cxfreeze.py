# Copyright 2026 Midg.Inc Forensics. Licensed under the Apache License, Version 2.0.
"""cx_Freeze build for the viewer.

    python viewer/setup_cxfreeze.py bdist_msi   Windows installer (adds ntfs-mode to PATH)
    python viewer/setup_cxfreeze.py build_exe   A plain folder, on any platform
    python viewer/setup_cxfreeze.py bdist_mac   macOS app bundle (experimental)

Build the command-line tool first:  cargo build --release --features image
Set NTFS_MODE_CLI to use a command-line binary from somewhere else, and
NTFS_MODE_ICNS to give the macOS bundle its icon.
"""
import os
import re
import sys
from pathlib import Path

from cx_Freeze import Executable, setup

ROOT = Path(__file__).resolve().parents[1]
VIEWER = ROOT / "viewer"
PACKAGE = VIEWER / "src" / "ntfs_mode_viewer"
RESOURCES = PACKAGE / "ui" / "resources"

# One source for the version: the package itself.
VERSION = re.search(
    r'__version__\s*=\s*"([^"]+)"', (PACKAGE / "__init__.py").read_text(encoding="utf-8")
).group(1)

EXE = ".exe" if sys.platform == "win32" else ""
CLI = Path(os.environ.get("NTFS_MODE_CLI") or ROOT / "target" / "release" / f"ntfs-mode{EXE}")

if not CLI.is_file():
    raise SystemExit(
        f"Missing {CLI}. Build it first with: "
        "cargo build --release --features image"
    )

base = "gui" if sys.platform == "win32" else None
icon = VIEWER / "assets" / "icon.ico"

executables = [
    Executable(
        script=str(PACKAGE / "__main__.py"),
        base=base,
        target_name="ntfs-mode-viewer",
        # The .ico is for Windows only; other platforms read resources/icon.png.
        icon=str(icon) if sys.platform == "win32" else None,
    )
]

include_files = [
    (str(CLI), f"ntfs-mode{EXE}"),
    (str(RESOURCES / "icon.png"), "resources/icon.png"),
    (str(ROOT / "docs"), "docs"),
    (str(ROOT / "licenses"), "licenses"),
    (str(ROOT / "LICENSE"), "LICENSE"),
    (str(ROOT / "NOTICE"), "NOTICE"),
    (str(ROOT / "THIRD_PARTY_NOTICES.md"), "THIRD_PARTY_NOTICES.md"),
]

build_exe_options = {
    "packages": ["ntfs_mode_engine"],
    "path": [str(VIEWER / "src"), *sys.path],
    "include_files": include_files,
    "excludes": ["tkinter", "unittest"],
    # Keep Qt translations and plugins the viewer does not use out of the bundle.
    "bin_excludes": [
        "qt_??.qm",
        "qt_??_??.qm",
        "qtbase_*.qm",
        "qsvgicon.dll",
        "qpdf.dll",
        "qsvg.dll",
        "qtuiotouchplugin.dll",
        "qtvirtualkeyboardplugin.dll",
        "qnetworklistmanager.dll",
        "qcertonlybackend.dll",
        "qopensslbackend.dll",
        "qschannelbackend.dll",
    ],
    "zip_include_packages": ["encodings", "shiboken6"],
}

bdist_mac_options = {
    "bundle_name": "ntfs-mode viewer",
    "plist_items": [
        ("CFBundleIdentifier", "io.github.GreyDrew.ntfs-mode-viewer"),
        ("CFBundleShortVersionString", VERSION),
        ("CFBundleVersion", VERSION),
    ],
}
if os.environ.get("NTFS_MODE_ICNS"):
    bdist_mac_options["iconfile"] = os.environ["NTFS_MODE_ICNS"]

setup(
    name="ntfs-mode",
    version=VERSION,
    options={
        "build_exe": build_exe_options,
        "bdist_msi": {
            "add_to_path": True,
            "dist_dir": str(ROOT),
            "install_icon": str(icon),
            "license_file": str(ROOT / "LICENSE"),
            "output_name": f"ntfs-mode-{VERSION}-win64.msi",
            "product_name": "ntfs-mode",
            "upgrade_code": "{E2EBA7E6-7C6A-4AF3-94DD-9CB3BE3EBB2D}",
        },
        "bdist_mac": bdist_mac_options,
    },
    executables=executables,
)
