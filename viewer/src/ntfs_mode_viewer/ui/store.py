# Copyright 2026 Midg.Inc Forensics. Licensed under the Apache License, Version 2.0.
"""Tells the Microsoft Store build apart from every other build.

The MSIX packaging script adds an empty marker file to the package's ``resources`` folder.
The installer, the AppImage, the RPM and a source checkout do not have it, so they keep
features the Store build leaves out (for example Check for Updates, because the Store
delivers updates itself).
"""

from __future__ import annotations

from ntfs_mode_viewer.ui.widgets import resources_dir

#: Name of the marker file. packaging/windows/build-msix.ps1 writes the same name.
STORE_MARKER = "store_build"


def is_store_build() -> bool:
    """True when running from the Microsoft Store (MSIX) package."""
    return (resources_dir() / STORE_MARKER).is_file()
