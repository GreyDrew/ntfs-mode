# Copyright 2026 Midg.Inc Forensics. Licensed under the Apache License, Version 2.0.
"""The Store build is recognised by a marker file that only the MSIX packaging adds."""

from pathlib import Path

import pytest

from ntfs_mode_viewer.ui import store


def test_regular_builds_have_no_marker(tmp_path, monkeypatch):
    monkeypatch.setattr(store, "resources_dir", lambda: tmp_path)
    assert store.is_store_build() is False


def test_the_marker_file_marks_a_store_build(tmp_path, monkeypatch):
    (tmp_path / store.STORE_MARKER).write_text("Microsoft Store build", encoding="ascii")
    monkeypatch.setattr(store, "resources_dir", lambda: tmp_path)
    assert store.is_store_build() is True


def test_the_msix_script_writes_the_same_marker():
    script = Path(__file__).resolve().parents[2] / "packaging" / "windows" / "build-msix.ps1"
    if not script.is_file():
        pytest.skip("packaging scripts are not part of this checkout")
    assert f"resources\\{store.STORE_MARKER}" in script.read_text(encoding="utf-8")
