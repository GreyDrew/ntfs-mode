# Copyright 2026 Midg.Inc Forensics. Licensed under the Apache License, Version 2.0.
import ast
from pathlib import Path

SRC = Path(__file__).resolve().parent.parent / "src" / "ntfs_mode_viewer"


def imports(path):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module:
            yield node.module
        elif isinstance(node, ast.Import):
            for a in node.names:
                yield a.name


def test_ui_does_not_reach_the_engine():
    bad = [f"{p.name}: {m}" for p in (SRC / "ui").rglob("*.py") for m in imports(p)
           if "bridge" in m or "ntfs_mode_engine" in m]
    assert not bad, bad


def test_core_api_is_qt_free():
    bad = [f"{p.name}: {m}" for p in (SRC / "core_api").rglob("*.py") for m in imports(p)
           if m.startswith(("PySide6", "PyQt")) or ".ui" in m]
    assert not bad, bad


def test_only_the_bridge_imports_the_native_module():
    bad = [p.name for p in SRC.rglob("*.py")
           if p.parent.name != "bridge" and any(m == "ntfs_mode_engine" for m in imports(p))]
    assert not bad, bad
