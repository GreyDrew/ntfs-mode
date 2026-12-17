# Copyright 2026 Midg.Inc Forensics. Licensed under the Apache License, Version 2.0.
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))


def write_jsonl(path, rows):
    path.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    return path


def run_line(**artefacts):
    base = {
        "$MFT": {"read": True, "records": 10},
        "$MFTMirr": {"read": True},
        "$LogFile": {"read": False, "reason": "not supplied"},
        "$UsnJrnl": {"read": True, "records": 5},
        "$Secure": {"read": True, "descriptors": 3},
        "$Bitmap": {"read": True, "clusters": 99},
    }
    base.update(artefacts)
    return {
        "record": "run", "schema": "findings/1", "tool": "ntfs-mode",
        "tool_version": "0.1.0", "image": "x.E01", "container": "E01",
        "partition": {"offset_bytes": 1048576, "size_mb": 100}, "artefacts": base,
    }


def finding(i, category="usnjrnl.window"):
    return {
        "record": "finding", "id": f"F{i:06d}", "category": category,
        "artefacts": ["$UsnJrnl"], "title": f"t{i}", "summary": f"s{i}",
        "facts": {"records": i}, "interpretation": {"statement": "st", "limits": ["a", "b"]},
    }


def rec(ts, path="\\a\\b.txt", entry=5, seq=2, source="allocated", **kw):
    d = {
        "timestamp": ts, "usn": 100, "entry_number": entry, "sequence_number": seq,
        "parent_entry_number": 1, "parent_sequence_number": 1, "parent_path": "\\a",
        "full_path": path, "filename": path.split("\\")[-1], "extension": "txt",
        "file_attributes": "ARCHIVE", "reasons": "FILE_CREATE", "source_info": 0,
        "security_id": 0, "major_version": 2, "source": source,
    }
    d.update(kw)
    return d
