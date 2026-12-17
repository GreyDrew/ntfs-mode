# Copyright 2026 Midg.Inc Forensics. Licensed under the Apache License, Version 2.0.
from datetime import datetime
from pathlib import Path

import pytest
from conftest import finding, rec, run_line, write_jsonl

from ntfs_mode_viewer.core_api import models as m
from ntfs_mode_viewer.core_api.errors import Cancelled, EngineError
from ntfs_mode_viewer.core_api.service import UsnService


class FakeEngine:
    def __init__(self, write=True, raise_=None):
        self.write, self.raise_, self.args = write, raise_, None

    def new_cancel_token(self):
        return object()

    def engine_version(self):
        return "0.1.0"

    def detect_format(self, path):
        return {"format": "Ewf", "description": "EWF (E01)"}

    def list_partitions(self, path):
        return [{"slot": 0, "scheme": "mbr", "partition_type": 7, "offset_bytes": 512,
                 "size_bytes": 1024, "is_ntfs": True, "ntfs_index": 0,
                 "status": "usn_journal", "detail": "", "journal_bytes": 9, "summary": "ok"}]

    def compute_hashes(self, path, cancel=None, progress=None):
        return {"md5": "a", "sha1": "b", "sha256": "c", "bytes": 1}

    def run(self, args, on_event=None, on_log=None, cancel=None):
        self.args = args
        if self.raise_:
            raise self.raise_
        if on_event:
            on_event({"phase": "extract", "state": "start"})
        if self.write:
            get = lambda f: args[args.index(f) + 1]
            write_jsonl(Path(get("--findings")), [run_line(), finding(1)])
            write_jsonl(Path(get("--jsonl")), [rec("2026-01-01T00:00:00Z")])
            Path(get("--report")).write_text("<html></html>")


def opts(tmp):
    return m.AnalysisOptions(image="x.E01", partition=0, output_dir=str(tmp))


def svc(engine):
    return UsnService(engine, clock=lambda: datetime(2026, 1, 1, 12, 0, 0))


def test_inspect_image(tmp_path):
    img = tmp_path / "x.E01"
    img.write_bytes(b"x")
    info = svc(FakeEngine()).inspect_image(str(img))
    assert info.description == "EWF (E01)" and len(info.ntfs_partitions) == 1
    with pytest.raises(EngineError):
        svc(FakeEngine()).inspect_image(str(tmp_path / "missing"))


def test_run_analysis_loads_everything(tmp_path):
    events = []
    res = svc(FakeEngine()).run_analysis(opts(tmp_path), on_event=events.append)
    assert events and len(res.findings.findings) == 1
    assert len(res.records) == 1 and res.skipped_records == 0
    assert res.report_path.endswith("triage.html")
    assert Path(res.paths.run_dir).is_dir()


def test_run_analysis_failure_modes(tmp_path):
    with pytest.raises(EngineError):
        svc(FakeEngine(write=False)).run_analysis(opts(tmp_path))
    with pytest.raises(Cancelled):
        svc(FakeEngine(raise_=Cancelled("x"))).run_analysis(opts(tmp_path / "c"))
    with pytest.raises(EngineError):
        svc(FakeEngine()).run_analysis(m.AnalysisOptions("x", 0, ""))


def test_run_dir_is_never_reused(tmp_path):
    s = svc(FakeEngine())
    s.run_analysis(opts(tmp_path))
    with pytest.raises(EngineError, match="results folder already exists"):
        s.run_analysis(opts(tmp_path))  # same clock tick: refuses rather than overwrite
