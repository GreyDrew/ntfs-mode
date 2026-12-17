# Copyright 2026 Midg.Inc Forensics. Licensed under the Apache License, Version 2.0.
from datetime import datetime

import pytest
from conftest import finding, rec, run_line, write_jsonl

from ntfs_mode_viewer.core_api import models as m
from ntfs_mode_viewer.core_api.errors import ContractError


def test_human_size():
    assert m.human_size(0) == "0 B"
    assert m.human_size(1536) == "1.5 KB"
    assert m.human_size("nope") == "nope"
    assert m.human_size(None) == "None"


def test_parse_time_nanoseconds_and_z():
    a = m.parse_time_ms("2026-01-02T03:04:05.123456700Z")
    b = m.parse_time_ms("2026-01-02T03:04:05.123456+00:00")
    assert a is not None and abs(a - b) < 1
    assert m.parse_time_ms("") is None and m.parse_time_ms(None) is None
    assert m.parse_time_ms("garbage") is None


def test_findings_roundtrip(tmp_path):
    p = write_jsonl(
        tmp_path / "f.jsonl",
        [run_line(), finding(1), finding(2, "mft.entry_reuse"),
         {"record": "summary", "findings": 2, "by_category": {"usnjrnl.window": 1}}],
    )
    doc = m.load_findings(p)
    assert [f.id for f in doc.findings] == ["F000001", "F000002"]
    assert doc.findings[0].limits == ("a", "b")
    assert doc.tool_version == "0.1.0"
    assert [a.name for a in doc.unread] == ["$LogFile"]
    assert doc.unread[0].reason == "not supplied"
    assert next(a for a in doc.artefacts if a.name == "$MFT").counts == {"records": 10}
    assert doc.by_category == {"usnjrnl.window": 1}


def test_findings_limits_string_is_tolerated(tmp_path):
    f = finding(1)
    f["interpretation"]["limits"] = "only one"
    p = write_jsonl(tmp_path / "f.jsonl", [run_line(), f])
    assert m.load_findings(p).findings[0].limits == ("only one",)


def test_findings_rejects_other_schema_and_bad_lines(tmp_path):
    bad = run_line()
    bad["schema"] = "findings/2"
    with pytest.raises(ContractError):
        m.load_findings(write_jsonl(tmp_path / "a.jsonl", [bad]))
    with pytest.raises(ContractError):
        m.load_findings(write_jsonl(tmp_path / "b.jsonl", [finding(1)]))
    broken = tmp_path / "c.jsonl"
    broken.write_text('{"record":"run","schema":"findings/1"}\nnot json\n')
    with pytest.raises(ContractError):
        m.load_findings(broken)


def test_records_load_and_skip(tmp_path):
    p = tmp_path / "r.jsonl"
    p.write_text(
        "\n".join([
            __import__("json").dumps(rec("2026-01-02T03:04:05.000000000Z")),
            "not json",
            __import__("json").dumps(rec("")),
            __import__("json").dumps({k: v for k, v in rec("2026-01-02T03:04:06Z").items() if k != "source"}),
            "",
        ])
    )
    records, skipped = m.load_records(p)
    assert len(records) == 2 and skipped == 2
    assert records[0].reference == "5-2" and records[0].path == "\\a\\b.txt"
    assert records[1].source == "allocated"  # older files had no `source`


def test_record_enrichment_roundtrips_to_viewer_csv():
    from ntfs_mode_viewer.ui.records import CSV_COLUMNS, csv_row

    record = m.record_from_json(rec(
        "2026-01-02T03:04:05Z",
        owner="SYSTEM (S-1-5-18)",
        clusters_allocated="all-clusters-free",
        si_before_fn=True,
        entry_reused=False,
        timestamp_conflict=True,
    ))
    assert record is not None
    row = csv_row(record)
    values = dict(zip(CSV_COLUMNS, row))
    assert values["Owner"] == "SYSTEM (S-1-5-18)"
    assert values["ClustersAllocated"] == "all-clusters-free"
    assert values["SiBeforeFn"] == "yes"
    assert values["EntryReused"] == "no"
    assert values["TimestampConflict"] == "yes"


def test_plan_and_args(tmp_path):
    opts = m.AnalysisOptions(
        image="/ev/My Image (1).E01", partition=1, output_dir=str(tmp_path),
        detect_timestomping=True, carve=True, carve_scope="all", include_implausible=True,
    )
    paths = m.plan_run(opts, datetime(2026, 11, 10, 8, 30, 0))
    assert paths.run_dir.endswith("My_Image__1_.E01-p1-20261110-083000")
    args = m.build_args(opts, paths)
    assert args[:4] == ["--image", "/ev/My Image (1).E01", "--partition", "1"]
    for flag in ("--findings", "--findings-text", "--jsonl", "--report",
                 "--detect-timestomping", "--carve-unallocated", "--include-implausible"):
        assert flag in args
    assert args[args.index("--carve-scope") + 1] == "all"


def test_args_minimal_and_auto_partition(tmp_path):
    opts = m.AnalysisOptions(image="a.E01", partition=None, output_dir=str(tmp_path),
                             report=False, records=False)
    args = m.build_args(opts, m.plan_run(opts, datetime(2026, 1, 1)))
    assert "--partition" not in args and "--report" not in args and "--jsonl" not in args
    assert "--carve-unallocated" not in args and "--detect-timestomping" not in args


def test_args_reject_bad_scope(tmp_path):
    opts = m.AnalysisOptions(image="a", partition=0, output_dir="o", carve_scope="x")
    with pytest.raises(ValueError):
        m.build_args(opts, m.plan_run(opts, datetime(2026, 1, 1)))


def test_progress_tracker():
    opts = m.AnalysisOptions(image="a", partition=0, output_dir="o", carve=True)
    phases = m.expected_phases(opts)
    assert "carve" in phases
    t = m.ProgressTracker(phases)
    assert t.fraction == 0.0
    t.update({"phase": "extract", "state": "start"})
    assert t.label == m.PHASE_LABELS["extract"]
    f = t.update({"phase": "extract", "state": "done"})
    assert 0 < f < 1
    for p in phases:
        t.update({"phase": p, "state": "done"})
    assert t.fraction == 0.99 and t.finish() == 1.0
    assert t.update({"nonsense": 1}) == 0.99


def test_partition_from_json_and_label():
    p = m.Partition.from_json({
        "slot": 0, "scheme": "gpt", "partition_type": 7, "offset_bytes": 1048576,
        "size_bytes": 2**30, "is_ntfs": True, "ntfs_index": 0, "status": "usn_journal",
        "detail": "", "journal_bytes": 100, "summary": "NTFS, $UsnJrnl:$J readable",
    })
    assert p.has_journal and "NTFS 0" in p.label()
    with pytest.raises(ContractError):
        m.Partition.from_json({"slot": 0})


def test_case_details_and_hashes_become_flags(tmp_path):
    opts = m.AnalysisOptions(
        image="a.E01", partition=0, output_dir=str(tmp_path),
        case=m.CaseDetails.from_dict({"evidence_number": " EXH-1 ", "examiner": "G", "email": "",
                                      "notes": "line1\nline2"}),
        hashes=(("md5", "aa"), ("sha256", "bb"), ("sha1", "")),
    )
    args = m.build_args(opts, m.plan_run(opts, datetime(2026, 1, 1)))
    assert args[args.index("--case-evidence") + 1] == "EXH-1"
    assert args[args.index("--case-notes") + 1] == "line1\nline2"
    assert "--case-email" not in args and "--hash-sha1" not in args
    assert args[args.index("--hash-md5") + 1] == "aa"
    assert args[args.index("--hash-sha256") + 1] == "bb"


def test_case_and_hash_flags_are_left_out_without_a_report(tmp_path):
    opts = m.AnalysisOptions(image="a", partition=0, output_dir="o", report=False,
                             case=m.CaseDetails(examiner="G"), hashes=(("md5", "aa"),))
    args = m.build_args(opts, m.plan_run(opts, datetime(2026, 1, 1)))
    assert not [a for a in args if a.startswith(("--case", "--hash"))]


def test_case_details_default_is_empty_and_options_hashable():
    assert m.CaseDetails() == m.CaseDetails.from_dict({})
    hash(m.AnalysisOptions(image="a", partition=None, output_dir="o"))
