# Copyright 2026 Midg.Inc Forensics. Licensed under the Apache License, Version 2.0.
"""Data the viewer works with, and the code that reads it from the engine's files.

Qt-free on purpose: everything here is covered by plain pytest. The shapes follow
the engine's real output (docs/FINDINGS_FORMAT.md and the ``--jsonl`` records), not
a mock schema.
"""

from __future__ import annotations

import json
import re
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from ntfs_mode_viewer.core_api.errors import ContractError

FINDINGS_SCHEMA = "findings/1"

#: Record sources the engine writes, in display order.
SOURCES = ("allocated", "carved", "ghost")

#: The six artifacts, in the order the findings file lists them.
ARTEFACTS = ("$MFT", "$MFTMirr", "$LogFile", "$UsnJrnl", "$Secure", "$Bitmap")


# ---------------------------------------------------------------- formatting


def human_size(n: Any) -> str:
    """``1536`` -> ``1.5 KB``. Non-numbers come back as text, never raise."""
    try:
        value = float(int(n))
    except (TypeError, ValueError):
        return str(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024:
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} PB"


_FRACTION = re.compile(r"\.(\d+)")


def parse_time_ms(text: Any) -> float | None:
    """RFC 3339 / ISO 8601 text to milliseconds since the epoch (UTC), else ``None``.

    Accepts the engine's nanosecond fractions and a trailing ``Z`` on every Python
    version: older versions of ``fromisoformat`` only take 3 or 6 fraction digits,
    so the fraction is normalized to six first. Python's ``datetime`` keeps
    microseconds, which is plenty for placing events.
    """
    if not isinstance(text, str) or not text:
        return None
    text = _FRACTION.sub(lambda m: "." + (m.group(1) + "000000")[:6], text, count=1)
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp() * 1000.0


# ------------------------------------------------------------------ partitions


@dataclass(frozen=True)
class Partition:
    slot: int
    scheme: str
    partition_type: int
    offset: int
    size: int
    is_ntfs: bool
    ntfs_index: int | None
    status: str
    detail: str
    journal_bytes: int | None
    summary: str

    @property
    def has_journal(self) -> bool:
        return self.status == "usn_journal"

    def label(self) -> str:
        where = f"offset {self.offset:,}, {human_size(self.size)}"
        if not self.is_ntfs:
            return f"Slot {self.slot}: not NTFS ({where})"
        return f"NTFS {self.ntfs_index}: {self.summary} ({where})"

    @classmethod
    def from_json(cls, d: dict) -> "Partition":
        try:
            return cls(
                slot=int(d["slot"]),
                scheme=str(d["scheme"]),
                partition_type=int(d["partition_type"]),
                offset=int(d["offset_bytes"]),
                size=int(d["size_bytes"]),
                is_ntfs=bool(d["is_ntfs"]),
                ntfs_index=d.get("ntfs_index"),
                status=str(d["status"]),
                detail=str(d.get("detail", "")),
                journal_bytes=d.get("journal_bytes"),
                summary=str(d.get("summary", "")),
            )
        except (KeyError, TypeError, ValueError) as e:
            raise ContractError(f"unexpected partition data from the engine: {e}") from e


@dataclass(frozen=True)
class ImageInfo:
    path: str
    format: str
    description: str
    partitions: tuple[Partition, ...]

    @property
    def ntfs_partitions(self) -> tuple[Partition, ...]:
        return tuple(p for p in self.partitions if p.is_ntfs)


# --------------------------------------------------------------------- findings


@dataclass(frozen=True)
class ArtefactStatus:
    name: str
    read: bool
    reason: str
    counts: dict

    @property
    def counts_text(self) -> str:
        return ", ".join(f"{k.replace('_', ' ')}: {v:,}" for k, v in self.counts.items())


@dataclass(frozen=True)
class Finding:
    id: str
    category: str
    artefacts: tuple[str, ...]
    title: str
    summary: str
    facts: dict
    statement: str
    limits: tuple[str, ...]


@dataclass
class FindingsDoc:
    run: dict
    findings: list[Finding]
    summary: dict

    @property
    def artefacts(self) -> list[ArtefactStatus]:
        raw = self.run.get("artefacts") or {}  # the engine's own key; do not rename
        out = []
        for name in ARTEFACTS:
            entry = raw.get(name)
            if not isinstance(entry, dict):
                continue
            counts = {k: v for k, v in entry.items() if k not in ("read", "reason")}
            out.append(
                ArtefactStatus(
                    name=name,
                    read=bool(entry.get("read")),
                    reason=str(entry.get("reason", "")),
                    counts=counts,
                )
            )
        return out

    @property
    def unread(self) -> list[ArtefactStatus]:
        return [a for a in self.artefacts if not a.read]

    @property
    def by_category(self) -> dict:
        return dict(self.summary.get("by_category") or {})

    @property
    def tool_version(self) -> str:
        return str(self.run.get("tool_version", ""))


def _finding_from_json(d: dict) -> Finding:
    interp = d.get("interpretation") or {}
    limits = interp.get("limits") or []
    if isinstance(limits, str):  # tolerate a single string
        limits = [limits]
    return Finding(
        id=str(d.get("id", "")),
        category=str(d.get("category", "")),
        artefacts=tuple(str(a) for a in d.get("artefacts") or ()),
        title=str(d.get("title", "")),
        summary=str(d.get("summary", "")),
        facts=dict(d.get("facts") or {}),
        statement=str(interp.get("statement", "")),
        limits=tuple(str(x) for x in limits),
    )


def iter_jsonl(path: str | Path) -> Iterator[tuple[dict | None, int]]:
    """Yield ``(object, line_number)``; ``object`` is ``None`` for an unreadable line."""
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for number, line in enumerate(fh, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                yield None, number
                continue
            yield (obj if isinstance(obj, dict) else None), number


def load_findings(path: str | Path) -> FindingsDoc:
    """Read a ``findings/1`` file. Raises ``ContractError`` if it is not one.

    A malformed line is an error, not something to skip: a findings file with a
    missing line would read as "nothing found" for that line.
    """
    run: dict | None = None
    summary: dict = {}
    findings: list[Finding] = []
    for obj, number in iter_jsonl(path):
        if obj is None:
            raise ContractError(f"{path}: line {number} is not a JSON object")
        kind = obj.get("record")
        if kind == "run":
            run = obj
        elif kind == "finding":
            findings.append(_finding_from_json(obj))
        elif kind == "summary":
            summary = obj
    if run is None:
        raise ContractError(f"{path}: no run line; not a findings file")
    schema = run.get("schema")
    if schema != FINDINGS_SCHEMA:
        raise ContractError(
            f"{path}: schema {schema!r}, this viewer reads {FINDINGS_SCHEMA!r}"
        )
    return FindingsDoc(run=run, findings=findings, summary=summary)


# ---------------------------------------------------------------------- records


@dataclass(slots=True)
class Record:
    time_ms: float
    timestamp: str
    usn: int
    entry: int
    sequence: int
    parent_entry: int
    parent_sequence: int
    parent_path: str
    path: str
    filename: str
    extension: str
    attributes: str
    reasons: str
    source: str
    in_use: bool | None = None
    file_size: int | None = None
    si_created: str = ""
    si_modified: str = ""
    si_mft_modified: str = ""
    si_accessed: str = ""
    has_ads: bool | None = None
    security_id: int | None = None
    owner: str = ""
    clusters_allocated: str = ""
    si_before_fn: bool | None = None
    entry_reused: bool | None = None
    timestamp_conflict: bool | None = None
    data_kind: str = ""
    first_lcn: int | None = None
    run_count: int | None = None
    clusters: int | None = None
    volume_offset: int | None = None
    disk_offset: int | None = None
    runs: str = ""
    runs_incomplete: bool | None = None
    mft_record_volume_offset: int | None = None

    @property
    def reference(self) -> str:
        """MFT entry and sequence, the way examiners write it: ``entry-sequence``."""
        return f"{self.entry}-{self.sequence}"


def _int(v: Any) -> int:
    try:
        return int(v)
    except (TypeError, ValueError):
        return 0


def _opt_int(v: Any) -> int | None:
    """An integer, or ``None`` for a missing, null or unreadable value."""
    if v is None or isinstance(v, bool):
        return None
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def record_from_json(d: dict) -> Record | None:
    """One ``--jsonl`` line to a ``Record``; ``None`` when it has no usable time."""
    ts = d.get("timestamp")
    ms = parse_time_ms(ts)
    if ms is None:
        return None
    # Paths, reasons and attributes repeat across many records. Interning keeps one
    # copy of each, which cuts memory a lot on large timelines.
    intern = sys.intern
    return Record(
        time_ms=ms,
        timestamp=str(ts),
        usn=_int(d.get("usn")),
        entry=_int(d.get("entry_number")),
        sequence=_int(d.get("sequence_number")),
        parent_entry=_int(d.get("parent_entry_number")),
        parent_sequence=_int(d.get("parent_sequence_number")),
        parent_path=intern(str(d.get("parent_path", ""))),
        path=intern(str(d.get("full_path") or d.get("filename") or "")),
        filename=intern(str(d.get("filename", ""))),
        extension=intern(str(d.get("extension", ""))),
        attributes=intern(str(d.get("file_attributes", ""))),
        reasons=intern(str(d.get("reasons", ""))),
        # Files written before the engine added `source` are all journal records.
        source=intern(str(d.get("source") or "allocated")),
        in_use=d.get("in_use") if isinstance(d.get("in_use"), bool) else None,
        file_size=_opt_int(d.get("file_size")),
        si_created=str(d.get("si_created") or ""),
        si_modified=str(d.get("si_modified") or ""),
        si_mft_modified=str(d.get("si_mft_modified") or ""),
        si_accessed=str(d.get("si_accessed") or ""),
        has_ads=d.get("has_ads") if isinstance(d.get("has_ads"), bool) else None,
        security_id=_opt_int(d.get("security_id")),
        owner=str(d.get("owner") or ""),
        clusters_allocated=str(d.get("clusters_allocated") or ""),
        si_before_fn=d.get("si_before_fn") if isinstance(d.get("si_before_fn"), bool) else None,
        entry_reused=d.get("entry_reused") if isinstance(d.get("entry_reused"), bool) else None,
        timestamp_conflict=d.get("timestamp_conflict")
        if isinstance(d.get("timestamp_conflict"), bool)
        else None,
        data_kind=intern(str(d.get("data_kind") or "")),
        first_lcn=_opt_int(d.get("first_lcn")),
        run_count=_opt_int(d.get("run_count")),
        clusters=_opt_int(d.get("clusters")),
        volume_offset=_opt_int(d.get("volume_offset")),
        disk_offset=_opt_int(d.get("disk_offset")),
        runs=str(d.get("runs") or ""),
        runs_incomplete=d.get("runs_incomplete") if isinstance(d.get("runs_incomplete"), bool) else None,
        mft_record_volume_offset=_opt_int(d.get("mft_record_volume_offset")),
    )


def load_records(path: str | Path) -> tuple[list[Record], int]:
    """Read a ``--jsonl`` timeline. Returns ``(records, skipped)``.

    ``skipped`` counts lines that were unreadable or had no usable timestamp; the
    UI shows it so a dropped line is never silent.
    """
    records: list[Record] = []
    skipped = 0
    for obj, _ in iter_jsonl(path):
        rec = record_from_json(obj) if obj is not None else None
        if rec is None:
            skipped += 1
        else:
            records.append(rec)
    return records, skipped


# --------------------------------------------------------------- analysis plan


@dataclass(frozen=True)
class CaseDetails:
    """Case details for the triage report. Every field is optional."""

    evidence_number: str = ""
    examiner: str = ""
    email: str = ""
    notes: str = ""

    @classmethod
    def from_dict(cls, d: dict) -> "CaseDetails":
        return cls(**{k: str(d.get(k, "") or "").strip() for k in
                      ("evidence_number", "examiner", "email", "notes")})


@dataclass(frozen=True)
class AnalysisOptions:
    output_dir: str
    image: str = ""
    partition: int | None = None  # NTFS index; None = automatic or artifact-only
    detect_timestomping: bool = False
    carve: bool = False
    carve_scope: str = "free"  # "free" | "all"
    include_implausible: bool = False
    report: bool = True
    records: bool = True
    case: CaseDetails = CaseDetails()
    #: Hashes of the image file as computed by the viewer, shown in the report as
    #: supplied. Keys: md5, sha1, sha256.
    hashes: tuple = ()  # ((name, value), ...) so the options stay hashable
    #: Artifact files supplied without an image: ((kind, path), ...). Kind is one
    #: of "mft", "mftmirr", "logfile", "usnjrnl", "sds", "bitmap", "boot".
    #: When non-empty and ``image`` is empty, the run is direct-artifact mode.
    artifacts: tuple = ()


@dataclass(frozen=True)
class RunPaths:
    run_dir: str
    findings: str
    findings_text: str
    records: str
    report: str


def plan_run(opts: AnalysisOptions, now: datetime) -> RunPaths:
    """Where one run writes. A new directory per run, so nothing is overwritten."""
    import socket  # local import keeps the module Qt-free and startup-light

    if opts.image:
        stem = Path(opts.image).name
        stem = "".join(c if c.isalnum() or c in "-._" else "_" for c in stem) or "image"
        part = "auto" if opts.partition is None else f"p{opts.partition}"
        run_dir = Path(opts.output_dir) / f"{stem}-{part}-{now.strftime('%Y%m%d-%H%M%S')}"
    else:
        host = socket.gethostname() or "host"
        host = "".join(c if c.isalnum() or c in "-._" else "_" for c in host) or "host"
        run_dir = Path(opts.output_dir) / f"{host}-{now.strftime('%Y%m%d-%H%M%S')}"
    return RunPaths(
        run_dir=str(run_dir),
        findings=str(run_dir / "findings.jsonl"),
        findings_text=str(run_dir / "findings.txt"),
        records=str(run_dir / "records.jsonl"),
        report=str(run_dir / "triage.html"),
    )


#: artifact kind -> CLI flag, for direct-artifact mode.
ARTIFACT_FLAGS = {
    "mft": "--mft",
    "mftmirr": "--mftmirr",
    "logfile": "--logfile",
    "usnjrnl": "--journal",
    "sds": "--sds",
    "bitmap": "--bitmap",
    "boot": "--boot",
    "i30": "--i30",
}


def build_args(opts: AnalysisOptions, paths: RunPaths) -> list[str]:
    """``ntfs-mode`` arguments for a run (no program name)."""
    if opts.carve_scope not in ("free", "all"):
        raise ValueError(f"unknown carve scope: {opts.carve_scope!r}")

    if opts.image:
        args = ["--image", opts.image]
        if opts.partition is not None:
            args += ["--partition", str(opts.partition)]
    else:
        if not opts.artifacts:
            raise ValueError("no image and no artifacts: nothing to analyse")
        args = []
        for kind, path in opts.artifacts:
            flag = ARTIFACT_FLAGS.get(kind)
            if flag is None:
                raise ValueError(f"unknown artifact kind: {kind!r}")
            args += [flag, path]

    args += ["--findings", paths.findings, "--findings-text", paths.findings_text]
    if opts.records:
        args += ["--jsonl", paths.records]
    if opts.report:
        args += ["--report", paths.report]
        for flag, value in (
            ("--case-evidence", opts.case.evidence_number),
            ("--case-examiner", opts.case.examiner),
            ("--case-email", opts.case.email),
            ("--case-notes", opts.case.notes),
        ):
            if value:
                args += [flag, value]
        hashes = dict(opts.hashes)
        for name in ("md5", "sha1", "sha256"):
            if hashes.get(name):
                args += [f"--hash-{name}", str(hashes[name])]
    if opts.detect_timestomping:
        args.append("--detect-timestomping")
    # Carving needs the image; without one there is nothing to carve.
    if opts.carve and opts.image:
        args += ["--carve-unallocated", "--carve-scope", opts.carve_scope]
    if opts.include_implausible:
        args.append("--include-implausible")
    return args


# --------------------------------------------------------------------- progress

PHASE_LABELS = {
    "extract": "Reading artifacts from the image",
    "parse_usn": "Parsing $UsnJrnl",
    "parse_mft": "Parsing $MFT",
    "mft_join": "Joining journal and $MFT",
    "mftmirr": "Checking $MFTMirr",
    "logfile": "Reading $LogFile",
    "carve": "Carving unallocated space",
    "rewind": "Rebuilding paths",
    "correlate": "Correlating artifacts",
    "output": "Writing results",
}


def expected_phases(opts: AnalysisOptions) -> list[str]:
    """The phases a run is likely to report; an estimate, since some are conditional."""
    if opts.image:
        phases = ["extract", "parse_usn", "parse_mft", "mft_join", "mftmirr", "logfile"]
        if opts.carve:
            phases.append("carve")
    else:
        # No image: nothing to extract, nothing to carve. Just parse what was given.
        phases = ["parse_usn", "parse_mft", "mft_join", "mftmirr", "logfile"]
    phases += ["rewind", "correlate", "output"]
    return phases


class ProgressTracker:
    """Turns engine phase events into a fraction and a label.

    The fraction is an estimate: it counts finished phases against the expected
    list and never reaches 1.0 until ``finish()``.
    """

    def __init__(self, expected: list[str]):
        self._expected = list(expected)
        self._done: set[str] = set()
        self.label = "Starting"

    def update(self, event: dict) -> float:
        phase = event.get("phase")
        state = event.get("state")
        if not isinstance(phase, str):
            return self.fraction
        if state == "start":
            self.label = PHASE_LABELS.get(phase, phase)
        elif state == "done":
            self._done.add(phase)
        return self.fraction

    @property
    def fraction(self) -> float:
        total = max(len(self._expected), len(self._done), 1)
        return min(0.99, len(self._done) / total)

    def finish(self) -> float:
        self.label = "Complete"
        return 1.0


@dataclass
class AnalysisResult:
    paths: RunPaths
    findings: FindingsDoc
    records: list[Record] = field(default_factory=list)
    skipped_records: int = 0
    report_path: str = ""
    #: Whether this run asked for the records file, so the Records tab can say
    #: "switched off" without guessing from a missing file.
    records_requested: bool = True