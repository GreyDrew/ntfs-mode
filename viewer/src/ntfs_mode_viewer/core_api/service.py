# Copyright 2026 Midg.Inc Forensics. Licensed under the Apache License, Version 2.0.
"""What the UI calls. Turns engine output into the models in ``models.py``."""

from __future__ import annotations

import dataclasses
import os
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

from ntfs_mode_viewer.core_api.errors import (
    Cancelled,
    ContractError,
    EngineError,
    EngineUnavailable,
)
from ntfs_mode_viewer.core_api.models import (
    AnalysisOptions,
    AnalysisResult,
    ImageInfo,
    Partition,
    build_args,
    load_findings,
    load_records,
    plan_run,
)

__all__ = ["UsnService", "Cancelled", "EngineError", "EngineUnavailable", "ContractError"]


# ---------------------------------------------------------- artifact detection

#: The artifact kinds the service and the bridge agree on.
_ARTIFACT_KINDS = ("mft", "mftmirr", "logfile", "usnjrnl", "sds", "bitmap", "boot", "i30")


def detect_artifact_type(path: str) -> str | None:
    """Best-effort artifact kind from the file header.

    Returns one of ``_ARTIFACT_KINDS`` or ``None`` when the header matches
    nothing. ``$Bitmap`` has no header and is never detected here; the caller
    must supply its kind explicitly. Never raises on a short or unreadable file —
    a file that cannot be opened is not an artifact.
    """
    try:
        with open(path, "rb") as fh:
            head = fh.read(8192)
    except OSError:
        return None
    if len(head) < 4:
        return None
    if head[:4] == b"INDX":
        return "i30"
    # $MFT and $MFTMirr both start with the FILE record signature.
    if head[:4] == b"FILE":
        return "mft"
    # NTFS boot sector: the OEM ID "NTFS    " sits at offset 3.
    if len(head) >= 11 and head[3:11] == b"NTFS    ":
        return "boot"
    # $LogFile: restart areas begin with RSTR, log record pages with RCRD. Check
    # both at offset 0 and at the first 4 KiB page boundary.
    for off in (0, 4096):
        if head[off:off + 4] in (b"RSTR", b"RCRD"):
            return "logfile"
    # $Secure:$SDS begins with a security descriptor header: revision 1 or 2,
    # then a 16-bit control word. A false positive here is caught by the run.
    if len(head) >= 8 and head[0] in (1, 2):
        if head[2:4] in (b"\x14\x00", b"\x00\x00") or (head[2] & 0x80):
            return "sds"
    # $UsnJrnl:$J: a USN record. Offset 4 is the record length (u32), offset 6
    # the major (2 or 3) and minor (0) version.
    if len(head) >= 8:
        length_le = int.from_bytes(head[4:8], "little")
        major_le = int.from_bytes(head[6:8], "little") & 0xFFFF
        if 0 < length_le <= 65536 and (major_le & 0x00FF) in (2, 3):
            return "usnjrnl"
    return None


def _remove_if_empty(folder: str) -> None:
    """Remove a results folder only if it is empty. ``os.rmdir`` refuses a folder
    with anything in it, so this can never delete output."""
    try:
        os.rmdir(folder)
    except OSError:
        pass


class UsnService:
    """Image inspection, hashing and analysis.

    ``engine`` is the adapter in ``ntfs_mode_viewer.bridge.engine`` by default;
    tests pass a fake with the same functions.

    Artifact mode lives entirely here: the engine is never told about artifacts
    until ``run_analysis`` builds the argv. This keeps the bridge and the Rust
    side unchanged.
    """

    def __init__(self, engine: Any = None, clock: Callable[[], datetime] = datetime.now):
        self._engine = engine
        self._clock = clock
        self._artifacts: dict[str, str] = {}

    @property
    def engine(self) -> Any:
        if self._engine is None:
            from ntfs_mode_viewer.bridge import engine

            self._engine = engine
        return self._engine

    # -- tokens and versions -------------------------------------------------

    def new_cancel_token(self) -> Any:
        return self.engine.new_cancel_token()

    def engine_version(self) -> str:
        return self.engine.engine_version()

    # -- artifacts ------------------------------------------------------------

    def load_artifact(self, kind: str, path: str) -> None:
        """Register an artifact file under ``kind``. Replaces any prior entry.

        Validates ``kind`` and that the file exists. Header detection is separate
        (``detect_and_load``); this method trusts the caller's kind.
        """
        if kind not in _ARTIFACT_KINDS:
            raise EngineError(f"unknown artifact kind: {kind!r}")
        if not os.path.isfile(path):
            raise EngineError(f"not a file: {path}")
        self._artifacts[kind] = path

    def unload_artifact(self, kind: str) -> None:
        self._artifacts.pop(kind, None)

    def clear_artifacts(self) -> None:
        self._artifacts.clear()

    def list_loaded_artifacts(self) -> dict[str, str]:
        """A copy, so callers cannot mutate the service's state by accident."""
        return dict(self._artifacts)

    def detect_and_load(self, path: str) -> str:
        """Detect the artifact kind from the file header and register it.

        Returns the kind. Raises ``EngineError`` when the file is not a
        recognisable NTFS artifact. ``$Bitmap`` cannot be detected; callers use
        ``load_artifact('bitmap', path)`` directly for it.
        """
        kind = detect_artifact_type(path)
        if kind is None:
            raise EngineError(
                f"not a recognisable NTFS artifact: {path}. "
                "Use File > Open Artifact to supply $Bitmap or $Boot explicitly."
            )
        # $MFTMirr and $MFT share the FILE signature. Disambiguate on filename,
        # which is the only signal a bare copy gives.
        if kind == "mft" and "mftmirr" in Path(path).name.lower():
            kind = "mftmirr"
        self.load_artifact(kind, path)
        return kind

    def _check_combinations(self) -> None:
        """Reject artifact combinations the CLI cannot run, before the engine
        gets a chance to fail halfway through.

        Rules:
          * $Bitmap and $Boot must both be supplied, or neither.
          * $MFT requires $J (the rewind algorithm needs the journal). $J alone
            is fine; $MFT alone is not.
        """
        has = self._artifacts
        if ("bitmap" in has) != ("boot" in has):
            missing = "$Boot" if "bitmap" in has else "$Bitmap"
            raise EngineError(
                f"{missing} is required alongside "
                f"{'$Bitmap' if 'bitmap' in has else '$Boot'}. Supply both, or neither."
            )
        if "mft" in has and "usnjrnl" not in has:
            raise EngineError(
                "$MFT was supplied without $UsnJrnl:$J. The rewind algorithm needs "
                "both. Load $UsnJrnl:$J as well, or unload $MFT."
            )

    # -- image ----------------------------------------------------------------

    def inspect_image(self, path: str) -> ImageInfo:
        """Container format and partitions. Reads each NTFS journal: can be slow."""
        if not os.path.isfile(path):
            raise EngineError(f"not a file: {path}")
        fmt = self.engine.detect_format(path)
        partitions = tuple(Partition.from_json(p) for p in self.engine.list_partitions(path))
        return ImageInfo(
            path=path,
            format=str(fmt.get("format", "")),
            description=str(fmt.get("description", "")),
            partitions=partitions,
        )

    def hash_file(
        self, path: str, cancel: Any = None, progress: Callable[[int, int], None] | None = None
    ) -> dict:
        """MD5, SHA-1 and SHA-256 of ``path`` (the file as stored, e.g. the .E01)."""
        return self.engine.compute_hashes(path, cancel=cancel, progress=progress)

    # -- analysis ---------------------------------------------------------------

    def run_analysis(
        self,
        opts: AnalysisOptions,
        on_event: Callable[[dict], None] | None = None,
        on_log: Callable[[str], None] | None = None,
        cancel: Any = None,
    ) -> AnalysisResult:
        """Run the engine and load what it wrote.

        Raises ``Cancelled`` if stopped, ``EngineError`` if the engine failed, and
        ``ContractError`` if its output is not readable. A stopped or failed run
        leaves no empty results folder behind.

        Artifact mode: when ``opts.image`` is empty, the service's loaded
        artifacts are copied into ``opts.artifacts`` so the argv built by
        ``build_args`` is the direct-artifact form. When ``opts.image`` is set,
        it wins and the loaded artifacts are ignored for this run.
        """
        if not opts.output_dir:
            raise EngineError("choose an output folder first")

        if opts.image:
            effective = opts
        else:
            self._check_combinations()
            if not self._artifacts:
                raise EngineError(
                    "no image and no artifacts loaded: nothing to analyse"
                )
            effective = dataclasses.replace(
                opts,
                artifacts=tuple(sorted(self._artifacts.items())),
            )

        paths = plan_run(effective, self._clock())
        try:
            Path(paths.run_dir).mkdir(parents=True, exist_ok=False)
        except FileExistsError:
            raise EngineError(
                f"the results folder already exists: {paths.run_dir}. Start the run again."
            ) from None

        try:
            self.engine.run(build_args(effective, paths), on_event=on_event,
                            on_log=on_log, cancel=cancel)
        except BaseException:
            _remove_if_empty(paths.run_dir)
            raise

        if not Path(paths.findings).is_file():
            _remove_if_empty(paths.run_dir)
            raise EngineError("the analysis finished but wrote no findings file")
        findings = load_findings(paths.findings)
        records, skipped = [], 0
        if effective.records and Path(paths.records).is_file():
            records, skipped = load_records(paths.records)
        report = paths.report if effective.report and Path(paths.report).is_file() else ""
        return AnalysisResult(
            paths=paths,
            findings=findings,
            records=records,
            skipped_records=skipped,
            report_path=report,
            records_requested=effective.records,
        )