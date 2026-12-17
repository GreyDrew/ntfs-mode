# Copyright 2026 Midg.Inc Forensics. Licensed under the Apache License, Version 2.0.
"""Background work. Each worker owns one job and reports through signals only."""

from __future__ import annotations

import time
import traceback

from PySide6.QtCore import QThread, Signal

from ntfs_mode_viewer.core_api.errors import Cancelled
from ntfs_mode_viewer.core_api.models import AnalysisOptions


class _Worker(QThread):
    failed = Signal(str)
    trace = Signal(str)  # full traceback, for the log
    cancelled = Signal()

    def __init__(self, service):
        super().__init__()
        self._service = service
        self._token = service.new_cancel_token()

    def cancel(self) -> None:
        self._token.cancel()

    def run(self) -> None:  # QThread entry point
        try:
            self._work()
        except Cancelled:
            self.cancelled.emit()
        except Exception as e:  # reported, never swallowed
            self.trace.emit(traceback.format_exc())
            self.failed.emit(str(e) or type(e).__name__)

    def _work(self) -> None:
        raise NotImplementedError


class InspectWorker(_Worker):
    """The engine call cannot be interrupted. A stopped inspect finishes in the
    background and the window ignores its result."""

    done = Signal(object)

    def __init__(self, service, path: str):
        super().__init__(service)
        self._path = path

    def _work(self) -> None:
        self.done.emit(self._service.inspect_image(self._path))


class HashWorker(_Worker):
    # A 0-100 percentage, never the byte counts: a 2 GB+ image overflows a 32-bit
    # Signal(int) and the progress display oscillates instead of advancing.
    progress = Signal(int)
    done = Signal(dict)

    def __init__(self, service, path: str):
        super().__init__(service)
        self._path = path

    def _work(self) -> None:
        last = [-1]

        def report(done: int, total: int) -> None:
            pct = min(100, done * 100 // total) if total else 0
            if pct != last[0]:  # one signal per percent, not one per block
                last[0] = pct
                self.progress.emit(pct)

        result = self._service.hash_file(self._path, cancel=self._token, progress=report)
        self.done.emit(result)


class AnalysisWorker(_Worker):
    event = Signal(dict)
    log = Signal(str)
    done = Signal(object)

    def __init__(self, service, options: AnalysisOptions):
        super().__init__(service)
        self._options = options

    def _work(self) -> None:
        last = [0.0]

        def forward(ev: dict) -> None:
            now = time.monotonic()  # phase changes always pass; chatter is limited to 20/s
            if ev.get("state") in ("start", "done") or now - last[0] >= 0.05:
                last[0] = now
                self.event.emit(ev)

        result = self._service.run_analysis(
            self._options, on_event=forward, on_log=self.log.emit, cancel=self._token,
        )
        self.done.emit(result)
