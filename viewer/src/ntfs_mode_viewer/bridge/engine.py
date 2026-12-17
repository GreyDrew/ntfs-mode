# Copyright 2026 Midg.Inc Forensics. Licensed under the Apache License, Version 2.0.
"""The only module that imports the native engine (``ntfs_mode_engine``).

Everything the rest of the viewer knows about the engine goes through here: this
module decodes its JSON, turns its exceptions into the viewer's own, and says
clearly when the native module is not installed.
"""

from __future__ import annotations

import json
from typing import Any, Callable

from ntfs_mode_viewer.core_api.errors import (
    Cancelled,
    ContractError,
    EngineError,
    EngineUnavailable,
)

_native: Any = None


def _module() -> Any:
    global _native
    if _native is None:
        try:
            import ntfs_mode_engine  # type: ignore[import-not-found]
        except ImportError as e:
            raise EngineUnavailable(
                "The ntfs-mode engine is not installed. Build it with "
                "`maturin develop --release` in the engine-bridge folder."
            ) from e
        _native = ntfs_mode_engine
    return _native


def _decode(text: str, what: str) -> Any:
    try:
        return json.loads(text)
    except (TypeError, json.JSONDecodeError) as e:
        raise ContractError(f"engine returned unreadable {what}: {e}") from e


def _translate(e: BaseException) -> BaseException:
    """Map the native module's exceptions to the viewer's."""
    name = type(e).__name__
    if name == "AnalysisCancelled":
        return Cancelled(str(e))
    if isinstance(e, EngineError | Cancelled):
        return e
    return EngineError(str(e))


def _call(fn: Callable, *args: Any, **kwargs: Any) -> Any:
    try:
        return fn(*args, **kwargs)
    except (KeyboardInterrupt, SystemExit):
        raise
    except BaseException as e:
        # A Rust panic arrives as pyo3's PanicException, which derives from
        # BaseException. Report it as an error instead of letting it end the thread.
        if type(e).__name__ == "PanicException":
            raise EngineError(f"the engine hit an internal error: {e}") from e
        if not isinstance(e, Exception):
            raise
        raise _translate(e) from e


def new_cancel_token() -> Any:
    return _module().CancelToken()


def engine_version() -> str:
    return str(_module().version())


def detect_format(path: str) -> dict:
    return _decode(_call(_module().detect_format, path), "format")


def list_partitions(path: str) -> list:
    return _decode(_call(_module().list_partitions, path), "partitions")


def compute_hashes(path: str, cancel: Any = None, progress: Callable | None = None) -> dict:
    return _decode(
        _call(_module().compute_hashes, path, cancel=cancel, progress=progress), "hashes"
    )


def run(
    args: list[str],
    on_event: Callable[[dict], None] | None = None,
    on_log: Callable[[str], None] | None = None,
    cancel: Any = None,
) -> None:
    def forward(text: str) -> None:
        if on_event is not None:
            on_event(_decode(text, "event"))

    _call(_module().run, args, on_event=forward, on_log=on_log, cancel=cancel)
