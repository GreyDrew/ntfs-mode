# Copyright 2026 Midg.Inc Forensics. Licensed under the Apache License, Version 2.0.
"""Errors the viewer raises. Defined here so the UI never imports the engine."""


class EngineError(Exception):
    """The engine could not do what was asked; the message says why."""


class EngineUnavailable(EngineError):
    """The native engine module is not installed in this Python environment."""


class Cancelled(Exception):
    """The user stopped the work. Not a failure."""


class ContractError(EngineError):
    """A file the engine wrote is not in the format this viewer understands."""
