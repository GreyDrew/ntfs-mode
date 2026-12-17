# Copyright 2026 Midg.Inc Forensics. Licensed under the Apache License, Version 2.0.
"""Entry point: ``ntfs-mode-viewer``."""

from __future__ import annotations

import sys


def main() -> int:
    from PySide6.QtWidgets import QApplication, QMessageBox

    from ntfs_mode_viewer import __version__
    from ntfs_mode_viewer.core_api.errors import EngineUnavailable
    from ntfs_mode_viewer.core_api.service import UsnService
    from ntfs_mode_viewer.ui.main_window import MainWindow
    from ntfs_mode_viewer.ui.widgets import app_icon

    if sys.platform == "win32":
        # Own taskbar identity, so Windows shows this icon and not the Python one.
        try:
            import ctypes

            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(
                "Midg.NtfsModeViewer")
        except (AttributeError, OSError):
            pass

    app = QApplication(sys.argv)
    app.setApplicationName("ntfs-mode viewer")
    app.setApplicationVersion(__version__)
    app.setOrganizationName("Midg.Inc Forensics")
    app.setDesktopFileName("ntfs-mode-viewer")
    app.setWindowIcon(app_icon())

    service = UsnService()
    try:
        service.engine_version()
    except EngineUnavailable as e:
        QMessageBox.critical(None, "Engine not installed", str(e))
        return 1

    window = MainWindow(service)
    window.show()
    if len(sys.argv) > 1:
        window.open_image(sys.argv[1])
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
