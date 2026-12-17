# Copyright 2026 Midg.Inc Forensics. Licensed under the Apache License, Version 2.0.
"""The triage tab: a preview of the HTML report, with the full report in the browser.

The preview extracts the report's body and shows the top of it. Everything from the
report's own <style> block is dropped, because the preview uses the app's theme
instead. The full report, with its own styles, opens in the default browser.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

from PySide6.QtCore import Qt, QUrl
from PySide6.QtGui import QDesktopServices, QTextCursor
from PySide6.QtWidgets import (
    QHBoxLayout, QPushButton, QTextBrowser, QVBoxLayout, QWidget,
)

from ntfs_mode_viewer.ui import theme
from ntfs_mode_viewer.ui.widgets import plain_label

PREVIEW_CHARS = 6000  # enough for the case header, summary and the first claim
BODY_RE = re.compile(r"<body\b[^>]*>(.*?)</body>", re.DOTALL | re.IGNORECASE)


def extract_body(html: str) -> str | None:
    """Everything between <body> and </body>, or None when the report has no body."""
    match = BODY_RE.search(html)
    if not match:
        return None
    return match.group(1)


def human_size(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


class TriageView(QWidget):
    def __init__(self) -> None:
        super().__init__()
        self._path = ""

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        outer.addWidget(plain_label("REPORT PREVIEW", name="section"))

        self._preview = QTextBrowser()
        self._preview.setObjectName("triagePreview")
        self._preview.setOpenLinks(False)
        self._preview.setOpenExternalLinks(False)
        self._preview.setFrameShape(QTextBrowser.Shape.NoFrame)
        self._preview.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self._preview.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self._preview.setTextInteractionFlags(Qt.TextInteractionFlag.NoTextInteraction)
        outer.addWidget(self._preview, 1)

        self._cut_note = plain_label(
            "Preview only. Open in a browser to read the full report.",
            name="cutNote",
        )
        self._cut_note.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._cut_note.setVisible(False)
        outer.addWidget(self._cut_note)

        outer.addSpacing(4)

        band = QWidget()
        band_layout = QVBoxLayout(band)
        band_layout.setContentsMargins(16, 12, 16, 24)
        band_layout.setSpacing(0)
        band_layout.addStretch(1)

        panel = QWidget()
        panel.setObjectName("triagePanel")
        panel.setMinimumHeight(180)
        panel_layout = QVBoxLayout(panel)
        panel_layout.setContentsMargins(24, 20, 24, 24)
        panel_layout.setSpacing(10)


        self._path_label = plain_label("—", name="triagePath", selectable=True, wrap=True)
        self._path_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        panel_layout.addWidget(self._path_label)

       
        self._meta_label = plain_label("", name="triageMeta", selectable=True)
        self._meta_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        panel_layout.addWidget(self._meta_label)

        panel_layout.addSpacing(6)

        # Row: two buttons side by side
        btn_row = QWidget()
        btn_row_layout = QHBoxLayout(btn_row)
        btn_row_layout.setContentsMargins(0, 0, 0, 0)
        btn_row_layout.setSpacing(8)
        btn_row_layout.addStretch(1)

        self._open_btn = QPushButton("Open in Browser")
        self._open_btn.setObjectName("primary")
        self._open_btn.setMinimumHeight(32)
        self._open_btn.setMinimumWidth(160)
        self._open_btn.setEnabled(False)
        self._open_btn.clicked.connect(self._open_in_browser)
        btn_row_layout.addWidget(self._open_btn)

        self._folder_btn = QPushButton("Open File Location")
        self._folder_btn.setMinimumHeight(32)
        self._folder_btn.setMinimumWidth(160)
        self._folder_btn.setEnabled(False)
        self._folder_btn.clicked.connect(self._open_in_folder)
        btn_row_layout.addWidget(self._folder_btn)

        btn_row_layout.addStretch(1)
        panel_layout.addWidget(btn_row)

        band_layout.addWidget(panel)
        band_layout.addStretch(2)
        outer.addWidget(band)

        self._show_empty()

    def set_report(self, path: str) -> None:
        self._path = path
        self._path_label.setText(path)
        self._open_btn.setEnabled(bool(path))
        self._folder_btn.setEnabled(bool(path))
        try:
            html = Path(path).read_text(encoding="utf-8")
            size = Path(path).stat().st_size
        except (OSError, UnicodeDecodeError) as e:
            self._show_preview_error(f"Report could not be read: {e}")
            return
        body = extract_body(html)
        if body is not None:
           t = theme.tokens()
           style = (
             "<style>"
             f"h1{{color:{t.accent};font-family:-apple-system,sans-serif;}}"
             f"h2{{color:{t.accent};font-family:-apple-system,sans-serif;"
             f"font-size:13px;text-transform:uppercase;letter-spacing:0.06em;"
             f"border-bottom:1px solid {t.border};padding-bottom:6px;}}"
             f"table{{border-collapse:collapse;}}"
             f"th{{background:{t.surface_alt};color:{t.text};padding:6px 10px;"
             f"text-align:left;font-family:'SF Mono',monospace;font-size:11px;}}"
             f"td{{padding:6px 10px;border-bottom:1px solid {t.border};"
             f"font-family:'SF Mono',monospace;font-size:11px;}}"
             f"code{{background:{t.surface_alt};color:{t.accent};"
             f"padding:1px 4px;border-radius:2px;}}"
             "</style>"
           )
           body = style + body
        if body is None:
            self._show_preview_error(
                "Report has no <body>; open it in a browser to read it."
            )
            return
        total_chars = len(body)
        truncated = total_chars > PREVIEW_CHARS
        shown = min(PREVIEW_CHARS, total_chars)
        parts = [human_size(size), f"{total_chars:,} chars"]
        if truncated:
            parts.append(f"preview {shown:,}")
        self._meta_label.setText(" · ".join(parts))
        fragment = body[:shown]
        if truncated:
            last_close = fragment.rfind(">")
            if last_close > 0:
                fragment = fragment[:last_close + 1]
        self._preview.setHtml(fragment)
        self._preview.moveCursor(QTextCursor.MoveOperation.Start)
        self._cut_note.setVisible(truncated)

    def clear(self, message: str = "No triage report was written for this run.") -> None:
        self._show_empty(message)

    def _show_empty(self, message: str = "Triage report appears after analysis.") -> None:
        self._path = ""
        self._path_label.setText("—")
        self._meta_label.setText("")
        self._open_btn.setEnabled(False)
        self._folder_btn.setEnabled(False)
        self._cut_note.setVisible(False)
        self._preview.setHtml(
            "<div style='text-align:center;padding:40px 20px;'>%s</div>" % message
        )

    def _show_preview_error(self, message: str) -> None:
        self._path_label.setText(self._path or "—")
        self._meta_label.setText("")
        self._open_btn.setEnabled(bool(self._path))
        self._folder_btn.setEnabled(bool(self._path))
        self._cut_note.setVisible(False)
        self._preview.setHtml(
            "<div style='text-align:center;padding:40px 20px;'>"
            "<p>Could not preview the report.</p>"
            "<p style='font-size:11px;'>%s</p>"
            "<p style='font-size:11px;'>Open in a browser to read it.</p>"
            "</div>" % message
        )

    def _open_in_browser(self) -> None:
        if self._path and Path(self._path).is_file():
            QDesktopServices.openUrl(QUrl.fromLocalFile(self._path))

    def _open_in_folder(self) -> None:
        if not self._path:
            return
        folder = Path(self._path).resolve().parent
        if not folder.is_dir():
            return
        try:
            if sys.platform == "darwin":
                subprocess.Popen(["open", str(folder)], start_new_session=True)
            elif sys.platform == "win32":
                subprocess.Popen(["explorer", str(folder)], close_fds=True)
            else:
                subprocess.Popen(["xdg-open", str(folder)], start_new_session=True)
        except OSError:
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(folder)))
