# Copyright 2026 Midg.Inc Forensics. Licensed under the Apache License, Version 2.0.
"""Small helpers shared by the views."""

from __future__ import annotations

import sys
from pathlib import Path

from PySide6.QtCore import QEvent, QPointF, QRectF, QSize, Qt
from PySide6.QtGui import QColor, QFontMetrics, QIcon, QPainter, QPen, QPolygonF
from PySide6.QtWidgets import QLabel, QSizePolicy, QWidget

from ntfs_mode_viewer.ui import theme

def resources_dir() -> Path:
    """Folder holding the bundled images (icon, support QR). Frozen builds keep it
    beside the executable; otherwise it is inside the package, so it is also there
    after a plain ``pip install``."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent / "resources"
    return Path(__file__).resolve().parent / "resources"


def app_icon() -> QIcon:
    """The application icon, or an empty icon if the file is missing."""
    path = resources_dir() / "icon.png"
    return QIcon(str(path)) if path.is_file() else QIcon()


#: A shape per record source, so color is never the only cue.
SOURCE_GLYPH = {"allocated": "●", "carved": "■", "ghost": "◆"}


def plain_label(text: str = "", *, name: str = "", wrap: bool = False,
                selectable: bool = False) -> QLabel:
    """A label that never interprets its text as markup.

    ``QLabel`` guesses rich text from its content. Paths and file names come from
    evidence and can contain anything, so every label that may show them is forced
    to plain text.
    """
    label = QLabel(text)
    label.setTextFormat(Qt.TextFormat.PlainText)
    label.setWordWrap(wrap)
    if name:
        label.setObjectName(name)
    if selectable:
        label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
    return label


def banner(text: str, kind: str = "info") -> QLabel:
    label = plain_label(text, wrap=True)
    set_banner(label, text, kind)
    return label


def set_banner(label: QLabel, text: str, kind: str) -> None:
    """``kind`` is "info", "warn", "ok" or "error"."""
    label.setText(text)
    label.setProperty("banner", kind)
    # A changed property is only picked up by the stylesheet after a re-polish.
    label.style().unpolish(label)
    label.style().polish(label)


def toolbar() -> QWidget:
    w = QWidget()
    w.setObjectName("toolbar")
    return w


def draw_marker(p: QPainter, source: str, x: float, y: float, color,
                outline=None, r: float = 4.5) -> None:
    """One event marker: circle (allocated), square (carved) or diamond (ghost)."""
    p.setBrush(QColor(color))
    p.setPen(QPen(QColor(outline), 1) if outline is not None else Qt.PenStyle.NoPen)
    if source == "carved":
        p.drawRect(QRectF(x - r * 0.85, y - r * 0.85, r * 1.7, r * 1.7))
    elif source == "ghost":
        d = r * 1.25
        p.drawPolygon(QPolygonF([QPointF(x, y - d), QPointF(x + d, y),
                                 QPointF(x, y + d), QPointF(x - d, y)]))
    else:
        p.drawEllipse(QPointF(x, y), r, r)


class SourceLegend(QWidget):
    """One marker and name per record source, in the colors the timeline uses."""

    GAP = 18

    def __init__(self, sources) -> None:
        super().__init__()
        self._sources = tuple(sources)
        self.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)

    def sizeHint(self) -> QSize:
        fm = QFontMetrics(self.font())
        width = sum(16 + fm.horizontalAdvance(s) + self.GAP for s in self._sources)
        return QSize(width, fm.height() + 6)

    def changeEvent(self, e) -> None:
        if e.type() == QEvent.Type.FontChange:
            self.updateGeometry()
        super().changeEvent(e)

    def paintEvent(self, _event) -> None:
        tk = theme.tokens()
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        fm = p.fontMetrics()
        x, mid = 0.0, self.height() / 2
        for s in self._sources:
            draw_marker(p, s, x + 6, mid, tk.source_color(s), QColor(tk.surface_alt))
            p.setPen(QColor(tk.text))
            p.drawText(QPointF(x + 16, mid + (fm.ascent() - fm.descent()) / 2), s)
            x += 16 + fm.horizontalAdvance(s) + self.GAP
        p.end()