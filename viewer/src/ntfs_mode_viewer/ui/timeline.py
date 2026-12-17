# Copyright 2026 Midg.Inc Forensics. Licensed under the Apache License, Version 2.0.
"""The timeline tab.

One canvas draws a sticky time ruler, an optional findings lane and one row per path,
with events placed by time. An overview strip above it shows the whole span and the
window being viewed, stacked by source. The maths (grouping, ticks, zoom limits,
coverage, operation classes) lives in ``core_api.timeline`` and is tested there.

What the view says about itself, so it can be read as evidence:
  * times are USN record timestamps in UTC;
  * shaded areas lie outside the span the live $UsnJrnl covers (first to last
    allocated record), so anything plotted there was recovered from elsewhere;
  * marker shape is the record source, the mark inside it is the operation
    (x delete, + create, = rename);
  * the note under the canvas says how many paths and events are not drawn;
  * the findings lane places findings that carry a time, and a click opens the
    finding on the Findings tab.

Controls: wheel scrolls rows, Ctrl (Command on macOS) + wheel zooms about the pointer,
Shift + wheel or a sideways scroll pans, drag pans, click pins an event, arrow keys
pan (up/down scroll rows), +/- zoom, Home fits everything. Double-click the overview
to fit. Hovering the overview shows the count and range of the bar under the pointer.
"""

from __future__ import annotations

import math
from bisect import bisect_left, bisect_right

from PySide6.QtCore import QEvent, QPointF, QRectF, QSize, Qt, QTimer, Signal
from PySide6.QtGui import (
    QBrush, QColor, QFont, QFontMetrics, QFontMetricsF, QKeyEvent, QKeySequence, QPainter,
    QPen, QPolygonF,
)
from PySide6.QtWidgets import (
    QApplication, QComboBox, QHBoxLayout, QLabel, QLineEdit, QPushButton, QScrollBar,
    QSizePolicy, QToolTip, QVBoxLayout, QWidget,
)

from ntfs_mode_viewer.core_api import timeline as tl
from ntfs_mode_viewer.core_api.models import SOURCES, Record
from ntfs_mode_viewer.ui import theme
from ntfs_mode_viewer.ui.widgets import SourceLegend, draw_marker, plain_label, toolbar

GUTTER = 240
RULER_H = 26
ROW_H = 26
LANE_H = 22        # findings lane
HIT_PX = 7
THIN_PX = 4
OVERVIEW_MIN = 150  # the histogram never gets shorter than this ...
OVERVIEW_MAX = 320  # ... nor taller; in between it takes a share of the free height
FINE_BUCKETS = 600
BAR_PX = 12        # target width of one overview bar, gap included
BAR_GAP = 2.0
PAD = 8

#: "Ctrl+" on Windows/Linux, the Command symbol on macOS: what zooms the wheel.
_MOD = QKeySequence("Ctrl+A").toString(QKeySequence.SequenceFormat.NativeText)[:-1]

OP_LABEL = {
    "create": "created", "delete": "deleted", "rename": "renamed",
    "write": "data written", "security": "security changed", "other": "other",
}
OP_FILTER = (("All operations", ""), ("Created", "create"), ("Deleted", "delete"),
             ("Renamed", "rename"), ("Data written", "write"),
             ("Security changed", "security"), ("Other / close only", "other"))
SOURCE_NOTE = {
    "carved": " (carved from unallocated space)",
    "ghost": " (only in $LogFile, not in $UsnJrnl)",
}
LIMITS = ((20, "Top 20 paths"), (40, "Top 40 paths"), (100, "Top 100 paths"),
          (250, "Top 250 paths"), (0, "All paths"))


def _as_color(value) -> QColor:
    """A theme value that may be a QColor or a QBrush, as a QColor."""
    return QColor(value.color()) if isinstance(value, QBrush) else QColor(value)


def _draw_op(p: QPainter, op: str, x: float, y: float, color: QColor) -> None:
    """The operation mark drawn inside an event marker."""
    r = 2.2
    if op not in ("delete", "create", "rename"):
        return
    p.setPen(QPen(color, 1.4))
    if op == "delete":
        p.drawLine(QPointF(x - r, y - r), QPointF(x + r, y + r))
        p.drawLine(QPointF(x - r, y + r), QPointF(x + r, y - r))
    elif op == "create":
        p.drawLine(QPointF(x - r, y), QPointF(x + r, y))
        p.drawLine(QPointF(x, y - r), QPointF(x, y + r))
    else:
        p.drawLine(QPointF(x - r, y - 1.2), QPointF(x + r, y - 1.2))
        p.drawLine(QPointF(x - r, y + 1.2), QPointF(x + r, y + 1.2))


class OverviewStrip(QWidget):
    """Stacked histogram of every event per source, with the visible window drawn
    over it. Each stack segment uses the source's theme color, so it re-colors when
    the theme changes. Hover shows the bucket's range and counts; click jumps the
    canvas window to that bucket. Areas outside the journal's coverage are shaded."""

    view_changed = Signal(float, float)

    def __init__(self) -> None:
        super().__init__()
        self.setMinimumHeight(OVERVIEW_MIN)
        self.setMaximumHeight(OVERVIEW_MAX)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        self.setMouseTracking(True)
        self._counts: dict[str, list[int]] = {}
        self._lo = self._hi = 0.0
        self._start = self._end = 0.0
        self._coverage: tuple[float, float] | None = None
        self._drag: tuple[str, float, float, float] | None = None
        self._hover_idx: int | None = None
        # Cache of the merged bars so paint and hover agree exactly.
        self._bars_totals: list[int] = []
        self._bars_per_source: dict[str, list[int]] = {}
        self._bars_count: int = 0
        self._bars_width: int = 0

    def set_data(self, counts: dict[str, list[int]], lo: float, hi: float) -> None:
        self._counts = counts
        self._lo, self._hi = lo, hi
        self._start, self._end = lo, hi
        self._rebuild_bars()
        self.update()

    def set_coverage(self, coverage: tuple[float, float] | None) -> None:
        self._coverage = coverage
        self.update()

    def set_view(self, start: float, end: float) -> None:
        self._start, self._end = start, end
        self.update()

    def resizeEvent(self, e) -> None:
        self._rebuild_bars()
        super().resizeEvent(e)

    def _rebuild_bars(self) -> None:
        if not self._counts:
            self._bars_totals = []
            self._bars_per_source = {}
            self._bars_count = 0
            self._bars_width = int(self.width())
            return
        bars = max(1, min(
            max(len(v) for v in self._counts.values()) if self._counts else 1,
            int((self.width() - 2 * PAD) // BAR_PX),
        ))
        totals, per = tl.bucket_counts(self._counts, bars, SOURCES)
        self._bars_totals = totals
        self._bars_per_source = per
        self._bars_count = len(totals)
        self._bars_width = int(self.width())

    def _x(self, t: float) -> float:
        span = max(self._hi - self._lo, 1.0)
        return PAD + (t - self._lo) / span * (self.width() - 2 * PAD)

    def _t(self, x: float) -> float:
        span = max(self._hi - self._lo, 1.0)
        return self._lo + (x - PAD) / max(self.width() - 2 * PAD, 1) * span

    def _bar_index_at(self, x: float) -> int | None:
        if self._bars_count <= 0:
            return None
        span = max(self.width() - 2 * PAD, 1)
        rel = (x - PAD) / span
        if rel < 0.0 or rel >= 1.0:
            return None
        return min(self._bars_count - 1, int(rel * self._bars_count))

    def paintEvent(self, _event) -> None:
        tk = theme.tokens()
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.fillRect(self.rect(), QColor(tk.surface_alt))

        # Ensure the cache matches the current width even before the first resize
        # event fires (Qt sometimes paints before resize).
        if self._bars_width != int(self.width()) or (
            self._counts and self._bars_count == 0
        ):
            self._rebuild_bars()

        totals = self._bars_totals
        per_source = self._bars_per_source
        axis_h = 14 if self._counts else 0

        if totals:
            peak = max(totals) or 1
            bar_w = (self.width() - 2 * PAD) / len(totals)
            base = self.height() - axis_h - 4.0
            usable = base - 6.0
            x0, x1 = self._x(self._start), self._x(self._end)

            # Outside the journal's coverage: shaded, so recovered records read as such.
            if self._coverage is not None:
                shade = QColor(tk.text)
                shade.setAlpha(24)
                cx0 = max(PAD, min(self._x(self._coverage[0]), self.width() - PAD))
                cx1 = max(PAD, min(self._x(self._coverage[1]), self.width() - PAD))
                if cx0 > PAD:
                    p.fillRect(QRectF(PAD, 0, cx0 - PAD, base), shade)
                if cx1 < self.width() - PAD:
                    p.fillRect(QRectF(cx1, 0, self.width() - PAD - cx1, base), shade)

            p.setPen(Qt.PenStyle.NoPen)
            for g, total in enumerate(totals):
                if not total:
                    continue
                left = PAD + g * bar_w
                height = max(3.0, math.sqrt(total / peak) * usable)
                bottom = base
                highlight = g == self._hover_idx
                for src in SOURCES:
                    c = per_source.get(src, [])
                    n = c[g] if g < len(c) else 0
                    if not n:
                        continue
                    seg = height * (n / total)
                    color = QColor(tk.source_color(src))  # a copy: setAlpha must not leak
                    inside = x0 <= left + bar_w / 2 <= x1
                    color.setAlpha(240 if highlight else (230 if inside else 110))
                    p.setBrush(color)
                    p.drawRect(QRectF(left + BAR_GAP / 2, bottom - seg,
                                      max(bar_w - BAR_GAP, 3.0), seg))
                    bottom -= seg

            # Visible-window outline
            fill = QColor(tk.text)
            fill.setAlpha(36)
            p.setBrush(fill)
            p.setPen(QPen(QColor(tk.text), 1.5))
            p.drawRect(QRectF(x0, 1.5, max(x1 - x0, 4.0), base - 1.5))
            p.setBrush(QColor(tk.text))
            p.setPen(Qt.PenStyle.NoPen)
            for gx in (x0, x1):
                p.drawRoundedRect(
                    QRectF(gx - 2, (base) / 2 - 10, 4, 20), 2, 2,
                )

            # X-axis labels along the bottom, at nice tick positions on the FULL span.
            if self._hi > self._lo:
                mono = QFont(self.font())
                mono.setFamilies(["Menlo", "Consolas", "DejaVu Sans Mono", "monospace"])
                p.setFont(mono)
                label_font = QFont(mono)
                label_font.setPointSizeF(max(8.0, mono.pointSizeF() - 2.0))
                p.setFont(label_font)
                fm = QFontMetricsF(label_font)
                # Fit at most one label per ~80 px so they do not crowd.
                wanted = max(2, int((self.width() - 2 * PAD) // 80))
                ticks = tl.nice_ticks(self._lo, self._hi, wanted)
                p.setPen(QColor(tk.muted))
                for t, label in ticks:
                    x = self._x(t)
                    if x < PAD - 1 or x > self.width() - PAD + 1:
                        continue
                    # Right-align the last label so it does not clip off the strip.
                    if x > self.width() - 60:
                        tw = fm.horizontalAdvance(label)
                        p.drawText(QPointF(x - tw, self.height() - 3), label)
                    else:
                        p.drawText(QPointF(x + 3, self.height() - 3), label)
                # Restore default painter font for the tooltip.
                p.setFont(mono)

            # Hover tooltip: painted in place so no separate widget is needed.
            if self._hover_idx is not None and self._hover_idx < len(totals):
                idx = self._hover_idx
                s, e = tl.bucket_bounds(idx, len(totals), self._lo, self._hi)
                per_here = {
                    src: (per_source.get(src, [])[idx]
                          if idx < len(per_source.get(src, [])) else 0)
                    for src in SOURCES
                }
                text = tl.bucket_hover_text(s, e, totals[idx], per_here, SOURCES)
                tw = QFontMetricsF(self.font()).horizontalAdvance(text)
                bw = min(tw + 16, self.width() - 2 * PAD)
                # Centre over the hovered bar, clamped to the strip.
                cx = PAD + (idx + 0.5) * bar_w
                bx = max(PAD, min(cx - bw / 2, self.width() - PAD - bw))
                by = max(2.0, base - 26)
                bg = QColor(tk.text)
                bg.setAlpha(230)
                p.setBrush(bg)
                p.setPen(Qt.PenStyle.NoPen)
                p.drawRoundedRect(QRectF(bx, by, bw, 20), 3, 3)
                p.setPen(QColor(tk.surface))
                p.drawText(QRectF(bx, by, bw, 20),
                           int(Qt.AlignmentFlag.AlignCenter.value), text)
        p.end()

    def _mode(self, x: float) -> str:
        x0, x1 = self._x(self._start), self._x(self._end)
        if abs(x - x0) <= HIT_PX:
            return "left"
        if abs(x - x1) <= HIT_PX:
            return "right"
        return "move" if x0 < x < x1 else "jump"

    def mousePressEvent(self, e) -> None:
        if not self._counts or e.button() != Qt.MouseButton.LeftButton:
            return
        x = e.position().x()
        mode = self._mode(x)
        if mode == "jump":
            # Snap the new window centre to the bar under the cursor, so a click
            # on a bar centres that bar rather than the raw pixel.
            idx = self._bar_index_at(x)
            if idx is not None and self._bars_count > 0:
                bar_w = (self.width() - 2 * PAD) / self._bars_count
                centre_px = PAD + (idx + 0.5) * bar_w
                centre_t = self._t(centre_px)
            else:
                centre_t = self._t(x)
            half = (self._end - self._start) / 2
            self._emit(*tl.clamp_view(centre_t - half, centre_t + half,
                                      self._lo, self._hi))
            mode = "move"
        self._drag = (mode, x, self._start, self._end)

    def mouseDoubleClickEvent(self, _e) -> None:
        if self._counts:
            self._emit(self._lo, self._hi)

    def mouseMoveEvent(self, e) -> None:
        x = e.position().x()
        if self._drag is None:
            # Track the bar under the pointer for both cursor and tooltip.
            new_idx = self._bar_index_at(x)
            if new_idx != self._hover_idx:
                self._hover_idx = new_idx
                self.update()
            cur = {"left": Qt.CursorShape.SizeHorCursor, "right": Qt.CursorShape.SizeHorCursor,
                   "move": Qt.CursorShape.OpenHandCursor}.get(self._mode(x),
                                                              Qt.CursorShape.ArrowCursor)
            self.setCursor(cur)
            return
        mode, x0, s0, e0 = self._drag
        dt = self._t(x) - self._t(x0)
        if mode == "move":
            self._emit(*tl.clamp_view(s0 + dt, e0 + dt, self._lo, self._hi))
        elif mode == "left":
            self._emit(*tl.clamp_view(min(s0 + dt, e0 - tl.MIN_VIEW_MS), e0, self._lo, self._hi))
        else:
            self._emit(*tl.clamp_view(s0, max(e0 + dt, s0 + tl.MIN_VIEW_MS), self._lo, self._hi))

    def leaveEvent(self, e) -> None:
        if self._hover_idx is not None:
            self._hover_idx = None
            self.update()
        super().leaveEvent(e)

    def mouseReleaseEvent(self, _e) -> None:
        self._drag = None

    def _emit(self, start: float, end: float) -> None:
        self._start, self._end = start, end
        self.update()
        self.view_changed.emit(start, end)


class TimelineCanvas(QWidget):
    view_changed = Signal(float, float)
    hovered = Signal(object)
    pinned = Signal(object)
    finding_clicked = Signal(str)
    regrouped = Signal()
    rows_changed = Signal(int, int, int)  # total rows, rows that fit, first row shown

    def __init__(self) -> None:
        super().__init__()
        self.setMinimumHeight(RULER_H + ROW_H * 6)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        self.setMouseTracking(True)
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self._times: list[float] = []
        self._records: list[Record] = []
        self._lo = self._hi = self._start = self._end = 0.0
        self._rows: list[tuple[str, list[Record], int]] = []
        self._row_offset = 0
        self._limit = 40
        self._pinned: Record | None = None
        self._hover: Record | None = None
        self._pan: tuple[float, float, float] | None = None
        self._moved = False
        self._marks: list[tl.FindingMark] = []
        self._coverage: tuple[float, float] | None = None
        self._cursor_x: float | None = None
        self._tip_key: object = None
        self._wheel_acc = 0
        #: (paths drawn, paths in view, events in paths not drawn, markers merged)
        self.path_stats: tuple[int, int, int, int] = (0, 0, 0, 0)
        self._timer = QTimer(self)
        self._timer.setSingleShot(True)
        self._timer.setInterval(60)
        self._timer.timeout.connect(self._regroup)

    # ------------------------------------------------------------------ data

    def set_records(self, records: list[Record], bounds: tuple[float, float] | None = None,
                    keep_view: bool = False) -> None:
        """Show ``records``. ``bounds`` fixes the full span (so filtering does not move
        the axis); ``keep_view`` keeps the current window instead of fitting."""
        self._records = sorted(records, key=lambda r: r.time_ms)
        self._times = [r.time_ms for r in self._records]
        found = bounds or tl.time_bounds(self._records)
        self._lo, self._hi = found if found else (0.0, 0.0)
        if keep_view and self._end > self._start:
            self._start, self._end = tl.clamp_view(self._start, self._end, self._lo, self._hi)
        else:
            self._start, self._end = self._lo, self._hi
        self._pinned = self._hover = None
        self._row_offset = 0
        self._regroup()

    def set_coverage(self, coverage: tuple[float, float] | None) -> None:
        self._coverage = coverage
        self.update()

    def set_marks(self, marks: list[tl.FindingMark]) -> None:
        self._marks = list(marks)
        self._regroup()

    @property
    def bounds(self) -> tuple[float, float]:
        return self._lo, self._hi

    @property
    def view(self) -> tuple[float, float]:
        return self._start, self._end

    @property
    def times(self) -> list[float]:
        return self._times

    @property
    def total(self) -> int:
        return len(self._records)

    @property
    def records(self) -> list[Record]:
        return self._records

    def set_limit(self, n: int) -> None:
        self._limit = n
        self._regroup()

    def set_view(self, start: float, end: float, notify: bool = True) -> None:
        self._start, self._end = tl.clamp_view(start, end, self._lo, self._hi)
        self._timer.start()
        self.update()
        if notify:
            self.view_changed.emit(self._start, self._end)

    def set_row_offset(self, n: int) -> None:
        limit = max(0, len(self._rows) - self._rows_fit())
        n = max(0, min(limit, n))
        if n != self._row_offset:
            self._row_offset = n
            self._emit_rows()
            self.update()

    def visible_count(self) -> int:
        return bisect_right(self._times, self._end) - bisect_left(self._times, self._start)

    # -------------------------------------------------------------- grouping

    def _thin(self, events: list[Record]) -> list[Record]:
        if len(events) <= int(self._plot_w() // THIN_PX) * 3:
            return events
        scale = self._plot_w() / max(self._end - self._start, 1.0)
        seen: set[tuple[int, str]] = set()
        out = []
        for r in events:
            key = (int((r.time_ms - self._start) * scale // THIN_PX), r.source)
            if key not in seen or r is self._pinned:
                seen.add(key)
                out.append(r)
        return out

    def _regroup(self) -> None:
        a, b = bisect_left(self._times, self._start), bisect_right(self._times, self._end)
        grouped = tl.group_by_path_ex(self._records[a:b], self._start, self._end, self._limit)
        self._rows = [(path, self._thin(ev), len(ev)) for path, ev in grouped.groups]
        merged = sum(total - len(ev) for _, ev, total in self._rows)
        self.path_stats = (len(grouped.groups), grouped.total_paths,
                           grouped.hidden_events, merged)
        self._row_offset = min(self._row_offset, max(0, len(self._rows) - 1))
        self._emit_rows()
        self.update()
        self.regrouped.emit()

    def _emit_rows(self) -> None:
        self.rows_changed.emit(len(self._rows), self._rows_fit(), self._row_offset)

    def pin(self, rec: Record | None) -> None:
        self._pinned = rec
        self.update()

    # -------------------------------------------------------------- geometry

    def _plot_w(self) -> float:
        return max(self.width() - GUTTER - 12, 1.0)

    def _x(self, t: float) -> float:
        return GUTTER + (t - self._start) / max(self._end - self._start, 1.0) * self._plot_w()

    def _t(self, x: float) -> float:
        return self._start + (x - GUTTER) / self._plot_w() * max(self._end - self._start, 1.0)

    def _row_h(self) -> int:
        return max(ROW_H, int(QFontMetricsF(self.font()).height()) + 10)

    def _ruler_h(self) -> int:
        return max(RULER_H, int(QFontMetricsF(self.font()).height()) + 12)

    def _lane_h(self) -> int:
        return LANE_H if self._marks else 0

    def _rows_top(self) -> int:
        return self._ruler_h() + self._lane_h()

    def _rows_fit(self) -> int:
        return max(1, int((self.height() - self._rows_top()) // self._row_h()))

    def resizeEvent(self, e) -> None:
        self._timer.start()
        super().resizeEvent(e)

    # ----------------------------------------------------------------- paint

    def paintEvent(self, _event) -> None:
        tk = theme.tokens()
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.fillRect(self.rect(), QColor(tk.surface))
        mono = QFont(self.font())
        mono.setFamilies(["Menlo", "Consolas", "DejaVu Sans Mono", "monospace"])
        fm = QFontMetricsF(mono)
        p.setFont(mono)
        border, muted, text = QColor(tk.border), QColor(tk.muted), QColor(tk.text)
        ruler, rh = self._ruler_h(), self._row_h()
        top0 = self._rows_top()

        if not self._rows:
            p.setPen(muted)
            if self._records:
                msg = "No events in the visible range."
            elif self._times or self._hi > self._lo:
                msg = "No events match the current filters."
            else:
                msg = "No events. Run an analysis to see the timeline."
            p.drawText(self.rect(), Qt.AlignmentFlag.AlignCenter, msg)
            p.end()
            return

        first = self._row_offset
        visible = self._rows[first:first + self._rows_fit() + 1]
        stripe = QColor(tk.surface_alt)
        stripe.setAlpha(140)
        for i in range(len(visible)):
            if (first + i) % 2:
                p.fillRect(QRectF(0, top0 + i * rh, self.width(), rh), stripe)

        # Outside the journal's coverage: shaded, with the edges labelled.
        if self._coverage is not None:
            c0, c1 = self._coverage
            shade = QColor(text)
            shade.setAlpha(20)
            body_h = self.height() - ruler
            x0 = max(float(GUTTER), min(float(self.width()), self._x(c0)))
            x1 = max(float(GUTTER), min(float(self.width()), self._x(c1)))
            if c0 > self._start:
                p.fillRect(QRectF(GUTTER, ruler, x0 - GUTTER, body_h), shade)
            if c1 < self._end:
                p.fillRect(QRectF(x1, ruler, self.width() - x1, body_h), shade)
            p.setPen(QPen(muted, 1, Qt.PenStyle.DashLine))
            small = QFont(mono)
            small.setPointSizeF(max(7.5, mono.pointSizeF() - 1.5))
            for t, label, left in ((c0, "journal starts", True), (c1, "journal ends", False)):
                if self._start < t < self._end:
                    x = self._x(t)
                    p.drawLine(QPointF(x, ruler), QPointF(x, self.height()))
                    p.setFont(small)
                    w = QFontMetricsF(small).horizontalAdvance(label)
                    p.setPen(muted)
                    p.drawText(QPointF(x + 4 if left else x - 4 - w, top0 + 12), label)
                    p.setFont(mono)
                    p.setPen(QPen(muted, 1, Qt.PenStyle.DashLine))

        label_w = fm.horizontalAdvance("0000-00-00") + 24
        ticks = tl.nice_ticks(self._start, self._end, max(2, int(self._plot_w() // label_w)))
        for t, label in ticks:
            x = self._x(t)
            p.setPen(QPen(border, 1))
            p.drawLine(QPointF(x, ruler), QPointF(x, self.height()))
            p.setPen(muted)
            p.drawText(QPointF(x + 4, ruler - 9), label)

        # Findings lane
        if self._marks:
            lane_top = ruler
            p.setPen(muted)
            shown = [m for m in self._marks if self._start <= m.time_ms <= self._end]
            p.drawText(QPointF(10, lane_top + LANE_H / 2 + (fm.ascent() - fm.descent()) / 2),
                       f"Findings in view: {len(shown)}")
            p.save()
            p.setClipRect(QRectF(GUTTER, lane_top, self.width() - GUTTER, LANE_H))
            for m in shown:
                x = self._x(m.time_ms)
                p.setBrush(_as_color(tk.family_color(m.category)))
                p.setPen(QPen(QColor(tk.surface), 1))
                p.drawPolygon(QPolygonF([QPointF(x - 5, lane_top + 4), QPointF(x + 5, lane_top + 4),
                                         QPointF(x, lane_top + LANE_H - 3)]))
            p.restore()
            p.setPen(QPen(border, 1))
            p.drawLine(QPointF(0, top0 - 0.5), QPointF(self.width(), top0 - 0.5))

        p.save()
        p.setClipRect(QRectF(0, top0, self.width(), self.height() - top0))
        outline = QColor(tk.surface)
        pin_x = None
        for i, (path, events, total) in enumerate(visible):
            top = top0 + i * rh
            mid = top + rh / 2
            base_y = mid + (fm.ascent() - fm.descent()) / 2
            p.setPen(QPen(border, 1))
            p.drawLine(QPointF(0, top + rh - 0.5), QPointF(self.width(), top + rh - 0.5))
            name = path.replace("/", "\\").rsplit("\\", 1)[-1] or path
            if "UNKNOWN" in path:
                name = "? " + name  # the parent path could not be fully rebuilt
            count = f"{total:,}"
            cw = fm.horizontalAdvance(count)
            p.setPen(muted)
            p.drawText(QPointF(GUTTER - 8 - cw, base_y), count)
            p.setPen(text)
            p.drawText(QPointF(10, base_y),
                       fm.elidedText(name, Qt.TextElideMode.ElideMiddle, GUTTER - 28 - cw))
            for r in events:
                x = self._x(r.time_ms)
                draw_marker(p, r.source, x, mid, tk.source_color(r.source), outline)
                _draw_op(p, tl.classify_reasons(r.reasons), x, mid, outline)
                if r is self._hover and r is not self._pinned:
                    p.setBrush(Qt.BrushStyle.NoBrush)
                    p.setPen(QPen(muted, 1.5))
                    p.drawEllipse(QPointF(x, mid), 8, 8)
                if r is self._pinned:
                    p.setBrush(Qt.BrushStyle.NoBrush)
                    p.setPen(QPen(text, 2))
                    p.drawEllipse(QPointF(x, mid), 9, 9)
                    pin_x = x
        if pin_x is not None:
            line = QColor(text)
            line.setAlpha(70)
            p.setPen(QPen(line, 1, Qt.PenStyle.DotLine))
            p.drawLine(QPointF(pin_x, top0), QPointF(pin_x, self.height()))
        p.restore()

        p.setPen(QPen(border, 1))
        p.drawLine(QPointF(GUTTER, 0), QPointF(GUTTER, self.height()))
        p.drawLine(QPointF(0, ruler), QPointF(self.width(), ruler))
        p.setPen(muted)
        label = "UTC"
        if len(self._rows) > self._rows_fit():
            label = (f"rows {first + 1}–{min(len(self._rows), first + self._rows_fit())}"
                     f" of {len(self._rows)}  ·  UTC")
        p.drawText(QPointF(10, ruler - 9), label)

        # Crosshair with the time under the pointer.
        if self._cursor_x is not None and GUTTER <= self._cursor_x <= self.width():
            cx = self._cursor_x
            cross = QColor(text)
            cross.setAlpha(80)
            p.setPen(QPen(cross, 1))
            p.drawLine(QPointF(cx, ruler), QPointF(cx, self.height()))
            label = tl.format_time_ms(self._t(cx), with_ms=(self._end - self._start) < 60_000)
            tw = fm.horizontalAdvance(label) + 12
            bx = max(float(GUTTER), min(cx - tw / 2, self.width() - tw - 2))
            bg = QColor(text)
            bg.setAlpha(230)
            p.setBrush(bg)
            p.setPen(Qt.PenStyle.NoPen)
            p.drawRoundedRect(QRectF(bx, 3, tw, ruler - 7), 3, 3)
            p.setPen(QColor(tk.surface))
            p.drawText(QRectF(bx, 3, tw, ruler - 7), int(Qt.AlignmentFlag.AlignCenter.value), label)
        p.end()

    # ------------------------------------------------------------- hit tests

    def _hit(self, pos: QPointF) -> Record | None:
        top0 = self._rows_top()
        if pos.x() < GUTTER or pos.y() < top0:
            return None
        row = int((pos.y() - top0) // self._row_h()) + self._row_offset
        if not 0 <= row < len(self._rows):
            return None
        best, best_d = None, float(HIT_PX)
        for r in self._rows[row][1]:
            d = abs(self._x(r.time_ms) - pos.x())
            if d <= best_d:
                best, best_d = r, d
        return best

    def _mark_at(self, pos: QPointF) -> tl.FindingMark | None:
        if not self._marks or pos.x() < GUTTER:
            return None
        ruler = self._ruler_h()
        if not ruler <= pos.y() < ruler + LANE_H:
            return None
        best, best_d = None, float(HIT_PX)
        for m in self._marks:
            d = abs(self._x(m.time_ms) - pos.x())
            if d <= best_d:
                best, best_d = m, d
        return best

    def _row_at(self, pos: QPointF) -> int | None:
        top0 = self._rows_top()
        if pos.y() < top0:
            return None
        row = int((pos.y() - top0) // self._row_h()) + self._row_offset
        return row if 0 <= row < len(self._rows) else None

    def _tip(self, e, key: object, text: str) -> None:
        if key == self._tip_key:
            return
        self._tip_key = key
        if text:
            QToolTip.showText(e.globalPosition().toPoint(), text, self)
        else:
            QToolTip.hideText()

    # ----------------------------------------------------------------- mouse

    def mousePressEvent(self, e) -> None:
        if e.button() != Qt.MouseButton.LeftButton:
            return
        self.setFocus()
        self._pan = (e.position().x(), self._start, self._end)
        self._moved = False

    def mouseMoveEvent(self, e) -> None:
        pos = e.position()
        cursor_x = pos.x() if pos.x() >= GUTTER else None
        if cursor_x != self._cursor_x and (
            cursor_x is None or self._cursor_x is None or abs(cursor_x - self._cursor_x) >= 1
        ):
            self._cursor_x = cursor_x
            self.update()
        if self._pan is not None:
            x0, s0, e0 = self._pan
            if abs(pos.x() - x0) > 3:
                self._moved = True
            if self._moved:
                dt = (x0 - pos.x()) / self._plot_w() * (e0 - s0)
                self.set_view(s0 + dt, e0 + dt)
                self.setCursor(Qt.CursorShape.ClosedHandCursor)
            return

        mark = self._mark_at(pos)
        if mark is not None:
            self.setCursor(Qt.CursorShape.PointingHandCursor)
            self._tip(e, ("mark", mark.id),
                      f"{mark.title}\n{mark.category} · {mark.id}\n"
                      f"{tl.format_time_ms(mark.time_ms)} UTC (from fact '{mark.fact}')\n"
                      "Click to open it on the Findings tab")
            return
        if pos.x() < GUTTER:
            row = self._row_at(pos)
            if row is not None:
                path, _events, total = self._rows[row]
                self._tip(e, ("row", row, path), f"{path}\n{total:,} events in view")
            else:
                self._tip(e, None, "")
        else:
            self._tip(e, None, "")

        hit = self._hit(pos)
        self.setCursor(Qt.CursorShape.PointingHandCursor if hit else Qt.CursorShape.ArrowCursor)
        if hit is not self._hover:
            self._hover = hit
            self.hovered.emit(hit)
            self.update()

    def leaveEvent(self, e) -> None:
        self._cursor_x = None
        self._tip_key = None
        if self._hover is not None:
            self._hover = None
            self.hovered.emit(None)
        self.update()
        super().leaveEvent(e)

    def mouseReleaseEvent(self, e) -> None:
        if e.button() != Qt.MouseButton.LeftButton:
            return
        if self._pan is not None and not self._moved:
            mark = self._mark_at(e.position())
            if mark is not None:
                self.finding_clicked.emit(mark.id)
            else:
                self.pin(self._hit(e.position()))
                self.pinned.emit(self._pinned)
        self._pan = None
        self.setCursor(Qt.CursorShape.ArrowCursor)

    def wheelEvent(self, e) -> None:
        delta = e.angleDelta()
        mods = e.modifiers()
        span = self._end - self._start
        if mods & Qt.KeyboardModifier.ControlModifier:
            notches = delta.y() / 120.0
            if notches:
                factor = 0.8 ** notches  # proportional: a smooth wheel zooms smoothly
                self.set_view(*tl.zoom_view(self._start, self._end, self._t(e.position().x()),
                                            factor, self._lo, self._hi))
        elif (mods & Qt.KeyboardModifier.ShiftModifier) or abs(delta.x()) > abs(delta.y()):
            d = delta.x() or delta.y()
            dt = -(d / 120.0) * 0.1 * span
            self.set_view(self._start + dt, self._end + dt)
        else:
            self._wheel_acc += delta.y()
            steps = int(self._wheel_acc / 120)
            if steps:
                self._wheel_acc -= steps * 120
                self.set_row_offset(self._row_offset - steps)
        e.accept()

    def keyPressEvent(self, e: QKeyEvent) -> None:
        span = self._end - self._start
        mid = (self._start + self._end) / 2
        key = e.key()
        if key in (Qt.Key.Key_Left, Qt.Key.Key_Right):
            d = span * 0.2 * (-1 if key == Qt.Key.Key_Left else 1)
            self.set_view(self._start + d, self._end + d)
        elif key in (Qt.Key.Key_Up, Qt.Key.Key_Down):
            self.set_row_offset(self._row_offset + (1 if key == Qt.Key.Key_Down else -1))
        elif key in (Qt.Key.Key_PageUp, Qt.Key.Key_PageDown):
            page = self._rows_fit()
            self.set_row_offset(self._row_offset + (page if key == Qt.Key.Key_PageDown else -page))
        elif key in (Qt.Key.Key_Plus, Qt.Key.Key_Equal):
            self.set_view(*tl.zoom_view(self._start, self._end, mid, 0.8, self._lo, self._hi))
        elif key == Qt.Key.Key_Minus:
            self.set_view(*tl.zoom_view(self._start, self._end, mid, 1.25, self._lo, self._hi))
        elif key == Qt.Key.Key_Home:
            self.set_view(self._lo, self._hi)
        elif key == Qt.Key.Key_Escape:
            self.pin(None)
            self.pinned.emit(None)
        else:
            super().keyPressEvent(e)


def _per_source_histograms(records: list[Record], lo: float, hi: float) -> dict[str, list[int]]:
    by_source: dict[str, list[float]] = {src: [] for src in SOURCES}
    for r in records:
        if r.source in by_source:
            by_source[r.source].append(r.time_ms)
    return {src: tl.histogram(times, lo, hi, FINE_BUCKETS) for src, times in by_source.items()}


_DETAIL_LINES = 2  # lines in the pinned/hover panel; its height is fixed (see _fit_detail)
_DETAIL_GAP = 1    # pixels between those lines
# The idle hint fills both lines, so the panel is never half empty.
_HINT_1 = "Hover an event to preview it, click to pin it."
_HINT_2 = f"{_MOD}wheel zooms, Shift+wheel pans, a ▼ in the findings lane opens that finding."


class ElidedLabel(QLabel):
    """A one-line plain-text label that shortens its text instead of forcing the
    layout wider; the full text is the tooltip. Paths elide in the middle (the file
    name at the end stays visible); other text elides at the end."""

    def __init__(self, name: str = "",
                 mode: Qt.TextElideMode = Qt.TextElideMode.ElideMiddle) -> None:
        super().__init__("")
        self._mode = mode
        self._full = ""
        self.setTextFormat(Qt.TextFormat.PlainText)
        self.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        if name:
            self.setObjectName(name)

    def set_full_text(self, text: str) -> None:
        self._full = text
        self.setToolTip(text)
        self._elide()

    def _elide(self) -> None:
        width = max(self.width() - 2, 10)
        super().setText(QFontMetrics(self.font()).elidedText(
            self._full, self._mode, width))

    def minimumSizeHint(self) -> QSize:
        return QSize(40, super().minimumSizeHint().height())

    def resizeEvent(self, e) -> None:
        super().resizeEvent(e)
        self._elide()

    def changeEvent(self, e) -> None:
        super().changeEvent(e)
        if e.type() == QEvent.Type.FontChange:
            self._elide()

_LEGEND_TIP = (
    "Marker shape = where the record came from:\n"
    "  allocated (circle): a record in the live $UsnJrnl\n"
    "  carved (square): recovered from unallocated space\n"
    "  ghost (diamond): only in $LogFile, not in $UsnJrnl\n"
    "Mark inside the marker = what the record says happened:\n"
    "  x deleted   + created   = renamed\n"
    "A leading ? on a row means the parent path could not be fully rebuilt.\n"
    "Times are USN record timestamps in UTC, not $STANDARD_INFORMATION or $FILE_NAME times."
)


class TimelineView(QWidget):
    #: A finding marker was clicked; the argument is the finding id.
    finding_requested = Signal(str)

    def __init__(self) -> None:
        super().__init__()
        self._all: list[Record] = []
        self._bounds: tuple[float, float] = (0.0, 0.0)
        self._full_bounds: tuple[float, float] = (0.0, 0.0)
        self._full_span = False
        self._coverage: tuple[float, float] | None = None
        self._bulk: tl.BulkRange | None = None
        self._finding_total = 0
        self._finding_untimed = 0
        self._findings_loaded = False
        self._pinned: Record | None = None

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        bar = toolbar()
        row = QHBoxLayout(bar)
        row.setContentsMargins(16, 8, 16, 4)
        self._count = plain_label("No events", name="mono")
        row.addWidget(self._count)
        row.addStretch(1)
        for text, tip in (("+", f"Zoom in (+, or {_MOD}wheel)"), ("−", "Zoom out (−)"),
                          ("Fit", "Show everything (Home)")):
            b = QPushButton(text)
            b.setToolTip(tip)
            b.setAccessibleName(tip)
            b.clicked.connect(lambda _=False, t=text: self._zoom(t))
            row.addWidget(b)
        self._fit_bulk = QPushButton("Show full span")
        self._fit_bulk.setEnabled(False)
        self._fit_bulk.setToolTip("Switch between the span holding most events and the full "
                                  "span including far-off timestamps (for example ghost "
                                  "records, 1601 or 1970)")
        self._fit_bulk.clicked.connect(self._toggle_span)
        row.addWidget(self._fit_bulk)
        legend = SourceLegend(SOURCES)
        legend.setToolTip(_LEGEND_TIP)
        row.addWidget(legend)
        outer.addWidget(bar)

        filters = toolbar()
        frow = QHBoxLayout(filters)
        frow.setContentsMargins(16, 0, 16, 8)
        self._search = QLineEdit()
        self._search.setPlaceholderText("Filter by path…")
        self._search.setClearButtonEnabled(True)
        self._op = QComboBox()
        for label, value in OP_FILTER:
            self._op.addItem(label, value)
        self._source = QComboBox()
        self._source.addItem("All sources", "")
        for s in SOURCES:
            self._source.addItem(s, s)
        self._limit = QComboBox()
        for n, label in LIMITS:
            self._limit.addItem(label, n)
        self._limit.setCurrentIndex(1)
        frow.addWidget(self._search, 1)
        frow.addWidget(self._op)
        frow.addWidget(self._source)
        frow.addWidget(self._limit)
        outer.addWidget(filters)

        self._context = plain_label("", name="muted", wrap=True)
        self._context.setContentsMargins(16, 2, 16, 6)
        self._context.setToolTip(_LEGEND_TIP)
        outer.addWidget(self._context)

        self._overview = OverviewStrip()
        self._canvas = TimelineCanvas()
        # The histogram and the canvas share the free height 2 : 3, the histogram
        # clamped to OVERVIEW_MIN..OVERVIEW_MAX, so it grows with the window.
        outer.addWidget(self._overview, 2)

        body = QHBoxLayout()
        body.setContentsMargins(0, 0, 0, 0)
        body.setSpacing(0)
        body.addWidget(self._canvas, 1)
        self._vbar = QScrollBar(Qt.Orientation.Vertical)
        self._vbar.setEnabled(False)
        body.addWidget(self._vbar)
        outer.addLayout(body, 3)

        self._note = plain_label("", name="muted")
        self._note.setContentsMargins(16, 2, 16, 0)
        outer.addWidget(self._note)

        # The detail panel is two lines with a FIXED height and reused labels. A panel
        # that grew and shrank on every hover resized the canvas, which re-grouped every
        # row; keeping it small and constant leaves the room to the histogram and canvas.
        self._detail = QWidget()
        dv = QVBoxLayout(self._detail)
        dv.setContentsMargins(16, 2, 16, 4)
        dv.setSpacing(_DETAIL_GAP)
        top = QHBoxLayout()
        top.setSpacing(8)
        self._line1 = ElidedLabel("mono")
        self._copy = QPushButton("Copy path")
        self._copy.clicked.connect(self._copy_path)
        # Keep the button's space when it is hidden, so the first line does not change
        # height or width when an event is pinned.
        policy = self._copy.sizePolicy()
        policy.setRetainSizeWhenHidden(True)
        self._copy.setSizePolicy(policy)
        top.addWidget(self._line1, 1)
        top.addWidget(self._copy)
        self._line2 = ElidedLabel(mode=Qt.TextElideMode.ElideRight)
        dv.addLayout(top)
        dv.addWidget(self._line2)
        outer.addWidget(self._detail)
        self._fit_detail()
        self._show_detail(None)

        self._filter_timer = QTimer(self)
        self._filter_timer.setSingleShot(True)
        self._filter_timer.setInterval(200)
        self._filter_timer.timeout.connect(self._apply_filters)

        self._overview.view_changed.connect(self._on_overview)
        self._canvas.view_changed.connect(self._on_canvas_view)
        self._canvas.hovered.connect(self._on_hover)
        self._canvas.pinned.connect(self._on_pin)
        self._canvas.finding_clicked.connect(self.finding_requested)
        self._canvas.regrouped.connect(self._sync_note)
        self._canvas.rows_changed.connect(self._on_rows)
        self._vbar.valueChanged.connect(self._canvas.set_row_offset)
        self._search.textChanged.connect(lambda _: self._filter_timer.start())
        self._op.currentIndexChanged.connect(lambda _: self._apply_filters())
        self._source.currentIndexChanged.connect(lambda _: self._apply_filters())
        self._limit.currentIndexChanged.connect(
            lambda _: self._canvas.set_limit(self._limit.currentData()))

    # ----------------------------------------------------------------- layout

    def _fit_detail(self) -> None:
        """Fix the detail panel's height for the current font (re-run on font change)."""
        fh = QFontMetrics(self.font()).height()
        button = self._copy.sizeHint().height()
        # 8 = the panel's 2 + 4 pixel margins plus 2 pixels of slack.
        self._detail.setFixedHeight(
            max(fh, button) + (_DETAIL_LINES - 1) * (fh + _DETAIL_GAP) + 8)

    def changeEvent(self, e) -> None:
        if e.type() == QEvent.Type.FontChange and hasattr(self, "_detail"):
            self._fit_detail()
        super().changeEvent(e)

    # ------------------------------------------------------------------- data

    def set_records(self, records: list[Record]) -> None:
        self._all = list(records)
        found = tl.time_bounds(self._all)
        self._full_bounds = found if found else (0.0, 0.0)
        self._coverage = tl.journal_coverage(self._all)
        self._canvas.set_coverage(self._coverage)
        self._overview.set_coverage(self._coverage)
        self._bulk = tl.bulk_range(sorted(r.time_ms for r in self._all))
        # Open on the span that holds most events: a few far-off records (ghost or
        # carved ones, say) would otherwise squeeze everything into a few bars.
        self._full_span = False
        self._bounds = self._active_bounds()
        self._fit_bulk.setEnabled(self._bulk is not None)
        self._fit_bulk.setText("Show full span")
        # A new run starts with no filters, so nothing is hidden by a leftover one.
        for w in (self._search, self._op, self._source):
            w.blockSignals(True)
        self._search.clear()
        self._op.setCurrentIndex(0)
        self._source.setCurrentIndex(0)
        for w in (self._search, self._op, self._source):
            w.blockSignals(False)
        self._pinned = None
        self._apply_filters(reset_view=True)
        self._show_detail(None)
        self._update_context()

    def set_findings(self, findings) -> None:
        """Plot the findings that carry a time in the findings lane."""
        marks, untimed = tl.finding_marks(findings)
        self._canvas.set_marks(marks)
        self._finding_total = len(marks) + untimed
        self._finding_untimed = untimed
        self._findings_loaded = True
        self._update_context()

    def clear(self) -> None:
        self.set_records([])
        self._canvas.set_marks([])
        self._findings_loaded = False
        self._update_context()

    def _filtered(self) -> list[Record]:
        text = self._search.text().strip().lower()
        op = self._op.currentData() or ""
        src = self._source.currentData() or ""
        recs = self._all
        if text:
            recs = [r for r in recs if text in r.path.lower()]
        if op:
            recs = [r for r in recs if tl.classify_reasons(r.reasons) == op]
        if src:
            recs = [r for r in recs if r.source == src]
        return recs

    def _apply_filters(self, reset_view: bool = False) -> None:
        recs = self._filtered()
        lo, hi = self._bounds
        self._canvas.set_records(recs, bounds=self._bounds, keep_view=not reset_view)
        self._overview.set_data(_per_source_histograms(recs, lo, hi) if recs else {}, lo, hi)
        self._overview.set_view(*self._canvas.view)
        self._pinned = None
        self._show_detail(None)
        self._sync_count()
        self._update_context()

    # ---------------------------------------------------------------- signals

    def _on_overview(self, start: float, end: float) -> None:
        self._canvas.set_view(start, end, notify=False)
        self._sync_count()

    def _on_canvas_view(self, start: float, end: float) -> None:
        self._overview.set_view(start, end)
        self._sync_count()

    def _on_rows(self, total: int, fit: int, offset: int) -> None:
        self._vbar.blockSignals(True)
        self._vbar.setRange(0, max(0, total - fit))
        self._vbar.setPageStep(max(1, fit))
        self._vbar.setValue(offset)
        self._vbar.setEnabled(total > fit)
        self._vbar.blockSignals(False)

    def _sync_count(self) -> None:
        total = self._canvas.total
        if not total:
            self._count.setText("No events" if not self._all else "No events match the filters")
            return
        s, e = self._canvas.view
        text = f"{self._canvas.visible_count():,} of {total:,} events in view"
        if len(self._all) != total:
            text += f" (filtered from {len(self._all):,})"
        self._count.setText(f"{text}  ·  {tl.format_span(e - s)} wide")

    def _sync_note(self) -> None:
        shown, total_paths, hidden, merged = self._canvas.path_stats
        if not total_paths:
            self._note.setText("")
            return
        text = f"Showing {shown:,} of {total_paths:,} paths in view"
        if hidden:
            text += (f"  ·  {hidden:,} events in the other {total_paths - shown:,} paths are "
                     "NOT drawn (raise the path limit or filter)")
        if merged:
            text += f"  ·  {merged:,} overlapping markers merged"
        self._note.setText(text)

    def _update_context(self) -> None:
        parts = ["Times: UTC, from USN record timestamps (not $STANDARD_INFORMATION or "
                 "$FILE_NAME times)."]
        if self._coverage is not None:
            a, b = self._coverage
            parts.append(f"Journal coverage: {tl.format_time_ms(a)} → {tl.format_time_ms(b)}; "
                         "shaded areas hold no $UsnJrnl records, so the journal says nothing "
                         "about them.")
        if self._bulk is not None:
            if self._full_span:
                parts.append("Showing the full span; Fit bulk returns to where most events are.")
            else:
                parts.append(
                    f"Showing where most events are. {self._bulk.before:,} earlier and "
                    f"{self._bulk.after:,} later events lie outside it; Show full span "
                    "includes them.")
        if self._findings_loaded:
            plotted = self._finding_total - self._finding_untimed
            parts.append(f"Findings lane: {plotted:,} of {self._finding_total:,} findings carry "
                         "a time and are plotted.")
        self._context.setText("  ".join(parts))

    def _zoom(self, which: str) -> None:
        lo, hi = self._canvas.bounds
        s, e = self._canvas.view
        if which == "Fit":
            self._canvas.set_view(lo, hi)
        else:
            f = 0.6 if which == "+" else 1.6
            self._canvas.set_view(*tl.zoom_view(s, e, (s + e) / 2, f, lo, hi))

    def _active_bounds(self) -> tuple[float, float]:
        if self._bulk is not None and not self._full_span:
            return self._bulk.lo, self._bulk.hi
        return self._full_bounds

    def _toggle_span(self) -> None:
        if self._bulk is None:
            return
        self._full_span = not self._full_span
        self._fit_bulk.setText("Fit bulk" if self._full_span else "Show full span")
        self._bounds = self._active_bounds()
        self._apply_filters(reset_view=True)
        self._update_context()

    def _on_hover(self, rec) -> None:
        if self._pinned is None:
            self._show_detail(rec)

    def _on_pin(self, rec) -> None:
        self._pinned = rec
        self._show_detail(rec)

    def _show_detail(self, r: Record | None) -> None:
        if r is None:
            self._line1.set_full_text(_HINT_1)
            self._line2.set_full_text(_HINT_2)
            self._copy.hide()
            return
        op = tl.classify_reasons(r.reasons)
        path = r.path
        if "UNKNOWN" in path:
            path += "   (parent path could not be fully rebuilt)"
        self._line1.set_full_text(path)
        self._line2.set_full_text(
            f"{r.timestamp} UTC  ·  {r.source}{SOURCE_NOTE.get(r.source, '')}  ·  "
            f"{OP_LABEL[op]}  ·  USN {r.usn}  ·  ref {r.reference} (parent "
            f"{r.parent_entry}-{r.parent_sequence})  ·  Reasons: {r.reasons}  ·  "
            f"Attributes: {r.attributes}")
        self._copy.show()

    def _copy_path(self) -> None:
        if self._pinned is not None:
            QApplication.clipboard().setText(self._pinned.path)
