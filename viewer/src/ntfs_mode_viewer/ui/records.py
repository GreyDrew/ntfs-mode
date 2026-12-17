# Copyright 2026 Midg.Inc Forensics. Licensed under the Apache License, Version 2.0.
"""The records tab: every journal, $LogFile and carved record, filterable.

The table keeps its own sorted and filtered lists instead of a proxy model. With
hundreds of thousands of rows a proxy calls Python once per row per comparison;
sorting by key and filtering with a list comprehension is far cheaper.
"""

from __future__ import annotations

import csv

from PySide6.QtCore import QAbstractTableModel, QEvent, QModelIndex, Qt, QTimer
from PySide6.QtGui import QAction, QFont, QKeySequence
from PySide6.QtWidgets import (
    QAbstractItemView, QApplication, QComboBox, QFileDialog, QHBoxLayout, QHeaderView,
    QLineEdit, QPushButton, QTableView, QVBoxLayout, QWidget,
)

from ntfs_mode_viewer.core_api.models import SOURCES, Record
from ntfs_mode_viewer.ui import theme
from ntfs_mode_viewer.ui.widgets import SOURCE_GLYPH, banner, plain_label, set_banner, toolbar

COLUMNS = ("Time (UTC)", "Source", "Reasons", "Path", "Reference", "USN",
           "Data", "First LCN", "Clusters", "Disk offset")
#: Columns of the exported file: everything a record carries, not only what is shown.
CSV_COLUMNS = (
    "FileName", "ParentPath", "Extension", "Entry", "Sequence", "InUse",
    "FileSize", "SiCreated", "SiModified", "SiMftModified", "SiAccessed", "Attributes", "HasAds",
    "SecurityId", "Owner", "DataKind", "FirstLcn", "RunCount", "Clusters",
    "VolumeOffset", "DiskOffset", "Runs", "RunsIncomplete", "MftRecordVolumeOffset",
    "ClustersAllocated", "SiBeforeFn", "EntryReused", "Timestamp", "Usn", "Reasons",
    "Source", "ParentEntry", "ParentSequence", "TimestampConflict",
)
RIGHT_ALIGNED = (5, 7, 8, 9)
SOURCE_HELP = {
    "allocated": "Read from the $UsnJrnl change journal.",
    "carved": "Carved from unallocated space; not in the journal.",
    "ghost": "Found in $LogFile but missing from the journal.",
}
SORT_KEYS = (
    lambda r: r.time_ms,
    lambda r: r.source,
    lambda r: r.reasons,
    lambda r: r.path.lower(),
    lambda r: (r.entry, r.sequence),
    lambda r: r.usn,
    lambda r: r.data_kind,
    lambda r: -1 if r.first_lcn is None else r.first_lcn,
    lambda r: -1 if r.clusters is None else r.clusters,
    lambda r: -1 if r.disk_offset is None else r.disk_offset,
)
COPY_LIMIT = 50_000
FILTER_DELAY_MS = 250


def _num(v: int | None) -> str:
    return "" if v is None else str(v)


def _cells(r: Record) -> tuple[str, ...]:
    return (r.timestamp, r.source, r.reasons, r.path, r.reference, str(r.usn),
            r.data_kind, _num(r.first_lcn), _num(r.clusters), _num(r.disk_offset))


def csv_row(r: Record) -> list[str]:
    def yes_no(v: bool | None) -> str:
        return "" if v is None else ("yes" if v else "no")
    return [
        r.filename, r.parent_path, r.extension, str(r.entry), str(r.sequence), yes_no(r.in_use),
        _num(r.file_size), r.si_created, r.si_modified, r.si_mft_modified, r.si_accessed,
        r.attributes, yes_no(r.has_ads), _num(r.security_id), r.owner, r.data_kind,
        _num(r.first_lcn), _num(r.run_count), _num(r.clusters), _num(r.volume_offset),
        _num(r.disk_offset), r.runs,
        yes_no(r.runs_incomplete), _num(r.mft_record_volume_offset),
        r.clusters_allocated, yes_no(r.si_before_fn), yes_no(r.entry_reused),
        r.timestamp, str(r.usn), r.reasons, r.source,
        str(r.parent_entry), str(r.parent_sequence), yes_no(r.timestamp_conflict),
    ]


class RecordsModel(QAbstractTableModel):
    def __init__(self) -> None:
        super().__init__()
        self._all: list[Record] = []
        self._sorted: list[Record] = []
        self._rows: list[Record] = []
        self._order = (0, Qt.SortOrder.AscendingOrder)

    @property
    def total(self) -> int:
        return len(self._all)

    def set_records(self, rows: list[Record]) -> None:
        self._all = list(rows)
        self._rebuild("", "", resort=True)

    def apply(self, text: str, source: str, column: int | None = None, order=None) -> None:
        resort = column is not None and (column, order) != self._order
        if resort:
            self._order = (column, order)
        self._rebuild(text, source, resort)

    def _rebuild(self, text: str, source: str, resort: bool) -> None:
        self.beginResetModel()
        if resort:
            column, order = self._order
            self._sorted = sorted(self._all, key=SORT_KEYS[column],
                                  reverse=order == Qt.SortOrder.DescendingOrder)
        rows = self._sorted
        if source:
            rows = [r for r in rows if r.source == source]
        if text:
            rows = [r for r in rows if text in r.path.lower() or text in r.reasons.lower()]
        self._rows = rows
        self.endResetModel()

    def shown_records(self) -> list[Record]:
        """The rows currently shown, in the order shown (filter and sort applied)."""
        return self._rows

    def cells(self, row: int) -> tuple[str, ...]:
        return _cells(self._rows[row])

    def rowCount(self, parent: QModelIndex = QModelIndex()) -> int:
        return 0 if parent.isValid() else len(self._rows)

    def columnCount(self, parent: QModelIndex = QModelIndex()) -> int:
        return 0 if parent.isValid() else len(COLUMNS)

    def headerData(self, section, orientation, role=Qt.ItemDataRole.DisplayRole):
        if orientation == Qt.Orientation.Horizontal and role == Qt.ItemDataRole.DisplayRole:
            return COLUMNS[section]
        return None

    def data(self, index, role=Qt.ItemDataRole.DisplayRole):
        if not index.isValid():
            return None
        r, col = self._rows[index.row()], index.column()
        if role == Qt.ItemDataRole.DisplayRole:
            if col == 1:
                return f"{SOURCE_GLYPH.get(r.source, '·')} {r.source}"
            return _cells(r)[col]
        if role == Qt.ItemDataRole.ToolTipRole:
            return SOURCE_HELP.get(r.source, "") if col == 1 else r.path if col == 3 else None
        if col == 1 and role == Qt.ItemDataRole.BackgroundRole:
            return theme.tokens().source_fill(r.source)
        if col == 1 and role == Qt.ItemDataRole.ForegroundRole:
            return theme.tokens().source_color(r.source)
        if col == 1 and role == Qt.ItemDataRole.FontRole and r.source != "allocated":
            f = QFont()
            f.setItalic(True)
            return f
        if col in RIGHT_ALIGNED and role == Qt.ItemDataRole.TextAlignmentRole:
            return int(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        return None


class RecordsView(QWidget):
    def __init__(self) -> None:
        super().__init__()
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)
        self._note = banner("No records yet.")
        outer.addWidget(self._note)

        bar = toolbar()
        row = QHBoxLayout(bar)
        row.setContentsMargins(16, 8, 16, 8)
        self._search = QLineEdit()
        self._search.setPlaceholderText("Filter by path or reason…")
        self._search.setClearButtonEnabled(True)
        self._source = QComboBox()
        self._source.addItem("All sources", "")
        for s in SOURCES:
            self._source.addItem(f"{SOURCE_GLYPH.get(s, '·')} {s}", s)
        self._count = plain_label("", name="mono")
        self._export = QPushButton("Export CSV…")
        self._export.setToolTip("Write the rows shown (after filtering) to a CSV file.")
        self._export.clicked.connect(self._export_csv)
        row.addWidget(self._search, 1)
        row.addWidget(self._source)
        row.addWidget(self._count)
        row.addWidget(self._export)
        outer.addWidget(bar)

        self._model = RecordsModel()
        self._table = QTableView()
        self._table.setModel(self._model)
        self._table.setSortingEnabled(False)  # sorting is done by the model, by key
        self._table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._table.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self._table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._table.setShowGrid(False)
        self._table.setAlternatingRowColors(False)
        self._table.verticalHeader().setVisible(False)
        h = self._table.horizontalHeader()
        h.setSectionsClickable(True)
        h.setSortIndicatorShown(True)
        h.setSortIndicator(0, Qt.SortOrder.AscendingOrder)
        for col in range(len(COLUMNS)):
            h.setSectionResizeMode(
                col, QHeaderView.ResizeMode.Stretch if col == 3
                else QHeaderView.ResizeMode.Interactive)
        for col, width in ((0, 230), (1, 120), (2, 220), (4, 90), (5, 90),
                           (6, 100), (7, 100), (8, 90), (9, 120)):
            self._table.setColumnWidth(col, width)
        self._fit_rows()

        copy = QAction("Copy rows", self._table)
        copy.setShortcut(QKeySequence.StandardKey.Copy)
        copy.setShortcutContext(Qt.ShortcutContext.WidgetShortcut)
        copy.triggered.connect(self._copy_rows)
        self._table.addAction(copy)
        self._table.setContextMenuPolicy(Qt.ContextMenuPolicy.ActionsContextMenu)
        outer.addWidget(self._table, 1)

        self._timer = QTimer(self)
        self._timer.setSingleShot(True)
        self._timer.setInterval(FILTER_DELAY_MS)
        self._timer.timeout.connect(self._apply)
        self._search.textChanged.connect(lambda _: self._timer.start())
        self._source.currentIndexChanged.connect(lambda _: self._apply())
        h.sortIndicatorChanged.connect(lambda col, order: self._apply(col, order))

    # -- state ---------------------------------------------------------------

    def set_records(self, records: list[Record], skipped: int = 0, requested: bool = True) -> None:
        self._timer.stop()
        for w in (self._search, self._source):
            w.blockSignals(True)
        self._search.clear()
        self._source.setCurrentIndex(0)
        for w in (self._search, self._source):
            w.blockSignals(False)
        self._busy(lambda: self._model.set_records(records))
        if not requested:
            set_banner(self._note, "Record export was switched off for this run.", "info")
        elif skipped:
            set_banner(self._note, f"{skipped:,} line(s) of the records file could not be read "
                       "(not JSON, or no usable timestamp) and are not shown.", "warn")
        elif records:
            set_banner(self._note, "Times are UTC. Sources: allocated = journal, "
                       "carved = unallocated space, ghost = only in $LogFile.", "info")
        else:
            set_banner(self._note, "The run wrote no records.", "info")
        self._update_count()

    def clear(self) -> None:
        self.set_records([], requested=True)
        set_banner(self._note, "No records yet.", "info")

    def focus_filter(self) -> None:
        self._search.setFocus()
        self._search.selectAll()

    # -- internals -----------------------------------------------------------

    @staticmethod
    def _busy(work) -> None:
        QApplication.setOverrideCursor(Qt.CursorShape.WaitCursor)
        try:
            work()
        finally:
            QApplication.restoreOverrideCursor()

    def _apply(self, column: int | None = None, order=None) -> None:
        self._timer.stop()
        text = self._search.text().strip().lower()
        source = self._source.currentData() or ""
        self._busy(lambda: self._model.apply(text, source, column, order))
        self._update_count()

    def _update_count(self) -> None:
        total, shown = self._model.total, self._model.rowCount()
        self._count.setText(f"{shown:,} of {total:,}" if shown != total else f"{total:,} records")

    def _copy_rows(self) -> None:
        rows = sorted(i.row() for i in self._table.selectionModel().selectedRows())
        if not rows:
            return
        lines = ["\t".join(COLUMNS)]
        lines += ["\t".join(self._model.cells(r)) for r in rows[:COPY_LIMIT]]
        QApplication.clipboard().setText("\n".join(lines))
        if len(rows) > COPY_LIMIT:
            set_banner(self._note, f"Copied the first {COPY_LIMIT:,} of {len(rows):,} "
                       "selected rows.", "warn")

    def _export_csv(self) -> None:
        records = self._model.shown_records()
        if not records:
            set_banner(self._note, "There are no rows to export.", "info")
            return
        path, _ = QFileDialog.getSaveFileName(self, "Export records", "records.csv",
                                              "CSV files (*.csv)")
        if not path:
            return
        try:
            with open(path, "w", newline="", encoding="utf-8") as fh:
                writer = csv.writer(fh)
                writer.writerow(CSV_COLUMNS)
                for r in records:
                    writer.writerow(csv_row(r))
        except OSError as e:
            set_banner(self._note, f"The file could not be written: {e}", "warn")
            return
        set_banner(self._note, f"Exported {len(records):,} rows to {path}", "info")

    def _fit_rows(self) -> None:
        self._table.verticalHeader().setDefaultSectionSize(
            max(26, self._table.fontMetrics().height() + 10))

    def changeEvent(self, e) -> None:
        if getattr(self, "_table", None) is not None and e.type() in (
                QEvent.Type.FontChange, QEvent.Type.StyleChange):
            self._fit_rows()  # row height follows the text size
        super().changeEvent(e)
