# Copyright 2026 Midg.Inc Forensics. Licensed under the Apache License, Version 2.0.
"""The findings tab: a filterable table and an evidence pane."""

from __future__ import annotations

import csv
import json
from typing import Any

from PySide6.QtCore import QAbstractTableModel, QModelIndex, QSortFilterProxyModel, Qt
from PySide6.QtWidgets import (
    QAbstractItemView, QComboBox, QFileDialog, QFrame, QGridLayout, QHBoxLayout, QLineEdit,
    QPushButton, QScrollArea, QSplitter, QTableView, QVBoxLayout, QWidget,
)

from ntfs_mode_viewer.core_api.models import ARTEFACTS, ArtefactStatus, Finding, FindingsDoc
from ntfs_mode_viewer.ui import theme
from ntfs_mode_viewer.ui.widgets import banner, plain_label, set_banner, toolbar

COLUMNS = ("ID", "Category", "Title", "Artifacts")
#: Columns of the exported file: the full finding, not only what the table shows.
CSV_COLUMNS = ("ID", "Category", "Title", "Artifacts", "Summary", "Interpretation",
               "Limits", "Facts")


def csv_row(f: Finding) -> list[str]:
    return [f.id, f.category, f.title, "; ".join(f.artefacts), f.summary, f.statement,
            " | ".join(f.limits), json.dumps(f.facts, ensure_ascii=False, sort_keys=False)]


def format_fact(value: Any) -> str:
    """A fact value as text. Lists and objects stay readable; nothing is dropped."""
    if value is None:
        return "—"
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, (list, dict)):
        return json.dumps(value, ensure_ascii=False, indent=2, sort_keys=False)
    return str(value)


def pretty_key(key: str) -> str:
    return key.replace("_", " ")


class FindingsModel(QAbstractTableModel):
    def __init__(self) -> None:
        super().__init__()
        self._rows: list[Finding] = []
        self._index: dict[str, int] = {}

    def set_findings(self, findings: list[Finding]) -> None:
        self.beginResetModel()
        self._rows = list(findings)
        self._index = {}
        for row, f in enumerate(self._rows):
            self._index.setdefault(f.id, row)
        self.endResetModel()

    def finding(self, row: int) -> Finding:
        return self._rows[row]

    def row_of(self, finding_id: str) -> int:
        """Row of the finding with this id, or -1."""
        return self._index.get(finding_id, -1)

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
        f = self._rows[index.row()]
        col = index.column()
        text = (f.id, f.category, f.title, ", ".join(f.artefacts))[col]
        if role == Qt.ItemDataRole.DisplayRole:
            return text
        if role == Qt.ItemDataRole.ToolTipRole:
            return f.summary or text
        if role == Qt.ItemDataRole.UserRole:  # sort key: file order for ids
            return index.row() if col == 0 else text.lower()
        if col == 1 and role == Qt.ItemDataRole.ForegroundRole:
            return theme.tokens().family_color(f.category)
        return None


class FindingsProxy(QSortFilterProxyModel):
    def __init__(self) -> None:
        super().__init__()
        self._text = ""
        self._category = ""
        self.setSortRole(Qt.ItemDataRole.UserRole)

    def set_filter(self, text: str, category: str) -> None:
        self._text, self._category = text.strip().lower(), category
        self.invalidateFilter()

    def filterAcceptsRow(self, row: int, parent: QModelIndex) -> bool:
        f = self.sourceModel().finding(row)
        if self._category and f.category != self._category:
            return False
        if not self._text:
            return True
        hay = " ".join((f.id, f.category, f.title, f.summary, " ".join(f.artefacts))).lower()
        return self._text in hay


class FindingDetail(QWidget):
    def __init__(self) -> None:
        super().__init__()
        outer = QVBoxLayout(self)
        outer.setContentsMargins(16, 16, 16, 16)
        self._body = QVBoxLayout()
        outer.addLayout(self._body)
        self.show_empty()

    def _clear(self) -> None:
        while self._body.count():
            item = self._body.takeAt(0)
            if item.widget():
                item.widget().deleteLater()

    def show_empty(self, message: str = "Select a finding to see its evidence.") -> None:
        self._clear()
        label = plain_label(message, name="muted")
        label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._body.addWidget(label, 1)

    def show_finding(self, f: Finding) -> None:
        self._clear()
        # The size and weight come from the "title" rule in the stylesheet: a font set
        # in code is overridden by the global QWidget font-size rule.
        title = plain_label(f.title, name="title", wrap=True, selectable=True)
        self._body.addWidget(title)
        self._body.addWidget(plain_label(f"{f.id}  ·  {f.category}", name="muted", selectable=True))
        if f.summary:
            self._body.addWidget(plain_label(f.summary, wrap=True, selectable=True))

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        content = QWidget()
        layout = QVBoxLayout(content)
        layout.setContentsMargins(0, 8, 0, 0)
        layout.setSpacing(12)

        layout.addWidget(plain_label("FACTS: what the image contains", name="groupHeader"))
        if f.facts:
            grid = QGridLayout()
            grid.setHorizontalSpacing(14)
            grid.setVerticalSpacing(6)
            grid.setColumnStretch(1, 1)
            for row, (key, value) in enumerate(f.facts.items()):
                k = plain_label(pretty_key(key), name="muted")
                k.setAlignment(Qt.AlignmentFlag.AlignTop | Qt.AlignmentFlag.AlignLeft)
                v = plain_label(format_fact(value), name="mono", wrap=True, selectable=True)
                grid.addWidget(k, row, 0)
                grid.addWidget(v, row, 1)
            holder = QWidget()
            holder.setLayout(grid)
            layout.addWidget(holder)
        else:
            layout.addWidget(plain_label("No facts recorded.", name="muted"))

        layout.addWidget(plain_label("INTERPRETATION: the tool's reading", name="groupHeader"))
        layout.addWidget(plain_label(f.statement or "None given.", wrap=True, selectable=True))
        if f.limits:
            layout.addWidget(plain_label("What this cannot tell you", name="muted"))
            for limit in f.limits:
                layout.addWidget(plain_label(f"•  {limit}", wrap=True, selectable=True))
        layout.addStretch(1)
        scroll.setWidget(content)
        self._body.addWidget(scroll, 1)


def artefact_banner(doc: FindingsDoc) -> tuple[str, str]:
    """Banner text and kind, from what the engine says it read.

    An artifact the engine did not report at all counts as not read, so an empty or
    partial list can never show the green "all read" banner.
    """
    arts: list[ArtefactStatus] = doc.artefacts
    reported = {a.name for a in arts}
    problems = [f"{a.name} ({a.reason or 'no reason given'})" for a in arts if not a.read]
    problems += [f"{n} (not reported by the engine)" for n in ARTEFACTS if n not in reported]
    if not problems:
        return f"All {len(ARTEFACTS)} artifacts were read.", "ok"
    return (
        "Not read: " + "; ".join(problems) + ". A missing artifact is not a clean result: "
        "findings that need it were not produced.",
        "warn",
    )


class FindingsView(QWidget):
    def __init__(self) -> None:
        super().__init__()
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        self._banner = banner("No analysis yet. Open an image and choose Analyze.")
        outer.addWidget(self._banner)

        bar = toolbar()
        row = QHBoxLayout(bar)
        row.setContentsMargins(16, 8, 16, 8)
        self._search = QLineEdit()
        self._search.setPlaceholderText("Search findings…")
        self._search.setClearButtonEnabled(True)
        self._category = QComboBox()
        self._category.addItem("All categories", "")
        self._count = plain_label("", name="muted")
        row.addWidget(self._search, 1)
        row.addWidget(self._category)
        row.addWidget(self._count)
        self._export = QPushButton("Export CSV…")
        self._export.setToolTip("Write the findings shown (after filtering) to a CSV file.")
        self._export.clicked.connect(self._export_csv)
        row.addWidget(self._export)
        outer.addWidget(bar)

        self._model = FindingsModel()
        self._proxy = FindingsProxy()
        self._proxy.setSourceModel(self._model)
        self._table = QTableView()
        self._table.setModel(self._proxy)
        self._table.setSortingEnabled(True)
        self._table.sortByColumn(0, Qt.SortOrder.AscendingOrder)
        self._table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self._table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._table.setShowGrid(False)
        self._table.setAlternatingRowColors(False)
        self._table.verticalHeader().setVisible(False)
        header = self._table.horizontalHeader()
        header.setStretchLastSection(False)
        # Size columns from a small sample of rows, not all of them, so a run with
        # tens of thousands of findings does not stall on every sort or reload.
        header.setResizeContentsPrecision(100)
        for col, mode in enumerate((
            header.ResizeMode.ResizeToContents, header.ResizeMode.ResizeToContents,
            header.ResizeMode.Stretch, header.ResizeMode.ResizeToContents,
        )):
            header.setSectionResizeMode(col, mode)

        self._detail = FindingDetail()
        split = QSplitter(Qt.Orientation.Horizontal)
        split.setChildrenCollapsible(False)
        split.addWidget(self._table)
        split.addWidget(self._detail)
        split.setSizes([560, 480])
        outer.addWidget(split, 1)

        self._search.textChanged.connect(self._refilter)
        self._category.currentIndexChanged.connect(self._refilter)
        self._table.selectionModel().selectionChanged.connect(self._on_select)

    def clear(self, message: str = "No analysis yet. Open an image and choose Analyze.") -> None:
        self._model.set_findings([])
        self._set_categories({})
        set_banner(self._banner, message, "info")
        self._detail.show_empty()
        self._count.setText("")

    def set_doc(self, doc: FindingsDoc) -> None:
        self._model.set_findings(doc.findings)
        self._set_categories(doc.by_category)
        text, kind = artefact_banner(doc)
        set_banner(self._banner, text, kind)
        self._detail.show_empty(
            "The analysis found nothing to report in the artifacts it read."
            if not doc.findings else "Select a finding to see its evidence."
        )
        self._update_count()

    def _set_categories(self, by_category: dict) -> None:
        self._category.blockSignals(True)
        self._category.clear()
        self._category.addItem("All categories", "")
        for name, count in by_category.items():
            self._category.addItem(f"{name} ({count})", name)
        self._category.blockSignals(False)
        self._search.clear()

    def _refilter(self) -> None:
        self._proxy.set_filter(self._search.text(), self._category.currentData() or "")
        self._update_count()

    def _update_count(self) -> None:
        total, shown = self._model.rowCount(), self._proxy.rowCount()
        self._count.setText(f"{shown:,} of {total:,}" if shown != total else f"{total:,} findings")

    def select_finding(self, finding_id: str) -> bool:
        """Select a finding by id and scroll to it. A filter that hides it is cleared
        first. Returns False when no finding has this id."""
        src_row = self._model.row_of(finding_id)
        if src_row < 0:
            return False
        proxy_index = self._proxy.mapFromSource(self._model.index(src_row, 0))
        if not proxy_index.isValid():
            self._search.clear()
            self._category.setCurrentIndex(0)
            self._refilter()
            proxy_index = self._proxy.mapFromSource(self._model.index(src_row, 0))
            if not proxy_index.isValid():
                return False
        self._table.selectRow(proxy_index.row())
        self._table.scrollTo(proxy_index, QAbstractItemView.ScrollHint.PositionAtCenter)
        return True

    def shown_findings(self) -> list[Finding]:
        """The findings currently shown, in the order shown."""
        out = []
        for r in range(self._proxy.rowCount()):
            src = self._proxy.mapToSource(self._proxy.index(r, 0))
            out.append(self._model.finding(src.row()))
        return out

    def _export_csv(self) -> None:
        findings = self.shown_findings()
        if not findings:
            set_banner(self._banner, "There are no findings to export.", "info")
            return
        path, _ = QFileDialog.getSaveFileName(self, "Export findings", "findings.csv",
                                              "CSV files (*.csv)")
        if not path:
            return
        try:
            with open(path, "w", newline="", encoding="utf-8") as fh:
                writer = csv.writer(fh)
                writer.writerow(CSV_COLUMNS)
                for f in findings:
                    writer.writerow(csv_row(f))
        except OSError as e:
            set_banner(self._banner, f"The file could not be written: {e}", "warn")
            return
        set_banner(self._banner, f"Exported {len(findings):,} findings to {path}", "info")

    def _on_select(self) -> None:
        rows = self._table.selectionModel().selectedRows()
        if not rows:
            self._detail.show_empty()
            return
        src = self._proxy.mapToSource(rows[0])
        self._detail.show_finding(self._model.finding(src.row()))
