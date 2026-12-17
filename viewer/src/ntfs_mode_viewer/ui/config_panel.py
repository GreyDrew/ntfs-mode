# Copyright 2026 Midg.Inc Forensics. Licensed under the Apache License, Version 2.0.
"""The Configuration tab: image, partition, output folder and scan options."""

from __future__ import annotations

from PySide6.QtCore import Signal
from PySide6.QtWidgets import (
    QCheckBox, QComboBox, QFormLayout, QHBoxLayout, QLineEdit, QPushButton, QVBoxLayout, QWidget,
)

from ntfs_mode_viewer.core_api.models import AnalysisOptions, ImageInfo
from ntfs_mode_viewer.ui.widgets import plain_label

PRESETS = {
    "quick": dict(detect_timestomping=False, carve=False),
    "deep": dict(detect_timestomping=True, carve=True),
}


class ConfigPanel(QWidget):
    open_image_requested = Signal()
    output_dir_requested = Signal()
    changed = Signal()

    def __init__(self, output_dir: str = "") -> None:
        super().__init__()
        self._info: ImageInfo | None = None
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)
        outer.addWidget(plain_label("CONFIGURATION", name="section"))
        body = QWidget()
        body_layout = QVBoxLayout(body)
        body_layout.setContentsMargins(18, 18, 18, 18)
        form = QFormLayout()
        form.setVerticalSpacing(12)

        self.image_edit = QLineEdit()
        self.image_edit.setReadOnly(True)
        self.image_edit.setObjectName("mono")
        self.image_edit.setPlaceholderText("No image selected")
        self.image_edit.setToolTip(
            "In artifact-only mode this stays empty; loaded artifacts are shown "
            "in the Evidence pane on the left."
        )
        browse = QPushButton("Browse…")
        browse.clicked.connect(self.open_image_requested)
        form.addRow("Evidence image", self._row(self.image_edit, browse))

        self.format_label = plain_label("—", name="mono", selectable=True)
        form.addRow("Container", self.format_label)

        self.partition = QComboBox()
        self.partition.setEnabled(False)
        self.partition.addItem("Open an image first", None)
        self.partition.currentIndexChanged.connect(lambda _: self.changed.emit())
        form.addRow("NTFS partition", self.partition)

        self.output_edit = QLineEdit(output_dir)
        self.output_edit.setReadOnly(True)
        self.output_edit.setObjectName("mono")
        out_btn = QPushButton("Browse…")
        out_btn.clicked.connect(self.output_dir_requested)
        form.addRow("Results folder", self._row(self.output_edit, out_btn))

        self.preset = QComboBox()
        self.preset.addItem("Quick: parse, rewind, correlate", "quick")
        self.preset.addItem("Deep: also carve and list timestomping", "deep")
        self.preset.addItem("Custom", "custom")
        self.preset.currentIndexChanged.connect(self._apply_preset)
        form.addRow("Scan", self.preset)

        self.timestomp = QCheckBox("List every timestomp indicator (can be tens of thousands)")
        self.carve = QCheckBox("Carve unallocated space")
        self.scope = QComboBox()
        self.scope.addItem("Free clusters only ($Bitmap)", "free")
        self.scope.addItem("Whole partition", "all")
        self.implausible = QCheckBox("Keep implausible $LogFile records")
        self.report = QCheckBox("Write the HTML triage report")
        self.report.setChecked(True)
        self.records = QCheckBox("Write the records file (needed for Records and Timeline)")
        self.records.setChecked(True)
        self.verify = QCheckBox("Re-hash the image after the run to confirm it is unchanged")
        self.verify.setChecked(True)
        self.verify.setToolTip("Reads the whole image a second time, so it adds time on "
                               "large images.")
        box = QVBoxLayout()
        for w in (self.timestomp, self.carve, self.implausible, self.report,
                  self.records, self.verify):
            box.addWidget(w)
        form.addRow("Options", box)
        form.addRow("Carve scope", self.scope)
        body_layout.addLayout(form)
        body_layout.addStretch(1)
        outer.addWidget(body, 1)

        self.carve.toggled.connect(self._sync)
        for w in (self.timestomp, self.carve, self.implausible, self.report, self.records):
            w.toggled.connect(self._on_option)
        self.scope.currentIndexChanged.connect(lambda _: self.changed.emit())
        self._apply_preset()

    @staticmethod
    def _row(edit: QLineEdit, button: QPushButton) -> QWidget:
        w = QWidget()
        h = QHBoxLayout(w)
        h.setContentsMargins(0, 0, 0, 0)
        h.addWidget(edit, 1)
        h.addWidget(button)
        return w

    # -- state ----------------------------------------------------------------

    def _sync(self) -> None:
        self.scope.setEnabled(self.carve.isChecked())

    def _on_option(self) -> None:
        # Hand-editing an option leaves the preset; the combo reflects that.
        current = {"detect_timestomping": self.timestomp.isChecked(), "carve": self.carve.isChecked()}
        for key, values in PRESETS.items():
            if current == values:
                self._set_preset_silent(key)
                break
        else:
            self._set_preset_silent("custom")
        self._sync()
        self.changed.emit()

    def _set_preset_silent(self, key: str) -> None:
        self.preset.blockSignals(True)
        self.preset.setCurrentIndex(self.preset.findData(key))
        self.preset.blockSignals(False)

    def _apply_preset(self) -> None:
        values = PRESETS.get(self.preset.currentData())
        if values:
            self.timestomp.setChecked(values["detect_timestomping"])
            self.carve.setChecked(values["carve"])
            self._set_preset_silent(self.preset.currentData())
        self._sync()
        self.changed.emit()

    def set_image(self, path: str, info: ImageInfo | None) -> None:
        self._info = info
        self.image_edit.setText(path)
        self.partition.blockSignals(True)
        self.partition.clear()
        if info is None:
            self.format_label.setText("—")
            self.partition.addItem("Open an image first", None)
            self.partition.setEnabled(False)
        else:
            self.format_label.setText(info.description or info.format)
            ntfs = info.ntfs_partitions
            if not ntfs:
                self.partition.addItem("No NTFS partition found", None)
                self.partition.setEnabled(False)
            else:
                self.partition.addItem("Automatic: first NTFS partition with a readable journal", -1)
                for p in ntfs:
                    self.partition.addItem(p.label(), p.ntfs_index)
                self.partition.setEnabled(True)
        self.partition.blockSignals(False)
        self.changed.emit()

    def set_output_dir(self, path: str) -> None:
        self.output_edit.setText(path)
        self.changed.emit()

    def selected_partition(self):
        """``None`` = nothing selectable, ``-1`` = automatic, else an NTFS index."""
        return self.partition.currentData()

    def options(self, image: str) -> AnalysisOptions | None:
        """Build the options for one run.

        Returns ``None`` when the panel is not ready to run:
          * the results folder is empty, or
          * an image is loaded but no NTFS partition has been chosen yet.

        Artifact-only mode (``image == ""``) does not require a partition; the
        service copies its own loaded-artifact map into the run at run time.
        """
        if not self.output_edit.text():
            return None
        sel = self.selected_partition()
        if image and sel is None:
            return None
        return AnalysisOptions(
            image=image,
            partition=None if sel is None or sel == -1 else int(sel),
            output_dir=self.output_edit.text(),
            detect_timestomping=self.timestomp.isChecked(),
            carve=self.carve.isChecked(),
            carve_scope=self.scope.currentData(),
            include_implausible=self.implausible.isChecked(),
            report=self.report.isChecked(),
            records=self.records.isChecked(),
        )