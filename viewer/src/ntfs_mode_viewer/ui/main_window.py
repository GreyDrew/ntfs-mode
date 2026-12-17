# Copyright 2026 Midg.Inc Forensics. Licensed under the Apache License, Version 2.0.
"""The main window: wires the views to the service and the workers."""

from __future__ import annotations

import dataclasses
import functools
import os
import platform
import shutil
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

import PySide6
from PySide6.QtCore import QSettings, QStandardPaths, QUrl, Qt, qVersion
from PySide6.QtGui import QAction, QActionGroup, QDesktopServices, QFont, QKeySequence
from PySide6.QtWidgets import (
    QApplication, QFileDialog, QLabel, QListWidget, QListWidgetItem, QMainWindow, QMessageBox,
    QPlainTextEdit, QProgressBar, QPushButton, QSplitter, QTabWidget, QVBoxLayout, QWidget,
    QHBoxLayout,
)

from ntfs_mode_viewer import __version__
from ntfs_mode_viewer.core_api.models import (
    AnalysisResult, CaseDetails, ImageInfo, ProgressTracker, expected_phases, human_size,
)
from ntfs_mode_viewer.core_api.service import detect_artifact_type
from ntfs_mode_viewer.ui import theme
from ntfs_mode_viewer.ui.config_panel import ConfigPanel
from ntfs_mode_viewer.ui.dialogs import (
    FONT_SIZES, CaseDialog, DisplayDialog, DonateDialog, HashDialog, any_configured,
)
from ntfs_mode_viewer.ui.help_dialogs import AboutDialog, HowToDialog, ShortcutsDialog
from ntfs_mode_viewer.ui.findings import FindingsView
from ntfs_mode_viewer.ui.records import RecordsView
from ntfs_mode_viewer.ui.timeline import TimelineView
from ntfs_mode_viewer.ui.triage import TriageView
from ntfs_mode_viewer.ui.widgets import app_icon, plain_label
from ntfs_mode_viewer.ui.workers import AnalysisWorker, HashWorker, InspectWorker
from ntfs_mode_viewer.ui.store import is_store_build

TABS = ("Configuration", "Findings", "Records", "Timeline", "Triage")
IMAGE_FILTER = ("All supported (*.E01 *.e01 *.Ex01 *.ex01 *.raw *.dd *.img *.001 "
                "$MFT $MFTMirr $LogFile $Secure $UsnJrnl $J $SDS $Bitmap $Boot);;"
                "Disk images (*.E01 *.e01 *.Ex01 *.ex01 *.raw *.dd *.img *.001);;"
                "NTFS artifacts ($MFT $MFTMirr $LogFile $Secure $UsnJrnl $J $SDS $Bitmap $Boot);;"
                "All files (*)")

RECENT_MAX = 5

#: artifact kind -> menu label
ARTIFACT_LABELS = {
    "auto":     "Auto-detect and load…",
    "mft":      "$MFT…",
    "mftmirr":  "$MFTMirr…",
    "logfile":  "$LogFile…",
    "usnjrnl":  "$UsnJrnl:$J…",
    "sds":      "$Secure:$SDS…",
    "bitmap":   "$Bitmap (requires $Boot)…",
    "boot":     "$Boot (requires $Bitmap)…",
    "i30":      "$I30…",
}

#: Role for the "what is this row?" payload on evidence_list items.
EV_KIND_ROLE = Qt.ItemDataRole.UserRole


#: Normalised file name -> artifact kind. Names are matched after lower-casing, dropping
#: "$" and turning ":" into "_", so "$UsnJrnl:$J", "$UsnJrnl_$J" and "$J" all map to
#: "usnjrnl". A leading "$" in the real name is required (see guess_artifact_kind).
_NAME_KINDS = {
    "mft": "mft", "mftmirr": "mftmirr", "logfile": "logfile",
    "j": "usnjrnl", "usnjrnl": "usnjrnl", "usnjrnl_j": "usnjrnl", "usnjrnlj": "usnjrnl",
    "sds": "sds", "secure": "sds", "secure_sds": "sds",
    "bitmap": "bitmap", "boot": "boot",
    "i30": "i30",
}


def guess_artifact_kind(path: str) -> str | None:
    """Artifact kind from the file NAME, or ``None`` when the name says nothing.

    Content sniffing cannot tell $MFT from $MFTMirr (both hold the same kind of
    records) and misses a $J that starts with its sparse zero region, so the name
    is tried first and the service's own detection second."""
    name = Path(path).name
    if "$" not in name:
        return None
    lowered = name.lower()
    stem, ext = os.path.splitext(lowered)
    if ext in (".bin", ".dat"):
        lowered = stem
    return _NAME_KINDS.get(lowered.replace("$", "").replace(":", "_"))


def classify_input(path: str) -> str | None:
    """Artifact kind for ``path``, or ``None`` if it should be treated as an image."""
    return guess_artifact_kind(path) or detect_artifact_type(path)


def resource_root() -> Path:
    """Folder holding docs/: next to the executable when frozen (cx_Freeze), the
    viewer folder otherwise. ``__file__`` is inside library.zip in a frozen build,
    so parents[...] cannot be used there."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parents[3]


def default_output_dir() -> str:
    docs = QStandardPaths.writableLocation(QStandardPaths.StandardLocation.DocumentsLocation)
    base = Path(docs) if docs and Path(docs).is_dir() else Path.home()
    return str(base / "ntfs-mode-results")


class MainWindow(QMainWindow):
    def __init__(self, service) -> None:
        super().__init__()
        self.service = service
        self.settings = QSettings("Midg", "ntfs-mode-viewer")
        self._session = 0
        self._retired: list = []
        self._shortcuts: list[tuple[str, str]] = []
        self._image = ""
        self._artifacts: dict[str, str] = {}
        self._info: ImageInfo | None = None
        self._result: AnalysisResult | None = None
        self._hashes: dict | None = None
        self._hash_note = "Hashing has not run."
        self._verify_note = ""
        self._tracker: ProgressTracker | None = None
        self._inspect: InspectWorker | None = None
        self._hasher: HashWorker | None = None
        self._verifier: HashWorker | None = None
        self._runner: AnalysisWorker | None = None
        # _update_actions() touches menu actions, which _build_menus() creates after
        # _build_body(); it is a no-op until then (see _update_actions).
        self._menus_built = False

        self.setWindowTitle("ntfs-mode viewer")
        self.setWindowIcon(app_icon())
        self.setAcceptDrops(True)
        geometry = self.settings.value("window/geometry")
        if geometry:
            self.restoreGeometry(geometry)
        else:
            self.resize(1440, 900)

        try:
            points = int(self.settings.value("display/font", 10))
        except (TypeError, ValueError):
            points = 10
        self._font_points = points if points in {p for _, p in FONT_SIZES} else 10
        self._contrast = self.settings.value("display/contrast", False, type=bool)
        self._theme_key = str(self.settings.value("theme2", theme.DEFAULT_THEME))
        if self._theme_key not in theme.THEMES:
            self._theme_key = theme.DEFAULT_THEME
        self._font_key = str(self.settings.value("display/family", theme.DEFAULT_FONT))
        if self._font_key not in {c.key for c in theme.FONT_CHOICES}:
            self._font_key = theme.DEFAULT_FONT

        self._build_body()
        self._restore_layout()
        self._build_menus()
        self._build_statusbar()
        self._apply_display()
        self._update_actions()
        self._log("Session started")

    # ------------------------------------------------------------------ layout

    def _build_body(self) -> None:
        left = QWidget()
        lv = QVBoxLayout(left)
        lv.setContentsMargins(0, 0, 0, 0)
        lv.setSpacing(0)
        lv.addWidget(plain_label("EVIDENCE", name="section"))
        self.evidence_list = QListWidget()
        self.evidence_list.setFocusPolicy(Qt.FocusPolicy.ClickFocus)
        self.evidence_list.setSelectionMode(QListWidget.SelectionMode.SingleSelection)
        self.evidence_list.currentItemChanged.connect(self._update_actions)
        lv.addWidget(self.evidence_list, 1)

        ev_bar = QWidget()
        evh = QHBoxLayout(ev_bar)
        evh.setContentsMargins(10, 6, 10, 6)
        self.btn_remove_evidence = QPushButton("Remove selected")
        self.btn_remove_evidence.clicked.connect(self._on_remove_selected_evidence)
        self.btn_clear_evidence = QPushButton("Clear evidence")
        self.btn_clear_evidence.clicked.connect(self._on_clear_evidence)
        evh.addWidget(self.btn_remove_evidence, 1)
        evh.addWidget(self.btn_clear_evidence, 1)
        lv.addWidget(ev_bar)

        foot = QWidget()
        fh = QHBoxLayout(foot)
        fh.setContentsMargins(10, 10, 10, 10)
        self.btn_analyze = QPushButton("Analyze")
        self.btn_analyze.setObjectName("primary")
        self.btn_analyze.clicked.connect(self._on_analyze)
        self.btn_stop = QPushButton("Stop")
        self.btn_stop.clicked.connect(self._on_stop)
        fh.addWidget(self.btn_analyze, 1)
        fh.addWidget(self.btn_stop)
        lv.addWidget(foot)

        self.config = ConfigPanel(str(self.settings.value("output_dir", default_output_dir())))
        self.config.open_image_requested.connect(self._pick_input)
        self.config.output_dir_requested.connect(self._pick_output_dir)
        self.config.changed.connect(self._update_actions)
        self.findings_view = FindingsView()
        self.records_view = RecordsView()
        self.timeline_view = TimelineView()
        self.triage_view = TriageView()
        self.timeline_view.finding_requested.connect(self._show_finding)
        self.tabs = QTabWidget()
        for widget, name in zip((self.config, self.findings_view, self.records_view,
                                 self.timeline_view, self.triage_view), TABS):
            self.tabs.addTab(widget, name)

        right = QWidget()
        rv = QVBoxLayout(right)
        rv.setContentsMargins(0, 0, 0, 0)
        rv.setSpacing(0)
        rv.addWidget(plain_label("PROGRESS", name="section"))
        self.progress = QProgressBar()
        self.progress.setRange(0, 100)
        self.progress.setTextVisible(False)
        self.progress.setFixedHeight(6)
        rv.addWidget(self.progress)
        self.phase_label = plain_label("Idle", name="muted")
        self.phase_label.setContentsMargins(12, 6, 12, 6)
        rv.addWidget(self.phase_label)
        self.log_view = QPlainTextEdit()
        self.log_view.setReadOnly(True)
        self.log_view.setMaximumBlockCount(5000)
        self.log_view.setObjectName("log")
        rv.addWidget(self.log_view, 1)

        log_bar = QWidget()
        lb = QHBoxLayout(log_bar)
        lb.setContentsMargins(10, 6, 10, 6)
        self.btn_copy_log = QPushButton("Copy log")
        self.btn_copy_log.setToolTip("Copy the whole progress log to the clipboard")
        self.btn_copy_log.clicked.connect(self._copy_log)
        self.btn_clear_log = QPushButton("Clear log")
        self.btn_clear_log.setToolTip("Empty the progress log (results are not affected)")
        self.btn_clear_log.clicked.connect(self._clear_log)
        lb.addStretch(1)
        lb.addWidget(self.btn_copy_log)
        lb.addWidget(self.btn_clear_log)
        rv.addWidget(log_bar)

        self.split = QSplitter(Qt.Orientation.Horizontal)
        for w in (left, self.tabs, right):
            self.split.addWidget(w)
        self.split.setSizes([270, 780, 390])
        self.split.setStretchFactor(1, 1)
        self.split.setChildrenCollapsible(False)
        self.setCentralWidget(self.split)
        self.tabs.setCurrentIndex(0)
        self._render_evidence()

    def _restore_layout(self) -> None:
        state = self.settings.value("window/splitter")
        if state:
            self.split.restoreState(state)
        # Always open on the Configuration tab, whatever tab was open last time.
        self.tabs.setCurrentIndex(0)

    def _build_menus(self) -> None:
        mb = self.menuBar()

        # ── File ──
        f = mb.addMenu("&File")
        self.act_open = self._action(f, "Open Image or Artifact…", self._pick_input,
                                     QKeySequence.StandardKey.Open)
        self.recent_menu = f.addMenu("Recent Images")
        self._rebuild_recent()

        artifact_menu = f.addMenu("Open Artifact")
        self.act_open_artifact: dict[str, QAction] = {}
        for key in ("auto", "mft", "mftmirr", "logfile", "usnjrnl", "sds", "bitmap", "boot", "i30"):
            a = QAction(ARTIFACT_LABELS[key], self)
            a.triggered.connect(lambda _=False, k=key: self._open_artifact(k))
            artifact_menu.addAction(a)
            self.act_open_artifact[key] = a
            if key == "auto":
                artifact_menu.addSeparator()

        f.addSeparator()

        self.copy_menu = f.addMenu("Save a Copy Of")
        self.copy_menu.setEnabled(False)
        self.act_copy = {}
        for key, label in (
            ("findings", "Findings (JSON lines)…"),
            ("findings_text", "Findings (text)…"),
            ("records", "Records (JSON lines)…"),
            ("report", "Triage report (HTML)…"),
        ):
            a = QAction(label, self)
            a.setEnabled(False)
            a.triggered.connect(lambda _=False, k=key: self._save_copy(k))
            self.copy_menu.addAction(a)
            self.act_copy[key] = a

        self.act_folder = self._action(f, "Open Results Folder", self._open_results_folder)
        self.act_folder.setEnabled(False)
        f.addSeparator()
        self._action(f, "Quit", self.close, QKeySequence("Ctrl+Q"))

        # ── Edit ──
        e = mb.addMenu("&Edit")
        self._action(e, "Find Record…", self._focus_filter, QKeySequence.StandardKey.Find)
        e.addSeparator()
        self._action(e, "Copy Progress Log", self._copy_log)
        self._action(e, "Clear Progress Log", self._clear_log, QKeySequence("Ctrl+Shift+L"))

        # ── View ──
        v = mb.addMenu("&View")
        for i, name in enumerate(TABS):
            self._action(v, f"Show {name}", lambda _=False, i=i: self.tabs.setCurrentIndex(i),
                         QKeySequence(f"Ctrl+{i + 1}"))
        v.addSeparator()
        self._act_fullscreen = QAction("Full Screen", self)
        self._act_fullscreen.setShortcut(QKeySequence("F11"))
        self._act_fullscreen.setCheckable(True)
        self._act_fullscreen.triggered.connect(self._toggle_fullscreen)
        v.addAction(self._act_fullscreen)
        self._note_shortcut(self._act_fullscreen)
        v.addSeparator()
        tm = v.addMenu("Theme")
        self._theme_group = QActionGroup(self)
        self._theme_group.setExclusive(True)
        self._theme_actions: dict[str, QAction] = {}
        for key, tk in theme.THEMES.items():
            act = QAction(tk.name, self)
            act.setCheckable(True)
            act.setChecked(key == self._theme_key)
            act.triggered.connect(lambda _=False, k=key: self._set_theme(k))
            self._theme_group.addAction(act)
            tm.addAction(act)
            self._theme_actions[key] = act

        # ── Tools ──
        t = mb.addMenu("&Tools")
        self.act_run = self._action(t, "Analyze", self._on_analyze, QKeySequence("Ctrl+Return"))
        self.act_stop = self._action(t, "Stop", self._on_stop, QKeySequence("Ctrl+."))
        t.addSeparator()
        self.act_hash = self._action(t, "Image Hashes…", self._open_hashes)
        self._action(t, "Open Terminal Here", self._open_terminal)

        # ── Settings ──
        s = mb.addMenu("&Settings")
        self._action(s, "Preferences…", self._open_display, QKeySequence("Ctrl+,"))

        # ── Help ──
        h = mb.addMenu("&Help")
        self._action(h, "Documentation", self._open_documentation)
        self._action(h, "How to use…", self._open_howto)
        self._action(h, "Keyboard shortcuts…", self._open_shortcuts)
        if not is_store_build():   # the Store delivers updates itself
            self._action(h, "Check for Updates…", self._check_for_updates)
        self._action(h, "Report a Bug…", self._open_bug_report)
        if any_configured():
            self._action(h, "Support the Project", self._support_project)
        h.addSeparator()
        self._action(h, "About", self._about)
        self._menus_built = True

    def _action(self, menu, text, slot, shortcut=None) -> QAction:
        a = QAction(text, self)
        if shortcut is not None:
            a.setShortcut(QKeySequence(shortcut))
            self._note_shortcut(a)
        a.triggered.connect(slot)
        menu.addAction(a)
        return a

    def _note_shortcut(self, a: QAction) -> None:
        keys = a.shortcut().toString(QKeySequence.SequenceFormat.NativeText)
        if keys:
            self._shortcuts.append((keys, a.text().replace("&", "").replace("…", "")))

    def _build_statusbar(self) -> None:
        sb = self.statusBar()
        self._state = QLabel("Ready")
        self._context = plain_label("no evidence loaded", name="mono")
        self._phase_status = plain_label("", name="mono")
        self._hash_chip = QPushButton("Hashes: none")
        self._hash_chip.setObjectName("chip")
        self._hash_chip.setToolTip("Hashes of the image file as stored")
        self._hash_chip.clicked.connect(self._open_hashes)
        sb.addWidget(self._state)
        sb.addWidget(self._context, 1)
        sb.addPermanentWidget(self._phase_status)
        sb.addPermanentWidget(self._hash_chip)
        sb.addPermanentWidget(QLabel(f"viewer {__version__}"))

    # ------------------------------------------------------------------ helpers

    def _log(self, message: str) -> None:
        self.log_view.appendPlainText(f"{datetime.now():%H:%M:%S}  {message}")

    def _clear_log(self) -> None:
        self.log_view.clear()

    def _copy_log(self) -> None:
        QApplication.clipboard().setText(self.log_view.toPlainText())
        self.statusBar().showMessage("Progress log copied to the clipboard", 3000)

    def _log_trace(self, text: str) -> None:
        self._log("TRACEBACK\n" + text.rstrip())

    def _set_state(self, state: str, context: str = "") -> None:
        self._state.setText(state)
        if context:
            self._context.setText(context)

    def _busy(self) -> bool:
        return any(w is not None and w.isRunning() for w in (self._runner, self._inspect))

    def _analysis_running(self) -> bool:
        return self._runner is not None and self._runner.isRunning()

    def _engine_text(self) -> str:
        try:
            return str(self.service.engine_version())
        except Exception as e:
            return f"unavailable ({e})"

    def _engine_ok(self) -> bool:
        try:
            self.service.engine_version()
        except Exception as e:
            self._log(f"ERROR  engine: {e}")
            QMessageBox.critical(self, "Engine unavailable", str(e))
            return False
        return True

    def _update_actions(self) -> None:
        if not self._menus_built:
            # Called from _render_evidence() while the body is still being built;
            # __init__ calls this again once the menus exist.
            return
        running = self._runner is not None and self._runner.isRunning()
        inspecting = self._inspect is not None and self._inspect.isRunning()
        have_evidence = bool(self._image) or bool(self._artifacts)
        can_run = (not running and not inspecting and have_evidence
                   and self.config.options(self._image) is not None)
        self.btn_analyze.setEnabled(can_run)
        self.act_run.setEnabled(can_run)
        self.btn_stop.setEnabled(running)
        self.act_stop.setEnabled(running)
        self.act_open.setEnabled(not running and not inspecting)
        for a in self.act_open_artifact.values():
            a.setEnabled(not running and not inspecting)
        self.recent_menu.setEnabled(not running and not inspecting)
        self.act_hash.setEnabled(bool(self._image))
        self.btn_remove_evidence.setEnabled(
            not running and self._selected_evidence_payload() is not None
        )
        self.btn_clear_evidence.setEnabled(not running and have_evidence)
        paths = self._result.paths if self._result else None
        have = {
            "findings": paths and Path(paths.findings).is_file(),
            "findings_text": paths and Path(paths.findings_text).is_file(),
            "records": paths and Path(paths.records).is_file(),
            "report": bool(self._result and self._result.report_path),
        }
        for key, act in self.act_copy.items():
            act.setEnabled(bool(have[key]))
        self.copy_menu.setEnabled(bool(paths))
        self.act_folder.setEnabled(bool(paths))

    def _selected_evidence_payload(self):
        """Return ``("image",)`` or ``("artifact", kind)`` for the current row,
        or ``None`` if the selected row is a header / not selectable."""
        it = self.evidence_list.currentItem()
        if it is None:
            return None
        payload = it.data(EV_KIND_ROLE)
        if not isinstance(payload, tuple) or not payload:
            return None
        return payload

    def _render_evidence(self) -> None:
        lw = self.evidence_list
        keep = self._selected_evidence_payload()
        lw.blockSignals(True)
        lw.clear()

        def head(text: str) -> None:
            it = QListWidgetItem(text)
            it.setFlags(Qt.ItemFlag.NoItemFlags)
            f = QFont(self.font())
            f.setBold(True)
            it.setFont(f)
            lw.addItem(it)

        def line(text: str, tip: str = "", payload: tuple | None = None) -> None:
            it = QListWidgetItem(text)
            if payload is None:
                it.setFlags(Qt.ItemFlag.ItemIsEnabled)
            else:
                it.setFlags(Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsSelectable)
                it.setData(EV_KIND_ROLE, payload)
            if tip:
                it.setToolTip(tip)
            lw.addItem(it)

        head("LOADED EVIDENCE")
        if not self._image and not self._artifacts:
            line("No image or artifacts loaded")
        if self._image:
            line(f"Image: {Path(self._image).name}", self._image, ("image",))
        for kind, path in sorted(self._artifacts.items()):
            label = ARTIFACT_LABELS.get(kind, kind).rstrip("…")
            line(f"{label}  {Path(path).name}", path, ("artifact", kind))

        if self._image:
            head("")
            head("PARTITIONS")
            if not self._info:
                line("Inspecting…")
            else:
                for p in self._info.partitions:
                    title = f"NTFS {p.ntfs_index}" if p.is_ntfs else f"Slot {p.slot}"
                    line(f"{title}   {human_size(p.size)}",
                         p.summary + (f"\n{p.detail}" if p.detail else ""))
                    if p.is_ntfs and not p.has_journal:
                        line(f"   ⚠ {p.summary}", p.detail)

        head("")
        head("ARTIFACTS (this run)")
        if not self._result:
            line("Run an analysis to see what was read")
            self._restore_selection(keep)
            lw.blockSignals(False)
            self._update_actions()
            return
        for a in self._result.findings.artefacts:
            if a.read:
                line(f"✓ {a.name}", a.counts_text)
            else:
                line(f"✗ {a.name}: {a.reason or 'not read'}", a.reason)
        self._restore_selection(keep)
        lw.blockSignals(False)
        self._update_actions()

    def _restore_selection(self, payload) -> None:
        """Re-select the row that was selected before the list was rebuilt."""
        if payload is None:
            return
        lw = self.evidence_list
        for i in range(lw.count()):
            if lw.item(i).data(EV_KIND_ROLE) == payload:
                lw.setCurrentRow(i)
                return

    # ---------------------------------------------------------- remove / clear

    def _on_remove_selected_evidence(self) -> None:
        payload = self._selected_evidence_payload()
        if payload is None:
            return
        if payload[0] == "image":
            self._drop_image()
        elif payload[0] == "artifact":
            self._drop_artifact(payload[1])
        self._render_evidence()
        self._update_actions()

    def _on_clear_evidence(self) -> None:
        if not (self._image or self._artifacts):
            return
        if self._analysis_running():
            QMessageBox.information(
                self, "Analysis running",
                "Stop the analysis before clearing evidence.",
            )
            return
        answer = QMessageBox.question(
            self, "Clear evidence",
            "Remove the loaded image and every loaded artifact from this session?\n\n"
            "Results already written to disk are not deleted.",
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        self._drop_image()
        self.service.clear_artifacts()
        self._artifacts = {}
        self._result = None
        self._tracker = None
        self._clear_views()
        self._render_evidence()
        self._set_state("Ready", "no evidence loaded")
        self._update_actions()

    def _drop_image(self) -> None:
        # Retire any in-flight inspectors/hashers so their results do not land
        # after the image was dropped.
        self._retire(self._inspect, self._hasher, self._verifier)
        self._hasher = self._verifier = None
        self._inspect = None
        self._session += 1  # invalidate pending callbacks
        self._image = ""
        self._info = None
        self._hashes = None
        self._hash_note = "Hashing has not run."
        self._verify_note = ""
        self._hash_chip.setText("Hashes: none")
        self.config.set_image("", None)
        self.setWindowTitle("ntfs-mode viewer")
        self._log("Image removed from evidence.")

    def _drop_artifact(self, kind: str) -> None:
        self.service.unload_artifact(kind)
        self._artifacts = self.service.list_loaded_artifacts()
        self._log(f"Artifact removed: {kind}")

    # ------------------------------------------------------------ recent images

    def _recent_list(self) -> list[str]:
        raw = self.settings.value("recent_images", [])
        if isinstance(raw, str):
            raw = [raw]
        return [str(p) for p in (raw or []) if p]

    def _add_recent(self, path: str) -> None:
        items = [p for p in self._recent_list() if p != path]
        items.insert(0, path)
        self.settings.setValue("recent_images", items[:RECENT_MAX])
        self._rebuild_recent()

    def _clear_recent(self) -> None:
        self.settings.setValue("recent_images", [])
        self._rebuild_recent()

    def _rebuild_recent(self) -> None:
        self.recent_menu.clear()
        existing = [p for p in self._recent_list() if Path(p).is_file()]
        if not existing:
            a = QAction("No recent images", self)
            a.setEnabled(False)
            self.recent_menu.addAction(a)
            return
        for p in existing:
            a = QAction(p, self)
            a.triggered.connect(lambda _=False, p=p: self.open_image(p))
            self.recent_menu.addAction(a)
        self.recent_menu.addSeparator()
        clear = QAction("Clear Recent Images", self)
        clear.triggered.connect(self._clear_recent)
        self.recent_menu.addAction(clear)

    # --------------------------------------------------------------- drag & drop

    def dragEnterEvent(self, event) -> None:
        md = event.mimeData()
        if md.hasUrls() and any(u.isLocalFile() for u in md.urls()):
            event.acceptProposedAction()
        else:
            event.ignore()

    def dropEvent(self, event) -> None:
        files = [u.toLocalFile() for u in event.mimeData().urls()
                 if u.isLocalFile() and Path(u.toLocalFile()).is_file()]
        if not files:
            event.ignore()
            return
        event.acceptProposedAction()
        if self._analysis_running():
            QMessageBox.information(self, "Analysis running",
                                    "Stop the analysis before loading evidence.")
            return
        artifacts: list[tuple[str, str]] = []
        images: list[str] = []
        for f in files:
            kind = classify_input(f)
            if kind is None:
                images.append(f)
            else:
                artifacts.append((kind, f))
        # Every dropped artifact is loaded (an $Bitmap and its $Boot arrive together).
        loaded = [self._load_artifact(kind, f) for kind, f in artifacts]
        if any(loaded):
            self._after_artifacts_changed()
        if images:
            if len(images) > 1:
                self._log(f"{len(images)} images were dropped; opening the first one only.")
            self.open_image(images[0])

    # ------------------------------------------------------------------- input

    def _pick_input(self) -> None:
        start = str(self.settings.value("last_image_dir", ""))
        path, _ = QFileDialog.getOpenFileName(
            self, "Open evidence image or artifact", start, IMAGE_FILTER
        )
        if path:
            self.settings.setValue("last_image_dir", str(Path(path).parent))
            self._open_input_path(path)

    def _open_input_path(self, path: str) -> None:
        """Detect what the user picked and route it: artifact or image."""
        kind = classify_input(path)
        if kind is not None:
            self._open_artifact_from_path(kind, path)
        else:
            self.open_image(path)

    def _open_artifact(self, kind: str) -> None:
        if self._analysis_running():
            QMessageBox.information(self, "Analysis running",
                                    "Stop the analysis before loading an artifact.")
            return
        if not self._engine_ok():
            return
        start = str(self.settings.value("last_artifact_dir", ""))
        path, _ = QFileDialog.getOpenFileName(
            self, f"Open {ARTIFACT_LABELS.get(kind, kind).rstrip('…')}", start, "All files (*)"
        )
        if not path:
            return
        self.settings.setValue("last_artifact_dir", str(Path(path).parent))
        self._open_artifact_from_path(kind, path)

    def _open_artifact_from_path(self, kind: str, path: str) -> None:
        if self._analysis_running():
            QMessageBox.information(self, "Analysis running",
                                    "Stop the analysis before loading an artifact.")
            return
        if self._load_artifact(kind, path):
            self._after_artifacts_changed()

    def _load_artifact(self, kind: str, path: str) -> bool:
        """Load one artifact into the service. Returns False (after telling the
        user) when it could not be loaded."""
        try:
            if kind == "auto":
                actual = self.service.detect_and_load(path)
                self._artifacts = self.service.list_loaded_artifacts()
                self._log(f"Loaded auto-detected artifact ({actual}): {path}")
            else:
                self.service.load_artifact(kind, path)
                self._artifacts = self.service.list_loaded_artifacts()
                self._log(f"Loaded artifact ({kind}): {path}")
        except Exception as e:
            self._log(f"ERROR  loading artifact: {e}")
            QMessageBox.critical(self, "Could not load artifact", str(e))
            return False
        return True

    def _after_artifacts_changed(self) -> None:
        self._render_evidence()
        self._update_actions()
        self._set_state("Ready", f"{len(self._artifacts)} artifact(s) loaded")

    def open_image(self, path: str) -> None:
        if self._analysis_running():
            QMessageBox.information(self, "Analysis running",
                                    "Stop the analysis before opening another image.")
            return
        if not self._engine_ok():
            return
        self._session += 1
        session = self._session
        self._retire(self._inspect, self._hasher, self._verifier)
        self._verifier = None
        self._image, self._info, self._result, self._hashes = path, None, None, None
        self._hash_note = "Hashing has not finished."
        self._verify_note = ""
        self.config.set_image(path, None)
        self._clear_views()
        self._render_evidence()
        self._hash_chip.setText("Hashes: …")
        self.setWindowTitle(f"{Path(path).name} - ntfs-mode viewer")
        self._set_state("Inspecting", Path(path).name)
        self._log(f"Opening {path}")
        self._log("Reading the partition table and probing each NTFS journal; "
                  "this can take a while on large images.")
        w = InspectWorker(self.service, path)
        w.done.connect(functools.partial(self._on_inspected, session=session))
        w.failed.connect(functools.partial(self._on_inspect_failed, session=session))
        w.trace.connect(self._log_trace)
        self._inspect = w
        w.start()
        self._start_hashing(path, session)
        self._update_actions()

    def _retire(self, *workers) -> None:
        for w in workers:
            if w is None:
                continue
            w.cancel()
            # Connect before checking, so a worker that ends in between is not
            # left in _retired forever.
            self._retired.append(w)
            w.finished.connect(functools.partial(self._forget, w))
            if not w.isRunning():
                self._forget(w)

    def _forget(self, w) -> None:
        if w in self._retired:
            self._retired.remove(w)

    def _on_inspected(self, info: ImageInfo, session: int) -> None:
        if session != self._session:
            return
        self._info = info
        self._add_recent(self._image)
        self.config.set_image(self._image, info)
        self._render_evidence()
        n = len(info.ntfs_partitions)
        self._log(f"Container: {info.description or info.format}")
        self._log(f"{n} NTFS partition(s) found")
        for p in info.ntfs_partitions:
            self._log(f"  NTFS {p.ntfs_index}: {p.summary}")
        self._set_state("Ready", f"{Path(self._image).name}  ·  {n} NTFS partition(s)")
        if n == 0:
            QMessageBox.warning(
                self, "No NTFS partition",
                "No NTFS partition was found in this file.\n\n"
                "If it is a single NTFS artifact such as $MFT or $J rather than a disk "
                "image, remove it and load it with File → Open Artifact instead.")
        self._update_actions()

    def _on_inspect_failed(self, message: str, session: int) -> None:
        if session != self._session:
            return
        # The hasher was started for this same image; stop it and reset its state.
        self._retire(self._hasher)
        self._hasher = None
        self._image = ""
        self._info = None
        self._hashes = None
        self._hash_note = "Hashing has not run."
        self._hash_chip.setText("Hashes: none")
        self.config.set_image("", None)
        self.setWindowTitle("ntfs-mode viewer")
        self._render_evidence()
        self._set_state("Error", "could not open image")
        self._log(f"ERROR  {message}")
        QMessageBox.critical(self, "Could not open image", message)
        self._update_actions()

    def _pick_output_dir(self) -> None:
        d = QFileDialog.getExistingDirectory(self, "Choose the results folder",
                                             self.config.output_edit.text())
        if d:
            self.settings.setValue("output_dir", d)
            self.config.set_output_dir(d)

    # ----------------------------------------------------------------- hashing

    def _start_hashing(self, path: str, session: int) -> None:
        h = HashWorker(self.service, path)
        h.progress.connect(functools.partial(self._on_hash_progress, session=session))
        h.done.connect(functools.partial(self._on_hashes, session=session))
        h.failed.connect(functools.partial(self._on_hash_failed, session=session))
        h.cancelled.connect(functools.partial(self._on_hash_stopped, session=session))
        h.trace.connect(self._log_trace)
        self._hasher = h
        h.start()

    def _on_hash_progress(self, pct: int, session: int) -> None:
        if session == self._session:
            self._hash_chip.setText(f"Hashing {pct}%")

    def _on_hash_stopped(self, session: int) -> None:
        if session == self._session:
            self._hash_chip.setText("Hashes: stopped")

    def _on_hashes(self, hashes: dict, session: int) -> None:
        if session != self._session:
            return
        self._hashes = hashes
        self._hash_note = ""
        self._hash_chip.setText("Hashes ready")
        self._log("Image hashes computed (SHA-256 " + hashes.get("sha256", "")[:16] + "…)")

    def _on_hash_failed(self, message: str, session: int) -> None:
        if session != self._session:
            return
        self._hash_note = f"Hashing failed: {message}"
        self._hash_chip.setText("Hashes: failed")
        self._log(f"ERROR  hashing: {message}")

    def _open_hashes(self) -> None:
        note = " ".join(n for n in (self._hash_note, self._verify_note) if n)
        HashDialog(self, self._image, self._hashes, note).exec()

    def _verify_after_run(self) -> None:
        if not (self.config.verify.isChecked() and self._image):
            return
        if not self._hashes:
            self._verify_note = "Re-hash skipped: the first hashes were not ready."
            self._log("Re-hash after the run skipped: the first hashes were not ready.")
            return
        session = self._session
        self._retire(self._verifier)
        w = HashWorker(self.service, self._image)
        w.progress.connect(functools.partial(self._on_verify_progress, session=session))
        w.done.connect(functools.partial(self._on_verified, session=session))
        w.failed.connect(functools.partial(self._on_verify_failed, session=session))
        w.trace.connect(self._log_trace)
        self._verify_note = "Re-hash after the run is in progress."
        self._log("Re-hashing the image to confirm it is unchanged.")
        self._verifier = w
        w.start()

    def _on_verify_progress(self, pct: int, session: int) -> None:
        if session == self._session:
            self._hash_chip.setText(f"Verifying {pct}%")

    def _on_verified(self, hashes: dict, session: int) -> None:
        if session != self._session or not self._hashes:
            return
        names = [k for k in ("md5", "sha1", "sha256") if self._hashes.get(k) and hashes.get(k)]
        same = bool(names) and all(self._hashes[k] == hashes[k] for k in names)
        if same:
            self._verify_note = "Re-hashed after the run: identical to the first hashes."
            self._hash_chip.setText("Hashes verified")
            self._log("Image re-hashed after the run: unchanged.")
        else:
            self._verify_note = "WARNING: the re-hash after the run does NOT match the first hashes."
            self._hash_chip.setText("Hashes: MISMATCH")
            self._log("ERROR  image hash changed between the first hash and the re-hash.")
            QMessageBox.warning(self, "Image hash mismatch", self._verify_note)

    def _on_verify_failed(self, message: str, session: int) -> None:
        if session == self._session:
            self._verify_note = f"Re-hash after the run failed: {message}"
            self._hash_chip.setText("Hashes: verify failed")
            self._log(f"ERROR  re-hash: {message}")

    # ---------------------------------------------------------------- analysis

    def _on_analyze(self) -> None:
        opts = self.config.options(self._image)
        if opts is None or self._busy():
            return
        if not self._engine_ok():
            return
        if opts.report:
            if self._hasher is not None and self._hasher.isRunning():
                answer = QMessageBox.question(
                    self, "Hashing still running",
                    "The image is still being hashed. If you continue now, the triage "
                    "report will say the hashes were not recorded.\n\nContinue anyway?")
                if answer != QMessageBox.StandardButton.Yes:
                    return
            dialog = CaseDialog(self)
            dialog.exec()
            if dialog.choice == "cancel":
                return
            if dialog.choice == "skip":
                self._log("Case details skipped; the report will not carry them.")
            known = self._hashes or {}
            opts = dataclasses.replace(
                opts,
                case=CaseDetails.from_dict(dialog.values()),
                hashes=tuple((k, known[k]) for k in ("md5", "sha1", "sha256") if known.get(k)),
            )
            if not opts.hashes:
                if self._image:
                    self._log("Image hashes were not ready; the report will say they were not recorded.")
                else:
                    self._log("No image is loaded, so the report will not include image hashes.")
        self._result = None
        self._clear_views()
        self._render_evidence()
        self._tracker = ProgressTracker(expected_phases(opts))
        self.progress.setValue(0)
        self.phase_label.setText(self._tracker.label)
        self._phase_status.setText(self._tracker.label)
        if self._image:
            if self._artifacts:
                self._log(f"An image is loaded, so the analysis runs in image mode; remove "
                          f"the image to analyse the {len(self._artifacts)} loose artifact(s) instead.")
            self._set_state("Running", Path(self._image).name)
            partition = "automatic" if opts.partition is None else f"NTFS {opts.partition}"
            self._log(f"Analysis started: partition {partition}, carve={opts.carve}, "
                      f"timestomp list={opts.detect_timestomping}")
        else:
            self._set_state("Running", f"artifact mode ({len(self._artifacts)} file(s))")
            self._log(f"Analysis started: artifact mode, "
                      f"{len(self._artifacts)} artifact(s) loaded, "
                      f"carve={opts.carve}, timestomp list={opts.detect_timestomping}")
        self._runner = AnalysisWorker(self.service, opts)
        self._runner.event.connect(self._on_event)
        self._runner.log.connect(self._log)
        self._runner.trace.connect(self._log_trace)
        self._runner.done.connect(self._on_done)
        self._runner.failed.connect(self._on_failed)
        self._runner.cancelled.connect(self._on_cancelled)
        self._runner.start()
        self._update_actions()

    def _on_event(self, event: dict) -> None:
        if self._tracker:
            pct = int(self._tracker.update(event) * 100)
            self.progress.setValue(pct)
            label = self._tracker.label
            self.phase_label.setText(label)
            self._phase_status.setText(f"{label}  ·  {pct}%")

    def _on_done(self, result: AnalysisResult) -> None:
        self._result = result
        self.progress.setValue(100)
        self.phase_label.setText("Complete")
        self._phase_status.setText("Complete")
        doc = result.findings
        self.findings_view.set_doc(doc)
        self.records_view.set_records(result.records, result.skipped_records,
                                     requested=result.records_requested)
        self.timeline_view.set_records(result.records)
        self.timeline_view.set_findings(doc.findings)
        if result.report_path:
            self.triage_view.set_report(result.report_path)
        else:
            self.triage_view.clear("No triage report was written for this run.")
        self.tabs.setTabText(1, f"Findings ({len(doc.findings):,})")
        self.tabs.setTabText(2, f"Records ({len(result.records):,})")
        self.tabs.setTabText(3, f"Timeline ({len(result.records):,})")
        self.tabs.setCurrentIndex(1)
        self._render_evidence()
        self._set_state("Complete", f"{len(doc.findings):,} findings")
        self._log(f"Complete: {len(doc.findings):,} findings, {len(result.records):,} records")
        self._log(f"Results in {result.paths.run_dir}")
        if doc.unread:
            self._log("Not read: " + ", ".join(a.name for a in doc.unread))
        self._update_actions()
        self._verify_after_run()

    def _show_finding(self, finding_id: str) -> None:
        """Open a finding on the Findings tab (a click on the timeline's findings lane)."""
        if self.findings_view.select_finding(finding_id):
            self.tabs.setCurrentIndex(1)
        else:
            self._log(f"Finding {finding_id} was not found on the Findings tab.")

    def _on_failed(self, message: str) -> None:
        if "--journal" in message and "required arguments" in message:
            message = ("$UsnJrnl:$J is required. The engine cannot analyse $LogFile or "
                       "other loose artifacts without it. Load $UsnJrnl:$J (File → Open "
                       "Artifact), or open a disk image instead.")
        self.phase_label.setText("Failed")
        self._phase_status.setText("Failed")
        self._set_state("Error", message[:80])
        self._log(f"ERROR  {message}")
        QMessageBox.critical(self, "Analysis failed", message)
        self._update_actions()

    def _on_cancelled(self) -> None:
        self.phase_label.setText("Stopped")
        self._phase_status.setText("Stopped")
        self._set_state("Stopped", "no results loaded")
        self._log("Analysis stopped. Nothing from this run is shown. Any partial files "
                  "stay in the results folder.")
        self._update_actions()

    def _on_stop(self) -> None:
        if self._runner is not None and self._runner.isRunning():
            self._runner.cancel()
            self.btn_stop.setEnabled(False)
            self._set_state("Stopping", "finishing the current step")
            self._log("Stop requested. The engine checks between steps, so this can take a moment.")

    def _clear_views(self) -> None:
        self.findings_view.clear()
        self.records_view.clear()
        self.timeline_view.clear()
        self.triage_view.clear()
        for i, name in enumerate(TABS):
            self.tabs.setTabText(i, name)
        self._phase_status.setText("")
        self.progress.setValue(0)
        self.phase_label.setText("Idle")

    # ------------------------------------------------------------------ results

    def _save_copy(self, key: str) -> None:
        if not self._result:
            return
        src = getattr(self._result.paths, key) if key != "report" else self._result.report_path
        if not src or not Path(src).is_file():
            return
        start_dir = str(self.settings.value("last_copy_dir", ""))
        if not start_dir or not Path(start_dir).is_dir():
            start_dir = str(Path.home())
        dest, _ = QFileDialog.getSaveFileName(
            self, "Save a copy", str(Path(start_dir) / Path(src).name))
        if not dest:
            return
        self.settings.setValue("last_copy_dir", str(Path(dest).parent))
        try:
            if os.path.abspath(dest) == os.path.abspath(src):
                return
            shutil.copy2(src, dest)
            self._log(f"Copied {Path(src).name} to {dest}")
        except OSError as e:
            self._log(f"ERROR  copy failed: {e}")
            QMessageBox.critical(self, "Copy failed", str(e))

    def _open_results_folder(self) -> None:
        if self._result:
            QDesktopServices.openUrl(QUrl.fromLocalFile(self._result.paths.run_dir))

    # ------------------------------------------------------------------ display

    def _set_theme(self, key: str) -> None:
        self._theme_key = key
        self.settings.setValue("theme2", key)
        act = self._theme_actions.get(key)
        if act is not None:
            act.setChecked(True)
        self._apply_display()

    def _open_display(self) -> None:
        DisplayDialog(self, self._font_points, self._contrast, self._on_display,
                      self._font_key).exec()

    def _on_display(self, points: int, contrast: bool, font_key: str) -> None:
        self._font_points, self._contrast, self._font_key = points, contrast, font_key
        self.settings.setValue("display/font", points)
        self.settings.setValue("display/contrast", contrast)
        self.settings.setValue("display/family", font_key)
        self._apply_display()

    def _apply_display(self) -> None:
        theme.apply_theme(self._theme_key, self._contrast, self._font_points, self._font_key)
        self._render_evidence()
        self.timeline_view.update()
        self.update()

    # ------------------------------------------------------------------- menus

    def _focus_filter(self) -> None:
        self.tabs.setCurrentIndex(2)
        self.records_view.focus_filter()

    def _toggle_fullscreen(self, checked: bool) -> None:
        if checked:
            self.showFullScreen()
        else:
            self.showNormal()

    def _open_terminal(self) -> None:
        if self._result:
            target = self._result.paths.run_dir
        elif self._image:
            target = str(Path(self._image).parent)
        elif self._artifacts:
            first = next(iter(self._artifacts.values()))
            target = str(Path(first).parent)
        else:
            target = os.getcwd()
        try:
            if os.name == "nt":
                subprocess.Popen(["cmd"], cwd=target,
                                 creationflags=subprocess.CREATE_NEW_CONSOLE, close_fds=True)
            elif sys.platform == "darwin":
                subprocess.Popen(["open", "-a", "Terminal", target], start_new_session=True)
            else:
                for exe in ("x-terminal-emulator", "gnome-terminal", "konsole",
                            "xfce4-terminal", "xterm"):
                    if shutil.which(exe):
                        subprocess.Popen([exe], cwd=target, start_new_session=True)
                        break
                else:
                    raise OSError("no terminal program found")
            self._log(f"Opened a terminal in {target}")
        except OSError as e:
            self._log(f"ERROR  could not open a terminal: {e}")

    def _open_documentation(self) -> None:
        candidates = [resource_root() / "docs" / "GUI.md"]
        if not getattr(sys, "frozen", False):
            parents = Path(__file__).resolve().parents
            if len(parents) > 4:
                candidates.append(parents[4] / "docs" / "GUI.md")
        candidates.append(Path("docs/GUI.md").resolve())
        for candidate in candidates:
            if candidate.is_file():
                QDesktopServices.openUrl(QUrl.fromLocalFile(str(candidate)))
                self._log(f"Opened {candidate}")
                return
        self._log("Documentation file not found")
        QMessageBox.information(
            self, "Documentation not found",
            "docs/GUI.md was not found next to the viewer.\n\nSearched:\n"
            + "\n".join(str(c) for c in candidates))

    def _open_howto(self) -> None:
        HowToDialog(self).exec()

    def _open_shortcuts(self) -> None:
        ShortcutsDialog(self, self._shortcuts).exec()

    def _open_bug_report(self) -> None:
        QDesktopServices.openUrl(QUrl("https://github.com/GreyDrew/ntfs-mode/issues/new"))

    def _check_for_updates(self) -> None:
        url = "https://sceneitnow.org/ntfs-mode/updates"
        if not QDesktopServices.openUrl(QUrl(url)):
            self._log(f"ERROR  could not open updates page: {url}")
            QMessageBox.warning(
                self, "Could not open updates page",
                f"The browser could not be opened for:\n{url}",
            )

    def _support_project(self) -> None:
        DonateDialog(self).exec()

    def _about(self) -> None:
        AboutDialog(
            self,
            self.windowIcon(),
            engine=self._engine_text(),
            viewer_version=__version__,
            python_version=platform.python_version(),
            pyside_version=PySide6.__version__,
            qt_version=qVersion(),
        ).exec()

    # ------------------------------------------------------------------ closing

    def _cancel_all_and_wait(self, timeout_ms: int = 10_000) -> None:
        """Cancel every worker, then wait for them against ONE shared deadline.
        terminate() is a last resort: a thread may be inside the native engine."""
        workers = [w for w in (self._runner, self._inspect, self._hasher, self._verifier,
                               *self._retired) if w is not None]
        for w in workers:
            w.cancel()
        deadline = time.monotonic() + timeout_ms / 1000
        stuck = []
        for w in workers:
            if not w.isRunning():
                continue
            remaining = max(0, int((deadline - time.monotonic()) * 1000))
            if not w.wait(remaining):
                stuck.append(w)
        for w in stuck:
            w.terminate()
            w.wait(1000)

    def closeEvent(self, event) -> None:
        if self._runner is not None and self._runner.isRunning():
            answer = QMessageBox.question(
                self, "Analysis running",
                "An analysis is still running. Stop it and quit? Results from this run "
                "will not be loaded.")
            if answer != QMessageBox.StandardButton.Yes:
                event.ignore()
                return
        if any(w is not None and w.isRunning()
               for w in (self._runner, self._inspect, self._hasher, self._verifier,
                         *self._retired)):
            self._set_state("Stopping", "closing; waiting for background work to stop")
            QApplication.processEvents()
        self._cancel_all_and_wait()
        out_dir = self.config.output_edit.text().strip()
        if out_dir:
            self.settings.setValue("output_dir", out_dir)
        self.settings.setValue("window/geometry", self.saveGeometry())
        self.settings.setValue("window/splitter", self.split.saveState())
        super().closeEvent(event)
