# Copyright 2026 Midg.Inc Forensics. Licensed under the Apache License, Version 2.0.
"""Small dialogs: image hashes, display settings, case details and Support.

The Support dialog makes no network calls. A link opens in the user's browser only
after a button press, and the dialog remains fully usable without a connection.
"""

from __future__ import annotations

from PySide6.QtCore import Qt, QUrl
from PySide6.QtGui import QDesktopServices, QGuiApplication, QPixmap
from PySide6.QtWidgets import (
    QApplication, QCheckBox, QComboBox, QDialog, QDialogButtonBox, QFormLayout,
    QFrame, QHBoxLayout, QLineEdit, QPlainTextEdit, QPushButton, QScrollArea,
    QVBoxLayout, QWidget,
)

from ntfs_mode_viewer.ui import theme
from ntfs_mode_viewer.ui.widgets import plain_label, resources_dir

FONT_SIZES = (("Normal", 10), ("Medium", 11), ("Large", 12), ("Extra large", 14))


class HashDialog(QDialog):
    """The image file's hashes as the viewer computed them, with a copy button each."""

    def __init__(self, parent, path: str, hashes: dict | None, note: str):
        super().__init__(parent)
        self.setWindowTitle("Image hashes")
        self.setMinimumWidth(560)
        layout = QVBoxLayout(self)
        layout.setSpacing(10)
        layout.addWidget(plain_label(path, name="mono", wrap=True, selectable=True))
        if note:
            layout.addWidget(plain_label(note, name="muted", wrap=True))
        form = QFormLayout()
        form.setVerticalSpacing(8)
        for label, key in (("MD5", "md5"), ("SHA-1", "sha1"), ("SHA-256", "sha256")):
            value = (hashes or {}).get(key, "")
            row = QWidget()
            h = QHBoxLayout(row)
            h.setContentsMargins(0, 0, 0, 0)
            h.addWidget(plain_label(value or "not computed", name="mono", wrap=True,
                                    selectable=True), 1)
            copy = QPushButton("Copy")
            copy.setEnabled(bool(value))
            copy.clicked.connect(lambda _=False, v=value: QApplication.clipboard().setText(v))
            h.addWidget(copy)
            form.addRow(label, row)
        layout.addLayout(form)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)


class DisplayDialog(QDialog):
    """Text size, font and contrast. Every change is applied at once.

    ``on_change(points, high_contrast, font_key)`` is called after each change.
    """

    def __init__(self, parent, font_points: int, high_contrast: bool, on_change,
                 font_key: str = theme.DEFAULT_FONT):
        super().__init__(parent)
        self.setWindowTitle("Display")
        self.setMinimumWidth(460)
        self._on_change = on_change

        layout = QVBoxLayout(self)
        layout.setSpacing(10)
        form = QFormLayout()
        form.setVerticalSpacing(8)
        form.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.AllNonFixedFieldsGrow)

        self._size = QComboBox()
        for label, points in FONT_SIZES:
            self._size.addItem(label, points)
        self._size.setCurrentIndex(max(self._size.findData(font_points), 0))

        self._family = QComboBox()
        for choice in theme.FONT_CHOICES:
            self._family.addItem(choice.label, choice.key)
        self._family.setCurrentIndex(max(self._family.findData(font_key), 0))

        # What the selected font is for, and which family is really in use.
        self._about = plain_label("", name="muted", wrap=True)

        self._contrast = QCheckBox("High contrast")
        self._contrast.setChecked(high_contrast)

        form.addRow("Text size", self._size)
        form.addRow("Font", self._family)
        form.addRow("", self._about)
        form.addRow("", self._contrast)
        layout.addLayout(form)

        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

        self._refresh_about()
        self._size.currentIndexChanged.connect(self._emit)
        self._family.currentIndexChanged.connect(self._emit)
        self._contrast.toggled.connect(self._emit)

    def _refresh_about(self) -> None:
        choice = theme.font_choice(self._family.currentData())
        family, first = theme.resolve_font(choice.key)
        if not choice.candidates:
            status = "Using the system font."
        elif not family:
            status = "None of these fonts is installed; using the system font."
        elif first:
            status = f"Using {family}."
        else:
            status = f"{choice.candidates[0]} is not installed; using {family}."
        self._about.setText(f"{choice.use}\n{status}")

    def _emit(self) -> None:
        self._refresh_about()
        self._on_change(self._size.currentData(), self._contrast.isChecked(),
                        self._family.currentData())


class CaseDialog(QDialog):
    """Case details for the triage report. Asked before each run, never saved.

    ``choice`` is ``"run"``, ``"skip"`` or ``"cancel"``; closing the dialog counts as
    cancel. Run stays disabled until the evidence number and the examiner name are
    filled in. Skip runs without case details. ``values()`` returns the four fields,
    all empty unless the choice is run.
    """

    FIELDS = (("evidence_number", "Evidence number"), ("examiner", "Examiner name"),
              ("email", "Email"))
    REQUIRED = ("evidence_number", "examiner")

    def __init__(self, parent):
        super().__init__(parent)
        self.setWindowTitle("Case details")
        self.setMinimumWidth(440)
        self.choice = "cancel"
        layout = QVBoxLayout(self)
        layout.setSpacing(10)
        layout.addWidget(plain_label(
            "Shown in the triage report only. Not saved.   * Required.",
            name="muted", wrap=True))

        form = QFormLayout()
        form.setVerticalSpacing(8)
        self._edits: dict[str, QLineEdit] = {}
        for key, label in self.FIELDS:
            edit = QLineEdit()
            required = key in self.REQUIRED
            edit.setPlaceholderText("Required" if required else "Optional")
            self._edits[key] = edit
            form.addRow(f"{label} *" if required else label, edit)
        self._notes = QPlainTextEdit()
        self._notes.setPlaceholderText("Optional")
        self._notes.setFixedHeight(80)
        form.addRow("Notes", self._notes)
        layout.addLayout(form)

        row = QHBoxLayout()
        row.addStretch(1)
        cancel = QPushButton("Cancel")
        skip = QPushButton("Skip")
        skip.setToolTip("Run without case details")
        self._run = QPushButton("Run")
        self._run.setObjectName("primary")
        self._run.setDefault(True)
        self._run.setToolTip("Needs the evidence number and the examiner name")
        for button, choice in ((cancel, "cancel"), (skip, "skip"), (self._run, "run")):
            button.clicked.connect(lambda _=False, c=choice: self._finish(c))
            row.addWidget(button)
        layout.addLayout(row)

        for key in self.REQUIRED:
            self._edits[key].textChanged.connect(self._refresh)
        self._refresh()
        self._edits[self.REQUIRED[0]].setFocus()

    def _complete(self) -> bool:
        return all(self._edits[key].text().strip() for key in self.REQUIRED)

    def _refresh(self) -> None:
        self._run.setEnabled(self._complete())

    def _finish(self, choice: str) -> None:
        if choice == "run" and not self._complete():
            return
        self.choice = choice
        if choice == "cancel":
            self.reject()
        else:
            self.accept()

    def values(self) -> dict:
        if self.choice != "run":
            return {k: "" for k, _ in self.FIELDS} | {"notes": ""}
        out = {k: e.text().strip() for k, e in self._edits.items()}
        out["notes"] = self._notes.toPlainText().strip()
        return out


GITHUB_SPONSORS_USER = "GreyDrew"
KOFI_USER = "GreyDrew"
SUPPORT_PAGE_URL = "https://sceneitnow.org/support"


def is_set(value: str) -> bool:
    return bool(value and value.strip())


def is_safe_link(url: str) -> bool:
    return url.startswith("https://")


def github_sponsors_url(user: str) -> str | None:
    return f"https://github.com/sponsors/{user.strip()}" if is_set(user) else None


def kofi_url(user: str) -> str | None:
    return f"https://ko-fi.com/{user.strip()}" if is_set(user) else None


def support_page_url(url: str) -> str | None:
    return url.strip() if is_set(url) and is_safe_link(url.strip()) else None


def any_configured() -> bool:
    return any((
        github_sponsors_url(GITHUB_SPONSORS_USER),
        kofi_url(KOFI_USER),
        support_page_url(SUPPORT_PAGE_URL),
    ))


class DonateDialog(QDialog):
    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Support ntfs-mode")
        self.setModal(True)
        self.setMinimumWidth(560)
        outer = QVBoxLayout(self)
        outer.setSpacing(10)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        content = QWidget()
        sections = QVBoxLayout(content)
        sections.setSpacing(10)

        title = plain_label("Support ntfs-mode")
        font = title.font()
        font.setBold(True)
        font.setPointSize(font.pointSize() + 4)
        title.setFont(font)
        sections.addWidget(title)
        sections.addWidget(plain_label(
            "ntfs-mode is free to use. A gift helps keep it maintained. It unlocks "
            "nothing, adds no support promise and comes with no warranty. Each button "
            "opens a page in your browser; this window sends nothing itself.",
            wrap=True))

        for title_text, note, url, label in (
            ("GitHub Sponsors", "Monthly or one-time, through GitHub.",
             github_sponsors_url(GITHUB_SPONSORS_USER), "Open GitHub Sponsors"),
            ("Ko-fi", "Choose the amount on the page.", kofi_url(KOFI_USER), "Open Ko-fi"),
            ("More ways to give",
             "Other options are listed on the project's support page, which can change "
             "without a new release.", support_page_url(SUPPORT_PAGE_URL),
             "Open the support page"),
        ):
            if url:
                 self._add_link(sections, title_text, note, url, label)

        scroll.setWidget(content)
        outer.addWidget(scroll, 1)
        self._status = plain_label("", name="muted", wrap=True)
        outer.addWidget(self._status)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(self.reject)
        outer.addWidget(buttons)

    def _section(self, outer: QVBoxLayout, title: str, note: str) -> QVBoxLayout:
        line = QFrame()
        line.setFrameShape(QFrame.Shape.HLine)
        outer.addWidget(line)
        outer.addWidget(plain_label(title, name="groupHeader"))
        if note:
            outer.addWidget(plain_label(note, name="muted", wrap=True))
        box = QVBoxLayout()
        outer.addLayout(box)
        return box

    def _add_link(
        self,
        outer: QVBoxLayout,
        title: str,
        note: str,
        url: str,
        label: str,
    ) -> None:
        box = self._section(outer, title, note)
        row = QHBoxLayout()
        b = QPushButton(label)
        b.clicked.connect(lambda: self._open(url))
        row.addWidget(b)
        row.addStretch(1)
        box.addLayout(row)

    def _copy(self, text: str, message: str) -> None:
        QGuiApplication.clipboard().setText(text)
        self._status.setText(message)

    def _open(self, url: str | None) -> None:
        if not url or not is_safe_link(url):
            return
        if not QDesktopServices.openUrl(QUrl(url)):
            self._copy(url, f"The browser could not be opened. The link was copied: {url}")
