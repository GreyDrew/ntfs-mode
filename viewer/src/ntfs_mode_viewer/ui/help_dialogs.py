# Copyright 2026 Midg.Inc Forensics. Licensed under the Apache License, Version 2.0.
"""Help dialogs: About (with Credits and License), How to use, and Keyboard shortcuts.

Colours come from the active palette (``palette(...)`` in style sheets and
``QPalette`` for inline HTML), never from hard-coded values, so they follow
whichever theme is applied. Nothing here is platform specific: shortcut text is
taken from ``QKeySequence`` in native form (Ctrl on Windows/Linux, the Command
and Option symbols on macOS) and the keycaps are split accordingly.

The fade-ins are cosmetic. Set ``NTFS_MODE_NO_ANIM=1`` to switch them off.
"""

from __future__ import annotations

import os
import platform

from PySide6.QtCore import QEasingCurve, QObject, QPropertyAnimation, QTimer, QUrl, Qt
from PySide6.QtGui import (
    QDesktopServices, QFontDatabase, QGuiApplication, QIcon, QKeySequence, QPalette,
)
from PySide6.QtWidgets import (
    QDialog, QDialogButtonBox, QFrame, QGraphicsOpacityEffect, QHBoxLayout,
    QLabel, QLineEdit, QPlainTextEdit, QPushButton, QScrollArea, QTabWidget, QVBoxLayout,
    QWidget,
)

from ntfs_mode_viewer.ui.widgets import plain_label

ANIMATE = not os.environ.get("NTFS_MODE_NO_ANIM")
STEP_MS = 70      # delay between one row starting to fade in and the next
FADE_MS = 260     # length of one fade-in

_MAC_MODIFIERS = "⌘⌃⌥⇧"

_CAP_STYLE = (
    "QLabel{border:1px solid palette(mid); border-bottom:3px solid palette(mid);"
    "border-radius:5px; padding:2px 8px; background:palette(base); color:palette(text);}"
)
_BADGE_STYLE = (
    "QLabel{background:palette(highlight); color:palette(highlighted-text);"
    "border-radius:15px; font-weight:bold;}"
)
_CARD_STYLE = "QFrame#card{border:1px solid palette(mid); border-radius:8px;}"
_ROW_STYLE = "QWidget#row{border-bottom:1px solid palette(midlight);}"


def native_keys(sequence) -> str:
    """Native text of a shortcut: ``Ctrl+Return`` on Windows/Linux, ``⌘↩`` on macOS."""
    return QKeySequence(sequence).toString(QKeySequence.SequenceFormat.NativeText)


def split_keys(keys: str) -> list[str]:
    """Break a native shortcut string into the caps to draw."""
    if not keys:
        return []
    if "+" in keys:
        parts = [p for p in keys.split("+") if p]
        if keys.endswith("++"):          # the "+" key itself
            parts.append("+")
        return parts
    caps: list[str] = []
    i = 0
    while i < len(keys) and keys[i] in _MAC_MODIFIERS:
        caps.append(keys[i])
        i += 1
    if keys[i:]:
        caps.append(keys[i:])
    return caps or [keys]


def keycap(text: str) -> QLabel:
    cap = QLabel(text)
    cap.setAlignment(Qt.AlignmentFlag.AlignCenter)
    cap.setFont(QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont))
    cap.setMinimumWidth(28)
    cap.setStyleSheet(_CAP_STYLE)
    return cap


def keycaps_row(keys: str) -> QWidget:
    """A row of keycaps for one shortcut."""
    box = QWidget()
    lay = QHBoxLayout(box)
    lay.setContentsMargins(0, 0, 0, 0)
    lay.setSpacing(4)
    for cap in split_keys(keys):
        lay.addWidget(keycap(cap))
    return box


class FadeSequence(QObject):
    """Fade widgets in one after another. Owned by ``parent`` so it is cleaned up
    with it; the effect on each widget is removed again when its fade ends."""

    def __init__(self, parent: QObject, widgets: list[QWidget]) -> None:
        super().__init__(parent)
        self._pending: list[tuple[QWidget, QGraphicsOpacityEffect]] = []
        self._running: list[QPropertyAnimation] = []
        self._timer = QTimer(self)
        self._timer.setInterval(STEP_MS)
        self._timer.timeout.connect(self._next)
        for w in widgets:
            eff = QGraphicsOpacityEffect(w)
            eff.setOpacity(0.0)
            w.setGraphicsEffect(eff)
            self._pending.append((w, eff))

    def start(self) -> None:
        if self._pending:
            self._next()
            self._timer.start()

    def _next(self) -> None:
        if not self._pending:
            self._timer.stop()
            return
        w, eff = self._pending.pop(0)
        anim = QPropertyAnimation(eff, b"opacity", self)
        anim.setDuration(FADE_MS)
        anim.setStartValue(0.0)
        anim.setEndValue(1.0)
        anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        anim.finished.connect(lambda w=w: w.setGraphicsEffect(None))
        self._running.append(anim)
        anim.start()


class _FadingDialog(QDialog):
    """A dialog that plays a staggered fade-in the first time it is shown."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self._fade: FadeSequence | None = None

    def _fade_in(self, widgets: list[QWidget]) -> None:
        if ANIMATE and widgets:
            self._fade = FadeSequence(self, widgets)

    def showEvent(self, event) -> None:
        super().showEvent(event)
        if self._fade is not None:
            fade, self._fade = self._fade, None
            fade.start()


# ----------------------------------------------------------------------- about


WEBSITE = "https://github.com/GreyDrew/ntfs-mode"
APACHE_URL = "https://www.apache.org/licenses/LICENSE-2.0"
LGPL_URL = "https://www.gnu.org/licenses/lgpl-3.0.html"

COMMENT = "NTFS forensic journal-based reconstruction for disk images and extracted artifacts"
COPYRIGHT = "Copyright © 2026 Midg.Inc Forensics"
AUTHOR = "Developed by Theophelus Chirambiwa"

#: (tab title, text) for the Credits dialog, in display order.
CREDITS: tuple[tuple[str, str], ...] = (
    ("Built by",
     "Theophelus Chirambiwa,\n"
     "Midg.Inc Forensics\n\n"
     "The viewer, the engine bridge, and the changes to the engine."),
    ("Thanks to",
     "Albert Hui (Security Ronin),\n"
     "Usnjrnl-forensic, ntfs-core and ntfs-forensic on which the tool builds.\n"
     "Alexis Brignoni,\n"
     "The Szechuan Sauce forensic disk image (forensicartifacts.com), "
     "used for testruns and screenshots capture.\n"
     "Research and tools this project builds on:\n"
     "USN Journal Rewind (CyberCX), NTFS TriForce, ntfs-linker, MFTECmd and "
     "dfir_ntfs."),
    ("Built with",
     "Qt for Python (PySide6), LGPL-3.0\n"
     "Rust, with PyO3 and maturin for the engine bridge"),
)

LICENSE_TEXT = (
    "ntfs-mode and the ntfs-mode viewer\n"
    "Copyright 2026 Midg.Inc Forensics\n\n"
    "Licensed under the Apache License, Version 2.0 (the \"License\"); you may not "
    "use this software except in compliance with the License. You may obtain a copy "
    "of the License at\n\n"
    f"    {APACHE_URL}\n\n"
    "Unless required by applicable law or agreed to in writing, software distributed "
    "under the License is distributed on an \"AS IS\" BASIS, WITHOUT WARRANTIES OR "
    "CONDITIONS OF ANY KIND, either express or implied. See the License for the "
    "specific language governing permissions and limitations under the License.\n\n"
    "Third-party software\n\n"
    "The viewer uses Qt for Python (PySide6) under the GNU Lesser General Public "
    "License, version 3. The engine builds on usnjrnl-forensic, ntfs-core and "
    "ntfs-forensic by Security Ronin (Apache-2.0) and on other Rust crates that keep "
    "their own licenses. Their notices are listed in THIRD_PARTY_NOTICES.md, which "
    "ships with the software."
)


def _open(url: str) -> None:
    QDesktopServices.openUrl(QUrl(url))


def _link_button(text: str, url: str) -> QPushButton:
    button = QPushButton(text)
    button.setObjectName("link")
    button.setFlat(True)
    button.setCursor(Qt.CursorShape.PointingHandCursor)
    button.setToolTip(url)
    button.clicked.connect(lambda: _open(url))
    return button


class _FramedDialog(QDialog):
    """A dialog drawn as one card on the page color. The card has a 2 px edge in a
    strongly contrasting color (``theme.edge_color``), so a modal stays clearly
    separate from the window it covers in every theme."""

    def __init__(self, parent, icon: QIcon, title: str) -> None:
        super().__init__(parent)
        self.setObjectName("helpDialog")
        self.setWindowTitle(title)
        if not icon.isNull():
            self.setWindowIcon(icon)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(12, 12, 12, 12)
        self.frame = QFrame()
        self.frame.setObjectName("dialogFrame")
        outer.addWidget(self.frame)
        self.body = QVBoxLayout(self.frame)
        self.body.setContentsMargins(24, 22, 24, 18)
        self.body.setSpacing(8)

    def _rule(self) -> QFrame:
        line = QFrame()
        line.setObjectName("rule")
        line.setFixedHeight(1)
        return line

    def _close_row(self, *left: QWidget) -> QHBoxLayout:
        """Buttons on the left, Close on the right."""
        row = QHBoxLayout()
        row.setSpacing(8)
        for widget in left:
            row.addWidget(widget)
        row.addStretch(1)
        close = QPushButton("Close")
        close.setObjectName("primary")
        close.setDefault(True)
        close.clicked.connect(self.reject)
        row.addWidget(close)
        return row


class CreditsDialog(_FramedDialog):
    """Who wrote the software and what it builds on, one tab per group."""

    def __init__(self, parent, icon: QIcon) -> None:
        super().__init__(parent, icon, "Credits")
        self.setMinimumSize(520, 360)
        self.tabs = QTabWidget()
        for title, text in CREDITS:
            page = QPlainTextEdit(text)
            page.setReadOnly(True)
            self.tabs.addTab(page, title)
        self.body.addWidget(self.tabs, 1)
        self.body.addSpacing(6)
        self.body.addLayout(self._close_row())


class LicenseDialog(_FramedDialog):
    """The license notice, readable offline, with links to the full texts."""

    def __init__(self, parent, icon: QIcon) -> None:
        super().__init__(parent, icon, "License")
        self.setMinimumSize(560, 420)
        self.body.addWidget(plain_label("Apache License, Version 2.0", name="aboutTitle"))
        self.text = QPlainTextEdit(LICENSE_TEXT)
        self.text.setReadOnly(True)
        self.body.addWidget(self.text, 1)
        self.body.addSpacing(6)
        self.body.addLayout(self._close_row(
            _link_button("Apache-2.0 full text", APACHE_URL),
            _link_button("LGPL-3.0 full text", LGPL_URL),
        ))


class AboutDialog(_FramedDialog):
    """About box in the GTK arrangement: logo, name, version, one-line description,
    website, copyright, then Credits / License / Close."""

    SIDE = 96

    def __init__(
        self,
        parent,
        icon: QIcon,
        *,
        engine: str,
        viewer_version: str,
        python_version: str,
        pyside_version: str,
        qt_version: str,
    ) -> None:
        super().__init__(parent, icon, "About ntfs-mode viewer")
        self.setMinimumWidth(520)
        self._icon = icon
        self._summary = (
            f"ntfs-mode viewer {viewer_version}",
            f"Engine: {engine}",
            f"Python {python_version}",
            f"PySide6 {pyside_version} · Qt {qt_version}",
        )

        centre = Qt.AlignmentFlag.AlignHCenter

        def centred(label: QLabel) -> QLabel:
            label.setAlignment(centre)
            return label

        logo = QLabel()
        logo.setObjectName("aboutLogo")
        if not icon.isNull():
            logo.setPixmap(icon.pixmap(self.SIDE, self.SIDE))
        logo.setAlignment(centre)
        self.body.addWidget(logo)
        self.body.addWidget(centred(plain_label("ntfs-mode viewer", name="aboutTitle")))
        self.body.addWidget(centred(plain_label(f"Version {viewer_version}", name="muted")))
        self.body.addSpacing(4)
        self.body.addWidget(centred(plain_label(COMMENT, name="muted", wrap=True)))
        self.website = _link_button("github.com/GreyDrew/ntfs-mode", WEBSITE)
        self.body.addWidget(self.website, 0, centre)
        self.body.addSpacing(4)
        self.body.addWidget(centred(plain_label(COPYRIGHT)))
        self.body.addWidget(centred(plain_label(AUTHOR)))
        self.body.addSpacing(8)
        self.body.addWidget(self._rule())
        self.body.addSpacing(4)
        for line in self._summary[1:]:
            self.body.addWidget(centred(plain_label(line, name="muted", selectable=True)))
        self.body.addSpacing(10)

        self.credits_button = QPushButton("Credits")
        self.credits_button.clicked.connect(self._show_credits)
        self.license_button = QPushButton("License")
        self.license_button.clicked.connect(self._show_license)
        self.copy_button = QPushButton("Copy diagnostics")
        self.copy_button.setToolTip("Copy the versions above to the clipboard for a bug report")
        self.copy_button.clicked.connect(self._copy_diagnostics)
        self.body.addLayout(self._close_row(
            self.credits_button, self.license_button, self.copy_button))

        self._reset_copy = QTimer(self)
        self._reset_copy.setSingleShot(True)
        self._reset_copy.setInterval(1500)
        self._reset_copy.timeout.connect(
            lambda: self.copy_button.setText("Copy diagnostics"))

    def diagnostics(self) -> str:
        """Versions and platform as plain text. Holds nothing about the evidence."""
        return "\n".join((*self._summary, f"OS: {platform.platform()}"))

    def _copy_diagnostics(self) -> None:
        QGuiApplication.clipboard().setText(self.diagnostics())
        self.copy_button.setText("Copied")
        self._reset_copy.start()

    def _show_credits(self) -> None:
        CreditsDialog(self, self._icon).exec()

    def _show_license(self) -> None:
        LicenseDialog(self, self._icon).exec()


# ---------------------------------------------------------------------- how to


class HowToDialog(_FadingDialog):
    def __init__(self, parent) -> None:
        super().__init__(parent)
        self.setWindowTitle("How to use the viewer")
        self.setMinimumSize(580, 600)

        pal = self.palette()
        self._chip_bg = pal.color(QPalette.ColorRole.Button).name()
        self._chip_fg = pal.color(QPalette.ColorRole.ButtonText).name()

        root = QVBoxLayout(self)
        root.setContentsMargins(18, 16, 18, 14)
        root.setSpacing(10)

        title = QLabel("<span style='font-size:18pt; font-weight:600;'>How to use the viewer</span>")
        sub = QLabel("Five steps from evidence to findings.")
        sub.setEnabled(False)
        root.addWidget(title)
        root.addWidget(sub)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        inner = QWidget()
        col = QVBoxLayout(inner)
        col.setContentsMargins(0, 4, 6, 4)
        col.setSpacing(10)

        steps = [
            ("Open evidence",
             f"Choose {self._btn('File')} → {self._btn('Open Image or Artifact…')}, "
             "or drop files onto the window. Several artifacts can be dropped at once.",
             [("Open", native_keys(QKeySequence.StandardKey.Open))]),
            ("Choose what to analyse",
             "<b>Disk image:</b> pick an NTFS partition on the Configuration tab.<br>"
             "<b>Loose artifacts:</b> they appear in the Evidence pane. "
             "$UsnJrnl:$J is always required, and $Bitmap needs $Boot.",
             []),
            ("Pick a scan profile",
             f"{self._btn('Quick')} is a fast triage. {self._btn('Deep')} adds carving "
             "of unallocated space and the timestomping list.",
             []),
            ("Analyze",
             f"Press {self._btn('Analyze')}. Progress and messages appear on the right. "
             f"{self._btn('Stop')} cancels at the next step.",
             [("Analyze", native_keys("Ctrl+Return")), ("Stop", native_keys("Ctrl+."))]),
            ("Read the results",
             f"{self._btn('Findings')} opens when the run completes. Filter the raw stream in "
             f"{self._btn('Records')}, zoom and pin events in {self._btn('Timeline')}, and "
             f"open the report in your browser from {self._btn('Triage')}.",
             [("Find record", native_keys(QKeySequence.StandardKey.Find)),
              ("Tabs 1–5", native_keys("Ctrl+1"))]),
        ]
        cards = []
        for i, (head, body, keys) in enumerate(steps, 1):
            card = self._card(i, head, body, keys)
            col.addWidget(card)
            cards.append(card)

        note = QLabel(
            "<b>Artifacts</b> are recognised by file name: $MFT, $MFTMirr, $LogFile, "
            "$UsnJrnl:$J (or $J) and $Secure:$SDS (or $SDS). $Bitmap and $Boot must be "
            f"loaded together with {self._btn('File')} → {self._btn('Open Artifact')}.")
        note.setWordWrap(True)
        note.setTextFormat(Qt.TextFormat.RichText)
        note.setContentsMargins(4, 4, 4, 0)
        col.addWidget(note)
        col.addStretch(1)
        scroll.setWidget(inner)
        root.addWidget(scroll, 1)

        bar = QHBoxLayout()
        close = QPushButton("Close")
        close.setDefault(True)
        close.clicked.connect(self.accept)
        bar.addStretch(1)
        bar.addWidget(close)
        root.addLayout(bar)

        self._fade_in([title, sub, *cards, note])

    def _btn(self, text: str) -> str:
        """Inline 'button' chip for rich text."""
        return (f"<span style='background-color:{self._chip_bg}; color:{self._chip_fg}; "
                f"font-weight:600;'>&nbsp;{text}&nbsp;</span>")

    def _card(self, number: int, head: str, body: str, keys: list[tuple[str, str]]) -> QFrame:
        card = QFrame()
        card.setObjectName("card")
        card.setStyleSheet(_CARD_STYLE)
        lay = QHBoxLayout(card)
        lay.setContentsMargins(12, 10, 12, 10)
        lay.setSpacing(12)

        badge = QLabel(str(number))
        badge.setFixedSize(30, 30)
        badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
        badge.setStyleSheet(_BADGE_STYLE)
        lay.addWidget(badge, 0, Qt.AlignmentFlag.AlignTop)

        text = QVBoxLayout()
        text.setSpacing(4)
        title = QLabel(f"<b>{head}</b>")
        desc = QLabel(body)
        desc.setTextFormat(Qt.TextFormat.RichText)
        desc.setWordWrap(True)
        text.addWidget(title)
        text.addWidget(desc)
        if keys:
            row = QHBoxLayout()
            row.setSpacing(6)
            for caption, shortcut in keys:
                cap_label = QLabel(caption)
                cap_label.setEnabled(False)
                row.addWidget(cap_label)
                row.addWidget(keycaps_row(shortcut))
                row.addSpacing(10)
            row.addStretch(1)
            text.addLayout(row)
        lay.addLayout(text, 1)
        return card


# ------------------------------------------------------------------- shortcuts


class ShortcutsDialog(_FadingDialog):
    """Every shortcut with its keycaps, with a filter box. ``shortcuts`` is a list
    of ``(native key text, action name)``."""

    def __init__(self, parent, shortcuts: list[tuple[str, str]]) -> None:
        super().__init__(parent)
        self.setWindowTitle("Keyboard shortcuts")
        self.setMinimumSize(460, 440)

        root = QVBoxLayout(self)
        root.setContentsMargins(18, 16, 18, 14)
        root.setSpacing(10)
        root.addWidget(QLabel(
            "<span style='font-size:18pt; font-weight:600;'>Keyboard shortcuts</span>"))

        self._filter = QLineEdit()
        self._filter.setPlaceholderText("Filter shortcuts…")
        self._filter.setClearButtonEnabled(True)
        root.addWidget(self._filter)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        inner = QWidget()
        col = QVBoxLayout(inner)
        col.setContentsMargins(0, 0, 6, 0)
        col.setSpacing(0)

        self._rows: list[tuple[QWidget, str]] = []
        for keys, label in shortcuts:
            row = QWidget()
            row.setObjectName("row")
            row.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
            row.setStyleSheet(_ROW_STYLE)
            lay = QHBoxLayout(row)
            lay.setContentsMargins(4, 8, 4, 8)
            lay.addWidget(QLabel(label), 1)
            lay.addWidget(keycaps_row(keys))
            col.addWidget(row)
            self._rows.append((row, f"{label} {keys}".lower()))
        self._empty = QLabel("No shortcut matches.")
        self._empty.setEnabled(False)
        self._empty.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._empty.hide()
        col.addWidget(self._empty)
        col.addStretch(1)
        scroll.setWidget(inner)
        root.addWidget(scroll, 1)

        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(self.reject)
        root.addWidget(buttons)

        self._filter.textChanged.connect(self._apply_filter)
        self._fade_in([row for row, _ in self._rows[:14]])

    def _apply_filter(self, text: str) -> None:
        needle = text.strip().lower()
        shown = 0
        for row, haystack in self._rows:
            visible = not needle or needle in haystack
            row.setVisible(visible)
            shown += visible
        self._empty.setVisible(shown == 0)
