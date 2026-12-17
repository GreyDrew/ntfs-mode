# Copyright 2026 Midg.Inc Forensics. Licensed under the Apache License, Version 2.0.
"""Viewer dialogs and menu actions, run headless."""

import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ.setdefault("NTFS_MODE_NO_ANIM", "1")

import pytest
from PySide6.QtCore import Qt, QUrl
from PySide6.QtGui import QIcon, QPixmap
from PySide6.QtWidgets import (
    QApplication, QFrame, QLabel, QMainWindow, QPlainTextEdit, QPushButton,
    QScrollArea, QTabWidget,
)

from ntfs_mode_viewer.ui import theme
from ntfs_mode_viewer.ui.dialogs import (
    DonateDialog,
)
from ntfs_mode_viewer.ui import help_dialogs
from ntfs_mode_viewer.ui.help_dialogs import (
    APACHE_URL,
    COMMENT,
    COPYRIGHT,
    LGPL_URL,
    WEBSITE,
    AboutDialog,
    CreditsDialog,
    HowToDialog,
    LicenseDialog,
)
from ntfs_mode_viewer.ui.main_window import MainWindow
from ntfs_mode_viewer.ui.widgets import app_icon, resources_dir


@pytest.fixture(scope="module")
def app():
    instance = QApplication.instance() or QApplication([])
    yield instance


# ----------------------------------------------------------- About and help


def test_how_to_dialog_has_only_close_action(app):
    dialog = HowToDialog(None)

    buttons = dialog.findChildren(QPushButton)
    assert [button.text() for button in buttons] == ["Close"]


def _about(icon: QIcon | None = None) -> AboutDialog:
    return AboutDialog(
        None,
        app_icon() if icon is None else icon,
        engine="ntfs-mode 0.1.0",
        viewer_version="1.0.0",
        python_version="3.13.0",
        pyside_version="6.9.0",
        qt_version="6.9.0",
    )


def test_about_dialog_reads_like_a_gtk_about_box(app):
    pixmap = QPixmap(64, 64)
    pixmap.fill(Qt.GlobalColor.red)
    dialog = _about(QIcon(pixmap))

    labels = {label.text() for label in dialog.findChildren(QLabel)}
    logo = dialog.findChild(QLabel, "aboutLogo")
    assert logo is not None and not logo.pixmap().isNull()
    assert {
        "ntfs-mode viewer",
        "Version 1.0.0",
        COMMENT,
        COPYRIGHT,
        "Developed by Theophelus Chirambiwa",
        "Engine: ntfs-mode 0.1.0",
        "Python 3.13.0",
        "PySide6 6.9.0 · Qt 6.9.0",
    } <= labels
    assert dialog.findChild(QFrame, "dialogFrame") is not None
    assert [b.text() for b in dialog.findChildren(QPushButton)] == [
        "github.com/GreyDrew/ntfs-mode", "Credits", "License", "Copy diagnostics", "Close",
    ]


def test_about_website_button_opens_the_project_page(app, monkeypatch):
    opened = []
    monkeypatch.setattr(
        "ntfs_mode_viewer.ui.help_dialogs.QDesktopServices.openUrl",
        lambda url: opened.append(url.toString()) or True,
    )
    _about().website.click()
    assert opened == [WEBSITE]


def test_about_copy_diagnostics_puts_versions_on_the_clipboard(app):
    dialog = _about()
    dialog.copy_button.click()

    text = QApplication.clipboard().text()
    for expected in ("ntfs-mode viewer 1.0.0", "Engine: ntfs-mode 0.1.0",
                     "Python 3.13.0", "PySide6 6.9.0 · Qt 6.9.0", "OS: "):
        assert expected in text
    assert dialog.copy_button.text() == "Copied"


def test_about_buttons_open_credits_and_license(app, monkeypatch):
    shown = []
    monkeypatch.setattr(help_dialogs.CreditsDialog, "exec", lambda self: shown.append("credits"))
    monkeypatch.setattr(help_dialogs.LicenseDialog, "exec", lambda self: shown.append("license"))
    dialog = _about()
    dialog.credits_button.click()
    dialog.license_button.click()
    assert shown == ["credits", "license"]


def test_credits_dialog_has_one_tab_per_group(app):
    dialog = CreditsDialog(None, QIcon())
    tabs = dialog.findChild(QTabWidget)
    tab_names = [tabs.tabText(i) for i in range(tabs.count())]
    assert len(tab_names) == 3
    assert tab_names[0] == "Built by"
    assert tab_names[1] in {"Thanks to", "Acknowledgements", "Acknowledgments"}
    assert tab_names[2] == "Built with"
    assert "Theophelus Chirambiwa " in tabs.widget(0).toPlainText()


def test_license_dialog_is_readable_offline_and_links_the_full_texts(app, monkeypatch):
    opened = []
    monkeypatch.setattr(
        "ntfs_mode_viewer.ui.help_dialogs.QDesktopServices.openUrl",
        lambda url: opened.append(url.toString()) or True,
    )
    dialog = LicenseDialog(None, QIcon())
    text = dialog.findChild(QPlainTextEdit).toPlainText()
    assert "Apache License, Version 2.0" in text
    assert "GNU Lesser General Public License" in text
    links = {b.text(): b for b in dialog.findChildren(QPushButton) if b.objectName() == "link"}
    links["Apache-2.0 full text"].click()
    links["LGPL-3.0 full text"].click()
    assert opened == [APACHE_URL, LGPL_URL]


@pytest.mark.parametrize("key", sorted(theme.THEMES))
@pytest.mark.parametrize("high_contrast", [False, True])
def test_dialog_card_is_strongly_contrasted_in_every_theme(key, high_contrast):
    t = theme.resolve(key, high_contrast)
    edge = theme.edge_color(t)
    # The edge must stand out from both the page behind the card and the card itself.
    assert theme.contrast(edge, t.bg) >= 7
    assert theme.contrast(edge, t.input_bg) >= 7
    # Everything drawn inside the card is readable on it.
    assert theme.contrast(t.on_input, t.input_bg) >= 7
    assert theme.contrast(t.muted, t.input_bg) >= 4.5
    assert theme.contrast(theme.link_color(t), t.input_bg) >= 4.5
    assert theme.contrast(t.on_cream, t.surface_heading) >= 4.5   # ordinary buttons
    assert theme.contrast(t.on_accent, t.accent) >= 4.5           # the Close button


def test_stylesheet_draws_the_edge_around_dialog_cards():
    t = theme.THEMES["cream"]
    css = theme.stylesheet(t)
    assert f"QFrame#dialogFrame {{ background: {t.input_bg}; border: 2px solid " \
           f"{theme.edge_color(t)};" in css


def test_application_icon_ships_inside_the_package(app):
    assert (resources_dir() / "icon.png").is_file()
    assert not app_icon().isNull()


# ----------------------------------------------------------------- Support


def test_support_dialog_content_is_scrollable(app):
    dialog = DonateDialog()
    dialog.resize(560, 420)
    dialog.show()
    app.processEvents()

    scroll = dialog.findChild(QScrollArea)
    assert scroll is not None and scroll.widget() is not None
    assert scroll.verticalScrollBar().maximum() > 0
    dialog.close()


def test_support_dialog_opens_all_configured_pages(app, monkeypatch):
    dialog = DonateDialog()
    opened = []

    def open_url(url: QUrl) -> bool:
        opened.append(url.toString())
        return True

    monkeypatch.setattr("ntfs_mode_viewer.ui.dialogs.QDesktopServices.openUrl", open_url)
    for label in ("Open GitHub Sponsors", "Open Ko-fi", "Open the support page"):
        button = next(
            item for item in dialog.findChildren(QPushButton)
            if item.text() == label
        )
        button.click()

    assert opened == [
        "https://github.com/sponsors/GreyDrew",
        "https://ko-fi.com/GreyDrew",
        "https://sceneitnow.org/support",
    ]
    dialog.show()
    app.processEvents()
    close = next(
        button for button in dialog.findChildren(QPushButton)
        if button.text() == "Close"
    )
    close.click()
    assert not dialog.isVisible()


def test_support_dialog_styles_are_defined_for_every_theme(app):
    active = next(
        (key for key, tokens in theme.THEMES.items() if tokens == theme.tokens()),
        theme.DEFAULT_THEME,
    )
    points = theme.font_points()
    font = theme.font_key()
    try:
        for key in theme.THEMES:
            theme.apply_theme(key)
            stylesheet = app.styleSheet()
            assert "QFrame#card" in stylesheet
            assert "QLabel#badge" in stylesheet
    finally:
        theme.apply_theme(active, points=points, font=font)


# ------------------------------------------------------ Menu actions and links


class _Window(QMainWindow):
    def __init__(self):
        super().__init__()
        self.messages = []

    def _log(self, message):
        self.messages.append(message)


def test_check_for_updates_opens_updates_page(app, monkeypatch):
    opened = []
    monkeypatch.setattr(
        "ntfs_mode_viewer.ui.main_window.QDesktopServices.openUrl",
        lambda url: opened.append(url.toString()) or True,
    )
    window = _Window()

    MainWindow._check_for_updates(window)

    assert opened == ["https://sceneitnow.org/ntfs-mode/updates"]
    window.close()


def test_check_for_updates_reports_browser_failure(app, monkeypatch):
    warnings = []
    monkeypatch.setattr(
        "ntfs_mode_viewer.ui.main_window.QDesktopServices.openUrl",
        lambda _url: False,
    )
    monkeypatch.setattr(
        "ntfs_mode_viewer.ui.main_window.QMessageBox.warning",
        lambda *args: warnings.append(args[1:]),
    )
    window = _Window()

    MainWindow._check_for_updates(window)

    assert window.messages == [
        "ERROR  could not open updates page: https://sceneitnow.org/ntfs-mode/updates"
    ]
    assert warnings == [
        (
            "Could not open updates page",
            "The browser could not be opened for:\n"
            "https://sceneitnow.org/ntfs-mode/updates",
        )
    ]
    window.close()


def test_about_action_opens_dialog_with_engine_version(app, monkeypatch):
    dialogs = []

    class StubAboutDialog:
        def __init__(self, parent, icon, **values):
            dialogs.append((parent, icon, values))

        def exec(self):
            dialogs.append("opened")

    monkeypatch.setattr(
        "ntfs_mode_viewer.ui.main_window.AboutDialog",
        StubAboutDialog,
    )
    window = _Window()
    window._engine_text = lambda: "ntfs-mode 0.1.0"

    MainWindow._about(window)

    assert dialogs[0][0] is window
    assert dialogs[1] == "opened"
    assert dialogs[0][2]["engine"] == "ntfs-mode 0.1.0"
    assert dialogs[0][2]["viewer_version"]
    assert dialogs[0][2]["python_version"]
    assert dialogs[0][2]["pyside_version"]
    assert dialogs[0][2]["qt_version"]
    window.close()
