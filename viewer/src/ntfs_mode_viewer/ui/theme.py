# Copyright 2026 Midg.Inc Forensics. Licensed under the Apache License, Version 2.0.
"""Color tokens, font choices and the one stylesheet built from them.

Widgets never carry their own colors. They set an object name or a property
(``#muted``, ``#mono``, ``[banner="warn"]``) and this stylesheet does the rest, so
every theme, and high-contrast mode, applies everywhere, including to dialogs.
Custom-painted widgets read ``tokens()`` when they paint.
"""

from __future__ import annotations

from dataclasses import dataclass, replace

from PySide6.QtGui import QColor, QFont, QFontDatabase, QPalette
from PySide6.QtWidgets import QApplication


@dataclass(frozen=True)
class Tokens:
    name: str
    bg: str
    surface: str
    surface_alt: str
    surface_heading: str      # cream: button fills, headings, text on green
    on_cream: str             # dark green: text inside cream buttons
    input_bg: str             # text-box interiors / log / info banner
    on_input: str             # text inside those recesses
    border: str
    text: str
    muted: str
    accent: str
    accent_hover: str
    on_accent: str
    selected: str
    warn_bg: str
    warn_fg: str
    ok_bg: str
    ok_fg: str
    err: str
    # Record source colors, one per origin. Distinct from each other.
    allocated: str
    carved: str
    ghost: str
    # Faint background fills for the record Source column.
    allocated_fill: str
    carved_fill: str
    ghost_fill: str
    # Finding family colors, one per artifact prefix.
    fam_mft: str
    fam_logfile: str
    fam_secure: str
    fam_bitmap: str
    fam_carve: str
    fam_usnjrnl: str

    def source_color(self, source: str) -> QColor:
        return QColor({"allocated": self.allocated, "carved": self.carved,
                       "ghost": self.ghost}.get(source, self.muted))

    def source_fill(self, source: str) -> QColor:
        """Low-alpha background for the Source cell, using the source's fill token."""
        return QColor({"allocated": self.allocated_fill, "carved": self.carved_fill,
                       "ghost": self.ghost_fill}.get(source, self.surface))

    def family_color(self, category: str) -> QColor:
        """Color for a finding category, keyed by its artifact prefix. Unknown
        prefixes fall back to muted text so they are still readable."""
        prefix = category.split(".", 1)[0].lower() if category else ""
        return QColor({
            "mft": self.fam_mft,
            "logfile": self.fam_logfile,
            "secure": self.fam_secure,
            "bitmap": self.fam_bitmap,
            "carve": self.fam_carve,
            "usnjrnl": self.fam_usnjrnl,
        }.get(prefix, self.muted))


THEMES: dict[str, Tokens] = {
    # Cream: warm cream page, dark-green (123230) accents, whitish-cream tab strip.
    "cream": Tokens(
        name="Cream", bg="#efe8d6", surface="#f2ede2", surface_alt="#e8dfc9",
        surface_heading="#fbf9f4", on_cream="#1c1c18", input_bg="#fbf9f4",
        on_input="#1c1c18", border="#b8b2a4", text="#1c1c18", muted="#625e54",
        accent="#123230", accent_hover="#1a4a48", on_accent="#f7f4ed",
        selected="#e3dccb", warn_bg="#fdf4e0", warn_fg="#7a5410",
        ok_bg="#eaf3ec", ok_fg="#2f6143", err="#a44242",
        allocated="#1f6b3a", carved="#8a5a00", ghost="#b3261e",
        allocated_fill="#dcefe2", carved_fill="#fbf0d4", ghost_fill="#f7dcdc",
        fam_mft="#1f6b3a", fam_logfile="#8a5a00", fam_secure="#7a3a8a",
        fam_bitmap="#1e5a8a", fam_carve="#a44242", fam_usnjrnl="#123230"),
    # Light: white, black and the 123230 dark green.
    "light": Tokens(
        name="Light", bg="#ffffff", surface="#ffffff", surface_alt="#f2f2f2",
        surface_heading="#ffffff", on_cream="#111111", input_bg="#ffffff",
        on_input="#111111", border="#a8a8a8", text="#111111", muted="#555555",
        accent="#123230", accent_hover="#1a4a48", on_accent="#ffffff",
        selected="#e4efe9", warn_bg="#fff3cd", warn_fg="#6b4e00",
        ok_bg="#e6f2ea", ok_fg="#1f5a3b", err="#b3261e",
        allocated="#1f6b3a", carved="#8a5a00", ghost="#b3261e",
        allocated_fill="#e8f6ee", carved_fill="#fff8e1", ghost_fill="#fbe5e5",
        fam_mft="#1f6b3a", fam_logfile="#8a5a00", fam_secure="#7a3a8a",
        fam_bitmap="#1e5a8a", fam_carve="#b3261e", fam_usnjrnl="#123230"),
    # Forest Green: 123230 page, 051a1a recesses, warm cream for buttons, headings and
    # text. The source, family and fill colors are the exception: they stay distinct
    # (green, amber, red) and visible on the dark surface.
    "forest": Tokens(
        name="Forest Green", bg="#123230", surface="#123230", surface_alt="#051a1a",
        surface_heading="#f5edd8", on_cream="#123230", input_bg="#051a1a",
        on_input="#f5edd8", border="#4a6660", text="#f5edd8", muted="#f5edd8",
        accent="#123230", accent_hover="#1a4a48", on_accent="#f5edd8",
        selected="#1a4a48", warn_bg="#2a2a18", warn_fg="#d8b863",
        ok_bg="#0e2a24", ok_fg="#8ccdb8", err="#ef8c88",
        allocated="#86d6a8", carved="#f2c94c", ghost="#ff7b72",
        allocated_fill="#0e2e22", carved_fill="#2e2410", ghost_fill="#2e1414",
        fam_mft="#86d6a8", fam_logfile="#f2c94c", fam_secure="#d3a8e0",
        fam_bitmap="#7fb8e0", fam_carve="#ff9c94", fam_usnjrnl="#c5e8d8"),
    # Dark: black.
    "dark": Tokens(
        name="Dark", bg="#000000", surface="#0a0a0a", surface_alt="#141414",
        surface_heading="#0a0a0a", on_cream="#ececec", input_bg="#0a0a0a",
        on_input="#ececec", border="#555555", text="#ececec", muted="#a8a8a8",
        accent="#b8d8c6", accent_hover="#cfe8d9", on_accent="#000000",
        selected="#262626", warn_bg="#2e2410", warn_fg="#e8c36a",
        ok_bg="#0f2a18", ok_fg="#9ce0b4", err="#ff8f86",
        allocated="#6fd08c", carved="#f5c542", ghost="#ff6b6b",
        allocated_fill="#0f2a18", carved_fill="#2e2410", ghost_fill="#2a1010",
        fam_mft="#6fd08c", fam_logfile="#f5c542", fam_secure="#c8a0f0",
        fam_bitmap="#7fb8e0", fam_carve="#ff6b6b", fam_usnjrnl="#b8d8c6"),
}

DEFAULT_THEME = "cream"
FONT_POINTS = 10
_font_points = FONT_POINTS

_current: Tokens = THEMES["cream"]


def tokens() -> Tokens:
    return _current


def font_points() -> int:
    """Base text size in points, for widgets that size their own text."""
    return _font_points


# ─── Fonts ───────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class FontChoice:
    key: str
    label: str
    use: str                       # one line shown under the choice in Display
    candidates: tuple[str, ...]    # in order of preference; empty = the system font


# Nothing is bundled: the first candidate that is installed is used, so the same
# setting works on Windows, macOS and Linux. `resolve_font` reports which one that
# was, and the Display dialog shows it instead of failing silently.
FONT_CHOICES: tuple[FontChoice, ...] = (
    FontChoice("system", "System default",
               "The interface font your operating system uses.",
               ()),
    FontChoice("clear", "Clear sans-serif",
               "Open, wide letters suited to reading on screens.",
               ("Verdana", "Segoe UI", "Noto Sans", "DejaVu Sans", "Arial")),
    FontChoice("dyslexia", "Dyslexia-friendly",
               "Letter shapes designed to be easy to tell apart. Uses OpenDyslexic, "
               "Lexend or Atkinson Hyperlegible when installed.",
               ("OpenDyslexic", "Lexend", "Atkinson Hyperlegible", "Verdana",
                "DejaVu Sans")),
    FontChoice("lowvision", "Low vision",
               "Highly distinguishable characters for long sessions. Pair it with a "
               "larger text size.",
               ("Atkinson Hyperlegible", "Verdana", "Tahoma", "DejaVu Sans")),
    FontChoice("mono", "Monospace",
               "Equal-width characters, so hashes, paths and columns line up.",
               ("JetBrains Mono", "Cascadia Mono", "Consolas", "Menlo", "SF Mono",
                "DejaVu Sans Mono", "Liberation Mono", "Courier New")),
    FontChoice("compact", "Compact",
               "Narrower letters, so more fits in a row. Needs a condensed font "
               "installed.",
               ("Roboto Condensed", "Arial Narrow", "Liberation Sans Narrow",
                "DejaVu Sans Condensed")),
)

DEFAULT_FONT = "system"
_FONTS = {c.key: c for c in FONT_CHOICES}
_font_key = DEFAULT_FONT


def font_choice(key: str) -> FontChoice:
    """The choice for ``key``; the system default for an unknown (stale) key."""
    return _FONTS.get(key, _FONTS[DEFAULT_FONT])


def font_key() -> str:
    return _font_key


def resolve_font(key: str) -> tuple[str, bool]:
    """``(family, is_first_choice)`` for ``key``.

    ``family`` is ``""`` for the system font. ``is_first_choice`` is False when an
    earlier candidate was not installed, or when none of them was and the system
    font is used instead.
    """
    candidates = font_choice(key).candidates
    if not candidates:
        return "", True
    installed = {f.lower() for f in QFontDatabase.families()}
    for i, name in enumerate(candidates):
        if name.lower() in installed:
            return name, i == 0
    return "", False


# ─── Colors ──────────────────────────────────────────────────────────────────


def resolve(key: str, high_contrast: bool) -> Tokens:
    t = THEMES.get(key, THEMES[DEFAULT_THEME])
    if not high_contrast:
        return t
    dark = QColor(t.bg).lightness() < 128
    fg, edge = ("#ffffff", "#ffffff") if dark else ("#000000", "#000000")
    return replace(t, text=fg, muted=fg, on_input=fg, border=edge)


def _luminance(color: str) -> float:
    c = QColor(color)

    def lin(v: float) -> float:
        return v / 12.92 if v <= 0.03928 else ((v + 0.055) / 1.055) ** 2.4

    return 0.2126 * lin(c.redF()) + 0.7152 * lin(c.greenF()) + 0.0722 * lin(c.blueF())


def contrast(a: str, b: str) -> float:
    """WCAG contrast ratio of two colors, from 1 (identical) to 21 (black on white)."""
    hi, lo = sorted((_luminance(a), _luminance(b)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


def _first_readable(candidates: tuple[str, ...], backgrounds: tuple[str, ...],
                    floor: float) -> str:
    """The first candidate that reaches ``floor`` against every background, else the
    one that comes closest."""
    scored = [(min(contrast(c, bg) for bg in backgrounds), c) for c in candidates]
    for score, color in scored:
        if score >= floor:
            return color
    return max(scored)[1]


def edge_color(t: Tokens) -> str:
    """The line drawn around a dialog card: strong against both the page behind it
    and the card itself, so a modal never melts into the window it covers."""
    return _first_readable((t.accent, t.text, t.border), (t.bg, t.input_bg), 7.0)


def link_color(t: Tokens) -> str:
    """Color of a link-style button inside a dialog card."""
    return _first_readable((t.accent, t.on_input), (t.input_bg,), 4.5)


MONO = "Menlo, Consolas, 'DejaVu Sans Mono', monospace"


def stylesheet(t: Tokens, points: int = FONT_POINTS) -> str:
    edge, link = edge_color(t), link_color(t)
    return f"""
QWidget {{ background: {t.bg}; color: {t.text}; font-size: {points}pt; }}
QMainWindow, QDialog {{ background: {t.bg}; }}
QLabel {{ background: transparent; color: {t.text}; }}
QLabel#muted {{ color: {t.muted}; }}
QLabel#title {{ font-size: {points * 1.25:.1f}pt; font-weight: 700; }}
QLabel#mono, QLineEdit#mono {{ font-family: {MONO}; }}
QLabel#section {{ background: {t.accent}; color: {t.on_accent}; padding: 6px 12px;
    font-weight: 600; border: 1px solid {t.border}; }}
QLabel#groupHeader {{ color: {t.accent}; font-weight: 700; padding: 4px 0 6px 0;
    border-bottom: 1px solid {t.border}; }}
QFrame#card {{ background: {t.surface}; border: 1px solid {t.border}; border-radius: 6px; }}
QFrame#dialogFrame {{ background: {t.input_bg}; border: 2px solid {edge}; border-radius: 10px; }}
QFrame#dialogFrame QLabel {{ background: transparent; color: {t.on_input}; }}
QFrame#dialogFrame QLabel#muted {{ color: {t.muted}; }}
QFrame#dialogFrame QLabel#aboutTitle {{ font-size: {points * 1.7:.1f}pt; font-weight: 700; }}
QFrame#dialogFrame QFrame#rule {{ background: {edge}; border: none; }}
QFrame#dialogFrame QPushButton {{ border: 1px solid {edge}; }}
QFrame#dialogFrame QPushButton#link {{ background: transparent; color: {link}; border: none;
    text-decoration: underline; padding: 2px 6px; }}
QFrame#dialogFrame QPushButton#link:hover {{ background: transparent; color: {link};
    font-weight: 700; }}
QFrame#dialogFrame QPushButton#link:focus {{ border: 1px solid {link}; }}
QFrame#dialogFrame QTabWidget::pane {{ background: {t.input_bg}; border: none;
    border-top: 1px solid {edge}; }}
QFrame#dialogFrame QTabBar {{ background: {t.input_bg}; }}
QLabel#qrframe {{ background: #ffffff; color: #444444; border: 1px solid {t.border}; border-radius: 4px; }}
QLabel#badge {{ background: {t.selected}; color: {t.accent}; border-radius: 8px; padding: 1px 10px; font-weight: 700; }}
QLabel[banner="info"] {{ background: {t.input_bg}; color: {t.on_input}; padding: 8px 16px;
    border-bottom: 1px solid {t.border}; }}
QLabel[banner="warn"] {{ background: {t.warn_bg}; color: {t.warn_fg}; padding: 8px 16px;
    border-bottom: 1px solid {t.border}; }}
QLabel[banner="ok"] {{ background: {t.ok_bg}; color: {t.ok_fg}; padding: 8px 16px;
    border-bottom: 1px solid {t.border}; }}
QLabel[banner="error"] {{ background: {t.warn_bg}; color: {t.err}; font-weight: 600;
    padding: 8px 16px; border-bottom: 1px solid {t.border}; }}
QWidget#toolbar {{ background: {t.surface_alt}; border-bottom: 1px solid {t.border}; }}
QWidget#toolbar QLabel, QWidget#toolbar QCheckBox {{ background: transparent; color: {t.text}; }}
QPlainTextEdit#log {{ background: {t.input_bg}; color: {t.on_input}; border: none;
    font-family: {MONO}; selection-background-color: {t.accent_hover}; selection-color: {t.on_accent}; }}
QLineEdit, QComboBox, QPlainTextEdit, QTextEdit {{ background: {t.input_bg};
    color: {t.on_input}; border: 1px solid {t.border}; border-radius: 3px; padding: 5px 8px;
    selection-background-color: {t.accent_hover}; selection-color: {t.on_accent}; }}
QLineEdit:read-only {{ color: {t.on_input}; }}
QLineEdit:focus, QComboBox:focus, QPlainTextEdit:focus, QPushButton:focus {{
    border: 1px solid {t.text}; }}
QComboBox QAbstractItemView {{ background: {t.input_bg}; color: {t.on_input};
    selection-background-color: {t.accent_hover}; selection-color: {t.on_accent}; }}
QPushButton {{ background: {t.surface_heading}; color: {t.on_cream};
    border: 1px solid {t.border}; border-radius: 3px; padding: 6px 14px; }}
QPushButton:hover {{ background: {t.accent_hover}; color: {t.on_accent};
    border-color: {t.accent_hover}; }}
QPushButton:pressed {{ background: {t.accent}; color: {t.on_accent}; }}
QPushButton:disabled {{ color: {t.muted}; background: {t.bg}; border-color: {t.border}; }}
QPushButton#primary {{ background: {t.accent}; color: {t.on_accent};
    border: 1px solid {t.on_accent}; font-weight: 600; }}
QPushButton#primary:hover {{ background: {t.accent_hover}; border-color: {t.on_accent}; }}
QPushButton#primary:disabled {{ background: {t.surface_alt}; color: {t.muted};
    border-color: {t.border}; }}
QPushButton#chip {{ border-radius: 10px; padding: 2px 10px; }}
QPushButton:checked {{ background: {t.accent}; color: {t.on_accent};
    border-color: {t.accent}; }}
QDialogButtonBox QPushButton {{ min-width: 72px; }}
QCheckBox {{ spacing: 8px; color: {t.text}; }}
QTabWidget::pane {{ border: none; border-top: 1px solid {t.border}; }}
QTabBar::tab {{ background: {t.input_bg}; color: {t.text}; padding: 9px 16px;
    border-bottom: 2px solid transparent; }}
QTabBar::tab:selected {{ background: {t.accent}; color: {t.on_accent};
    font-weight: 600; border-bottom: 2px solid {t.accent}; }}
QTabBar::tab:hover:!selected {{ background: {t.accent_hover}; color: {t.on_accent}; }}
QSplitter::handle {{ background: {t.border}; }}
QMenuBar {{ background: {t.surface}; color: {t.text}; border-bottom: 1px solid {t.border};
    padding: 4px 8px; }}
QMenuBar::item {{ padding: 6px 14px; margin: 0 2px; border-radius: 3px;
    background: transparent; color: {t.text}; }}
QMenuBar::item:selected {{ background: {t.accent_hover}; color: {t.on_accent}; }}
QMenu {{ background: {t.surface}; color: {t.text}; border: 1px solid {t.border}; padding: 4px 0; }}
QMenu::item {{ padding: 6px 22px; color: {t.text}; }}
QMenu::item:selected {{ background: {t.accent_hover}; color: {t.on_accent}; }}
QMenu::item:disabled {{ color: {t.muted}; }}
QMenu::separator {{ height: 1px; background: {t.border}; margin: 4px 8px; }}
QTableView, QListWidget, QTreeView {{ background: {t.surface}; color: {t.text};
    border: none; alternate-background-color: transparent; }}
QTableView::item {{ padding: 3px 8px; border-bottom: 1px solid {t.surface_alt}; }}
QTableView::item:selected, QListWidget::item:selected {{ background: {t.accent_hover};
    color: {t.on_accent}; }}
QListWidget::item {{ padding: 5px 12px; color: {t.text}; }}
QHeaderView::section {{ background: {t.input_bg}; color: {t.on_input}; padding: 6px 8px;
    border: none; border-bottom: 1px solid {t.border}; font-weight: 600; }}
QScrollArea {{ border: none; background: {t.surface}; }}
QScrollBar:vertical {{ background: {t.surface_alt}; width: 12px; }}
QScrollBar::handle:vertical {{ background: {t.border}; border-radius: 5px; min-height: 24px; }}
QScrollBar::handle:vertical:hover {{ background: {t.muted}; }}
QScrollBar:horizontal {{ background: {t.surface_alt}; height: 12px; }}
QScrollBar::handle:horizontal {{ background: {t.border}; border-radius: 5px; min-width: 24px; }}
QScrollBar::handle:horizontal:hover {{ background: {t.muted}; }}
QScrollBar::add-line, QScrollBar::sub-line {{ width: 0; height: 0; }}
QProgressBar {{ background: {t.surface_alt}; border: none; }}
QProgressBar::chunk {{ background: {t.accent}; }}
QStatusBar {{ background: {t.accent}; color: {t.on_accent};
    border-top: 1px solid {t.border}; }}
QStatusBar QLabel {{ color: {t.on_accent}; background: transparent; }}
QStatusBar QPushButton#chip {{ background: transparent; color: {t.on_accent};
    border: 1px solid {t.on_accent}; }}
QToolTip {{ background: {t.surface}; color: {t.text}; border: 1px solid {t.border};
    padding: 4px 6px; }}
"""


def _palette(t: Tokens) -> QPalette:
    """A palette from the tokens, so native parts (scrollbars, message boxes,
    disabled text) cannot show system colors through the stylesheet."""
    pal = QPalette()
    roles = {
        QPalette.ColorRole.Window: t.bg, QPalette.ColorRole.WindowText: t.text,
        QPalette.ColorRole.Base: t.input_bg, QPalette.ColorRole.AlternateBase: t.surface_alt,
        QPalette.ColorRole.Text: t.on_input, QPalette.ColorRole.Button: t.surface_heading,
        QPalette.ColorRole.ButtonText: t.on_cream, QPalette.ColorRole.Highlight: t.accent_hover,
        QPalette.ColorRole.HighlightedText: t.on_accent,
        QPalette.ColorRole.ToolTipBase: t.surface, QPalette.ColorRole.ToolTipText: t.text,
        QPalette.ColorRole.PlaceholderText: t.muted, QPalette.ColorRole.Link: t.accent,
        QPalette.ColorRole.Mid: edge_color(t),
    }
    for role, color in roles.items():
        pal.setColor(role, QColor(color))
    for role in (QPalette.ColorRole.Text, QPalette.ColorRole.WindowText,
                 QPalette.ColorRole.ButtonText):
        pal.setColor(QPalette.ColorGroup.Disabled, role, QColor(t.muted))
    return pal


def apply_theme(key: str, high_contrast: bool = False, points: int = FONT_POINTS,
                font: str = DEFAULT_FONT) -> Tokens:
    """Apply a theme, text size and font to the whole application, replacing the
    previous ones completely: no widget carries its own colors or sizes, so
    nothing from an earlier theme can remain."""
    global _current, _font_points, _font_key
    _current, _font_points = resolve(key, high_contrast), points
    _font_key = font if font in _FONTS else DEFAULT_FONT
    app = QApplication.instance()
    if app is not None:
        app.setStyle("Fusion")  # the same rendering on every platform
        family, _ = resolve_font(_font_key)
        qfont = QFont(app.font())
        # An empty family means the system font, which must be set again explicitly
        # or a previously chosen family would stay.
        qfont.setFamily(family or QFontDatabase.systemFont(
            QFontDatabase.SystemFont.GeneralFont).family())
        qfont.setPointSize(points)
        app.setFont(qfont)  # also covers widgets the stylesheet does not size
        app.setPalette(_palette(_current))
        app.setStyleSheet(stylesheet(_current, points))
    return _current
