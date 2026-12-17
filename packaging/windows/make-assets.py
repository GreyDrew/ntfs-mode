#!/usr/bin/env python3
# Copyright 2026 Midg.Inc Forensics. Licensed under the Apache License, Version 2.0.
"""Regenerates every image the Windows installers need from the application icon.

    python packaging/windows/make-assets.py          (needs Pillow: pip install pillow)

Writes into packaging/windows/assets/:
    msix/           tile and logo set for the MSIX package (all scales and target sizes)
    wix/            banner.bmp and dialog.bmp for the MSI wizard
    store-listing/  the icons Partner Center asks for on the listing page

The source icon is 512 px. Anything larger than that (the biggest tiles and the 1080 px
store icon) is upscaled, so supply a larger source icon later for crisper results.
"""
from __future__ import annotations

from pathlib import Path

from PIL import Image

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
SOURCE = ROOT / "viewer" / "src" / "ntfs_mode_viewer" / "ui" / "resources" / "icon.png"

#: Background for the wide and large tiles, taken from the icon's own navy.
NAVY = (15, 27, 45, 255)
CREAM = (251, 249, 244)
FOREST = (18, 50, 48)

SCALES = {100: 1.0, 125: 1.25, 150: 1.5, 200: 2.0, 400: 4.0}
TARGET_SIZES = (16, 24, 32, 48, 256)

icon = Image.open(SOURCE).convert("RGBA")
made: list[Path] = []


def save(img: Image.Image, path: Path, **kw) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    img.save(path, **kw)
    made.append(path)


def fitted(size: int, fill: float) -> Image.Image:
    """The icon scaled so its side is ``fill`` of ``size`` pixels."""
    side = max(1, round(size * fill))
    return icon.resize((side, side), Image.LANCZOS)


def square(size: int, fill: float) -> Image.Image:
    """Transparent square canvas with the icon centered."""
    canvas = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    art = fitted(size, fill)
    canvas.alpha_composite(art, ((size - art.width) // 2, (size - art.height) // 2))
    return canvas


def tile(width: int, height: int, fill: float) -> Image.Image:
    """Solid navy tile with the icon centered at ``fill`` of the height."""
    canvas = Image.new("RGBA", (width, height), NAVY)
    side = round(height * fill)
    art = icon.resize((side, side), Image.LANCZOS)
    canvas.alpha_composite(art, ((width - side) // 2, (height - side) // 2))
    return canvas


# ------------------------------------------------------------------------------- MSIX
msix = HERE / "assets" / "msix"
for scale, factor in SCALES.items():
    n = lambda base: round(base * factor)  # noqa: E731
    save(square(n(44), 0.96), msix / f"Square44x44Logo.scale-{scale}.png")
    save(square(n(71), 0.86), msix / f"Square71x71Logo.scale-{scale}.png")
    save(square(n(150), 0.86), msix / f"Square150x150Logo.scale-{scale}.png")
    save(tile(n(310), n(310), 0.70), msix / f"Square310x310Logo.scale-{scale}.png")
    save(tile(n(310), n(150), 0.74), msix / f"Wide310x150Logo.scale-{scale}.png")
    save(square(n(50), 0.96), msix / f"StoreLogo.scale-{scale}.png")

for size in TARGET_SIZES:
    art = square(size, 1.0)
    save(art, msix / f"Square44x44Logo.targetsize-{size}.png")
    # Unplated: no colored plate behind the icon in the taskbar and Start list.
    save(art, msix / f"Square44x44Logo.targetsize-{size}_altform-unplated.png")

# Plain files the manifest names; the system picks the scaled variants at run time.
save(square(44, 0.96), msix / "Square44x44Logo.png")
save(square(71, 0.86), msix / "Square71x71Logo.png")
save(square(150, 0.86), msix / "Square150x150Logo.png")
save(tile(310, 310, 0.70), msix / "Square310x310Logo.png")
save(tile(310, 150, 0.74), msix / "Wide310x150Logo.png")
save(square(50, 0.96), msix / "StoreLogo.png")

# ------------------------------------------------------------------------------- listing
listing = HERE / "assets" / "store-listing"
save(square(300, 1.0), listing / "icon-300x300.png")
save(square(1080, 1.0), listing / "icon-1080x1080.png")

# --------------------------------------------------------------------------------- WiX
wix = HERE / "assets" / "wix"

# Banner, 493 x 58: the wizard prints the page title on the left; the logo sits at the right.
banner = Image.new("RGB", (493, 58), CREAM)
logo = icon.resize((46, 46), Image.LANCZOS)
banner.paste(logo, (493 - 46 - 12, 6), logo)
banner.paste(Image.new("RGB", (493, 2), FOREST), (0, 56))
save(banner, wix / "banner.bmp")

# Dialog, 493 x 312: a forest panel down the left (164 px) with the logo, cream elsewhere.
dialog = Image.new("RGB", (493, 312), CREAM)
dialog.paste(Image.new("RGB", (164, 312), FOREST), (0, 0))
big = icon.resize((124, 124), Image.LANCZOS)
dialog.paste(big, ((164 - 124) // 2, 52), big)
dialog.paste(Image.new("RGB", (4, 312), (38, 201, 181)), (164, 0))
save(dialog, wix / "dialog.bmp")

print(f"wrote {len(made)} images under {HERE / 'assets'}")
