#!/usr/bin/env bash
# Copyright 2026 Midg.Inc Forensics. Licensed under the Apache License, Version 2.0.
# EXPERIMENTAL. Builds dist/ntfs-mode-viewer-<version>-macos-<arch>.dmg on a Mac.
#
# The result is ad-hoc signed, not notarized, so Gatekeeper warns on first launch:
# right-click the app and choose Open, or run
#   xattr -dr com.apple.quarantine "ntfs-mode viewer.app"
# Real distribution needs an Apple Developer ID and notarization, which this does not do.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BUILD="${BUILD_DIR:-$ROOT/.build/macos}"
DIST="${DIST_DIR:-$ROOT/dist}"
PYTHON="${PYTHON:-python3}"
ARCH="$(uname -m)"
VERSION="$(sed -n 's/^__version__ = "\(.*\)"/\1/p' "$ROOT/viewer/src/ntfs_mode_viewer/__init__.py")"

log() { printf '\n==> %s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

[ "$(uname -s)" = "Darwin" ] || die "this script builds a macOS app and must run on a Mac"
command -v cargo >/dev/null 2>&1 || die "install Rust from https://rustup.rs"
for tool in sips iconutil codesign hdiutil; do
    command -v "$tool" >/dev/null 2>&1 || die "missing macOS tool: $tool"
done
mkdir -p "$BUILD" "$DIST"

[ -x "$BUILD/venv/bin/python" ] || "$PYTHON" -m venv "$BUILD/venv"
# shellcheck disable=SC1091
. "$BUILD/venv/bin/activate"
python -m pip install --quiet --upgrade pip
python -m pip install --quiet maturin "cx-Freeze>=8.7"

log "Building the command-line tool"
(cd "$ROOT" && cargo build --release --features image)

log "Building the engine bridge"
rm -rf "$BUILD/wheels"
(cd "$ROOT/engine-bridge" && maturin build --release --out "$BUILD/wheels")
python -m pip install --quiet --force-reinstall "$BUILD"/wheels/*.whl
python -m pip install --quiet --force-reinstall "$ROOT/viewer"

log "Making the icon"
SET="$BUILD/ntfs-mode.iconset"
SRC="$ROOT/viewer/src/ntfs_mode_viewer/ui/resources/icon.png"
rm -rf "$SET"; mkdir -p "$SET"
# The source is 512 px, so there is no 1024 px (@2x of 512) entry.
for size in 16 32 64 128 256 512; do
    sips -z "$size" "$size" "$SRC" --out "$SET/tmp_${size}.png" >/dev/null
done
cp "$SET/tmp_16.png"  "$SET/icon_16x16.png"
cp "$SET/tmp_32.png"  "$SET/icon_16x16@2x.png"
cp "$SET/tmp_32.png"  "$SET/icon_32x32.png"
cp "$SET/tmp_64.png"  "$SET/icon_32x32@2x.png"
cp "$SET/tmp_128.png" "$SET/icon_128x128.png"
cp "$SET/tmp_256.png" "$SET/icon_128x128@2x.png"
cp "$SET/tmp_256.png" "$SET/icon_256x256.png"
cp "$SET/tmp_512.png" "$SET/icon_256x256@2x.png"
cp "$SET/tmp_512.png" "$SET/icon_512x512.png"
rm -f "$SET"/tmp_*.png
iconutil -c icns "$SET" -o "$BUILD/ntfs-mode.icns"

log "Building the app bundle"
export NTFS_MODE_ICNS="$BUILD/ntfs-mode.icns"
rm -rf "$ROOT/build"
(cd "$ROOT" && python viewer/setup_cxfreeze.py bdist_mac)
APP="$(find "$ROOT/build" -maxdepth 2 -name '*.app' -print -quit)"
[ -n "$APP" ] || die "bdist_mac produced no .app"

# Apple Silicon refuses unsigned code, so sign ad hoc (the "-" identity).
log "Signing ad hoc"
codesign --force --deep --sign - "$APP"

log "Making the disk image"
STAGE="$BUILD/dmg"
rm -rf "$STAGE"; mkdir -p "$STAGE"
cp -R "$APP" "$STAGE/"
ln -s /Applications "$STAGE/Applications"
OUT="$DIST/ntfs-mode-viewer-$VERSION-macos-$ARCH.dmg"
rm -f "$OUT"
hdiutil create -volname "ntfs-mode $VERSION" -srcfolder "$STAGE" -ov -format UDZO "$OUT"
log "Done: $OUT"
