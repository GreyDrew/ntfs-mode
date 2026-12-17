#!/usr/bin/env bash
# Copyright 2026 Midg.Inc Forensics. Licensed under the Apache License, Version 2.0.
# Shared helpers for the Linux packaging scripts. Sourced, never run directly.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
BUILD="${BUILD_DIR:-$ROOT/.build/linux}"
DIST="${DIST_DIR:-$ROOT/dist}"
PYTHON="${PYTHON:-python3}"
ARCH="$(uname -m)"
VERSION="$(sed -n 's/^__version__ = "\(.*\)"/\1/p' "$ROOT/viewer/src/ntfs_mode_viewer/__init__.py")"
DATE_ISO="$(date -u +%Y-%m-%d)"

log()  { printf '\n==> %s\n' "$*"; }
warn() { printf 'warning: %s\n' "$*" >&2; }
die()  { printf 'error: %s\n' "$*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || die "missing tool: $1 ($2)"; }

[ -n "$VERSION" ] || die "could not read __version__ from viewer/src/ntfs_mode_viewer/__init__.py"

# Builds the command-line tool and the engine bridge, installs the viewer into a private
# virtualenv, and freezes everything into $BUILD/freeze. Set SKIP_FREEZE=1 to reuse it.
freeze_viewer() {
    if [ "${SKIP_FREEZE:-0}" = "1" ] && [ -d "$BUILD/freeze" ]; then
        log "Reusing the frozen viewer in $BUILD/freeze"
        return
    fi
    need "$PYTHON" "install Python 3.11 or newer"
    need cargo "install Rust from https://rustup.rs"
    mkdir -p "$BUILD" "$DIST"

    if [ ! -x "$BUILD/venv/bin/python" ]; then
        "$PYTHON" -m venv "$BUILD/venv"
    fi
    # shellcheck disable=SC1091
    . "$BUILD/venv/bin/activate"
    python -m pip install --quiet --upgrade pip
    python -m pip install --quiet maturin patchelf "cx-Freeze>=8.7"

    log "Building the command-line tool"
    (cd "$ROOT" && cargo build --release --features image)

    log "Building the engine bridge"
    rm -rf "$BUILD/wheels"
    (cd "$ROOT/engine-bridge" && maturin build --release --out "$BUILD/wheels")
    python -m pip install --quiet --force-reinstall "$BUILD"/wheels/*.whl
    python -m pip install --quiet --force-reinstall "$ROOT/viewer"

    log "Freezing the viewer"
    rm -rf "$BUILD/freeze"
    (cd "$ROOT" && python viewer/setup_cxfreeze.py build_exe --build-exe "$BUILD/freeze")
    [ -x "$BUILD/freeze/ntfs-mode-viewer" ] || die "the freeze produced no ntfs-mode-viewer executable"
    prune_qt "$BUILD/freeze"
}

# Removes Qt parts a desktop viewer does not use: GTK theme, embedded (EglFS) display,
# PDF support and the on-screen keyboard.
prune_qt() {
    find "$1" -depth \( -name 'libqgtk3.so' -o -name 'libqeglfs*' -o -name 'libQt6EglFS*' \
        -o -name 'egldeviceintegrations' -o -name 'libqpdf.so' -o -name 'libQt6Pdf*' \
        -o -iname '*virtualkeyboard*' \) -exec rm -rf {} +
}

# Copies the shared libraries Qt's xcb plugin needs but a clean machine often lacks.
# Missing ones are reported, not fatal: the smoke test shows what is still unresolved.
bundle_xcb_libs() {
    local dest="$1" so path
    mkdir -p "$dest"
    for so in libxcb-cursor.so.0 libxcb-icccm.so.4 libxcb-image.so.0 libxcb-keysyms.so.1 \
              libxcb-randr.so.0 libxcb-render-util.so.0 libxcb-shape.so.0 libxcb-util.so.1 \
              libxcb-xinerama.so.0 libxcb-xkb.so.1 libxkbcommon.so.0 libxkbcommon-x11.so.0; do
        path="$(ldconfig -p 2>/dev/null | awk -v so="$so" '$1 == so {print $NF; exit}')"
        if [ -n "$path" ]; then
            cp -L "$path" "$dest/$so"
        else
            warn "$so not found on this machine; it will not be bundled"
        fi
    done
}

# Writes a template with @VERSION@ and @DATE@ filled in.
render() { sed -e "s/@VERSION@/${2:-$VERSION}/g" -e "s/@DATE@/$DATE_ISO/g" "$1"; }
