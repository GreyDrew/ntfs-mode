#!/usr/bin/env bash
# Copyright 2026 Midg.Inc Forensics. Licensed under the Apache License, Version 2.0.
# Builds dist/ntfs-mode-viewer-<version>-<arch>.AppImage.
#
# Build on the oldest distribution you want to support: an AppImage runs on systems at
# least as new as the one that built it. packaging/linux/Dockerfile gives a suitable one.
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

freeze_viewer

APPDIR="$BUILD/AppDir"
APP="$APPDIR/usr/lib/ntfs-mode-viewer"
log "Assembling the AppDir"
rm -rf "$APPDIR"
mkdir -p "$APPDIR/usr/lib" "$APPDIR/usr/share/applications" "$APPDIR/usr/share/metainfo" "$APPDIR/usr/share/man/man1" \
         "$APPDIR/usr/share/icons/hicolor/512x512/apps"
cp -a "$BUILD/freeze" "$APP"
bundle_xcb_libs "$APP/extra-lib"

ICON="$ROOT/viewer/src/ntfs_mode_viewer/ui/resources/icon.png"
cp "$ROOT/viewer/ntfs-mode-viewer.desktop" "$APPDIR/ntfs-mode-viewer.desktop"
cp "$ROOT/viewer/ntfs-mode-viewer.desktop" "$APPDIR/usr/share/applications/"
cp "$ICON" "$APPDIR/ntfs-mode-viewer.png"
cp "$ICON" "$APPDIR/.DirIcon"
cp "$ICON" "$APPDIR/usr/share/icons/hicolor/512x512/apps/ntfs-mode-viewer.png"
render "$HERE/ntfs-mode-viewer.metainfo.xml.in" \
    > "$APPDIR/usr/share/metainfo/io.github.GreyDrew.NtfsModeViewer.metainfo.xml"
for page in ntfs-mode-viewer ntfs-mode; do
    render "$HERE/$page.1.in" > "$APPDIR/usr/share/man/man1/$page.1"
done

cat > "$APPDIR/AppRun" <<'APPRUN'
#!/bin/sh
HERE="$(dirname "$(readlink -f "$0")")"
APP="$HERE/usr/lib/ntfs-mode-viewer"
export LD_LIBRARY_PATH="$APP/extra-lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
exec "$APP/ntfs-mode-viewer" "$@"
APPRUN
chmod +x "$APPDIR/AppRun"

# appimagetool: use the one on PATH, otherwise fetch the official build once.
TOOL="$(command -v appimagetool || true)"
RUNFLAG=""
if [ -z "$TOOL" ]; then
    TOOL="$BUILD/appimagetool"
    if [ ! -x "$TOOL" ]; then
        need curl "or install appimagetool yourself"
        log "Downloading appimagetool"
        curl -fsSL -o "$TOOL" \
            "https://github.com/AppImage/appimagetool/releases/download/continuous/appimagetool-${ARCH}.AppImage"
        chmod +x "$TOOL"
    fi
    RUNFLAG="--appimage-extract-and-run"   # works where FUSE is missing, such as containers
fi

OUT="$DIST/ntfs-mode-viewer-$VERSION-$ARCH.AppImage"
mkdir -p "$DIST"
log "Packing $OUT"
# AppStream checking is off by default so a metadata warning cannot stop the first build.
# The smoke test validates the metadata separately. Set STRICT_APPSTREAM=1 to enforce it.
EXTRA=""
[ "${STRICT_APPSTREAM:-0}" = "1" ] || EXTRA="--no-appstream"
# shellcheck disable=SC2086
ARCH="$ARCH" "$TOOL" $RUNFLAG $EXTRA "$APPDIR" "$OUT"
chmod +x "$OUT"
log "Done: $OUT"
