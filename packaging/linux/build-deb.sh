#!/usr/bin/env bash
# Copyright 2026 Midg.Inc Forensics. Licensed under the Apache License, Version 2.0.
# Builds dist/ntfs-mode-viewer_<version>-1_<arch>.deb from the frozen viewer.
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

need dpkg-deb "install dpkg"
freeze_viewer

case "$ARCH" in
    x86_64)  DEB_ARCH=amd64 ;;
    aarch64) DEB_ARCH=arm64 ;;
    *)       die "unsupported architecture: $ARCH" ;;
esac
DEB_VERSION="${VERSION//-/\~}"
PKG="$BUILD/deb"
NAME=ntfs-mode-viewer
SHARE="$PKG/usr/share"

log "Assembling the DEB"
rm -rf "$PKG"
mkdir -p "$PKG/DEBIAN" "$PKG/opt/$NAME" "$PKG/usr/bin" "$SHARE/doc/$NAME" "$SHARE/man/man1"
cp -a "$BUILD/freeze/." "$PKG/opt/$NAME/"
ln -s "/opt/$NAME/ntfs-mode-viewer" "$PKG/usr/bin/ntfs-mode-viewer"
ln -s "/opt/$NAME/ntfs-mode" "$PKG/usr/bin/ntfs-mode"
install -Dm644 "$ROOT/viewer/$NAME.desktop" "$SHARE/applications/$NAME.desktop"
install -Dm644 "$ROOT/viewer/src/ntfs_mode_viewer/ui/resources/icon.png" \
    "$SHARE/icons/hicolor/512x512/apps/$NAME.png"
mkdir -p "$SHARE/metainfo"
render "$HERE/$NAME.metainfo.xml.in" > "$SHARE/metainfo/io.github.GreyDrew.NtfsModeViewer.metainfo.xml"
for page in ntfs-mode-viewer ntfs-mode; do
    render "$HERE/$page.1.in" "$DEB_VERSION" | gzip -9n > "$SHARE/man/man1/$page.1.gz"
done
cp "$ROOT/LICENSE" "$SHARE/doc/$NAME/copyright"
cp "$ROOT/NOTICE" "$ROOT/THIRD_PARTY_NOTICES.md" "$SHARE/doc/$NAME/"

cat > "$PKG/DEBIAN/control" <<CONTROL
Package: $NAME
Version: $DEB_VERSION-1
Architecture: $DEB_ARCH
Maintainer: Theophelus Chirambiwa <noreply@github.com>
Section: utils
Priority: optional
Depends: libc6 (>= 2.28), libgl1, libegl1, libfontconfig1, libfreetype6, libdbus-1-3, libglib2.0-0, libx11-xcb1, libxkbcommon0, libxkbcommon-x11-0, libxcb-cursor0, libxcb-icccm4, libxcb-image0, libxcb-keysyms1, libxcb-randr0, libxcb-render-util0, libxcb-shape0, libxcb-util1, libxcb-xinerama0, libxcb-xkb1, libwayland-client0, libwayland-cursor0, libwayland-egl1
Homepage: https://github.com/GreyDrew/ntfs-mode
Description: NTFS forensic triage viewer
 Desktop front end for ntfs-mode. It reads disk images and extracted
 artifacts and presents records, a timeline and findings for examiner review.
CONTROL

mkdir -p "$DIST"
OUT="$DIST/${NAME}_${DEB_VERSION}-1_${DEB_ARCH}.deb"
dpkg-deb --root-owner-group -Zxz --build "$PKG" "$OUT"
log "Done: $OUT"
