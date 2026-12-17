#!/usr/bin/env bash
# Copyright 2026 Midg.Inc Forensics. Licensed under the Apache License, Version 2.0.
# Builds dist/ntfs-mode-viewer-<version>-1.<dist>.<arch>.rpm from the frozen viewer.
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

need rpmbuild "install rpm-build"
freeze_viewer

# RPM versions cannot contain '-'; a pre-release such as 1.0.0-rc1 becomes 1.0.0~rc1.
RPM_VERSION="${VERSION//-/\~}"
TOP="$BUILD/rpmbuild"
NAME="ntfs-mode-viewer-$RPM_VERSION"
STAGE="$BUILD/rpm-src/$NAME"

log "Staging the source tarball"
rm -rf "$TOP" "$BUILD/rpm-src"
mkdir -p "$TOP"/{BUILD,RPMS,SOURCES,SPECS,SRPMS} "$STAGE"
cp -a "$BUILD/freeze" "$STAGE/freeze"
cp "$ROOT/LICENSE" "$ROOT/NOTICE" "$ROOT/THIRD_PARTY_NOTICES.md" "$STAGE/"
cp "$ROOT/viewer/ntfs-mode-viewer.desktop" "$STAGE/"
cp "$ROOT/viewer/src/ntfs_mode_viewer/ui/resources/icon.png" "$STAGE/ntfs-mode-viewer.png"
render "$HERE/ntfs-mode-viewer.metainfo.xml.in" > "$STAGE/ntfs-mode-viewer.metainfo.xml"
for page in ntfs-mode-viewer ntfs-mode; do
    render "$HERE/$page.1.in" "$RPM_VERSION" > "$STAGE/$page.1"
done
tar -C "$BUILD/rpm-src" -czf "$TOP/SOURCES/$NAME.tar.gz" "$NAME"

sed -e "s/@VERSION@/$RPM_VERSION/g" \
    -e "s/@CHANGELOG_DATE@/$(LC_ALL=C date -u +'%a %b %d %Y')/g" \
    "$HERE/ntfs-mode-viewer.spec.in" > "$TOP/SPECS/ntfs-mode-viewer.spec"

log "Running rpmbuild"
rpmbuild -bb --define "_topdir $TOP" "$TOP/SPECS/ntfs-mode-viewer.spec"

mkdir -p "$DIST"
cp "$TOP"/RPMS/*/*.rpm "$DIST/"
log "Done:"
ls -1 "$DIST"/ntfs-mode-viewer-*.rpm
