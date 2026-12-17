#!/usr/bin/env bash
# Copyright 2026 Midg.Inc Forensics. Licensed under the Apache License, Version 2.0.
# Checks what is in dist/ without installing it. Usage: smoke-test.sh [package ...]
# A package is an .AppImage or an .rpm; with no arguments, everything in dist/ is checked.
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
DIST="${DIST_DIR:-$ROOT/dist}"
FAILED=0

pass() { printf '  ok    %s\n' "$*"; }
skip() { printf '  skip  %s\n' "$*"; }
fail() { printf '  FAIL  %s\n' "$*"; FAILED=1; }

if [ "$#" -gt 0 ]; then PACKAGES=("$@"); else
    shopt -s nullglob; PACKAGES=("$DIST"/*.AppImage "$DIST"/*.rpm "$DIST"/*.deb); shopt -u nullglob
fi
[ "${#PACKAGES[@]}" -gt 0 ] || { echo "nothing to check in $DIST"; exit 1; }

echo "desktop entry"
if command -v desktop-file-validate >/dev/null 2>&1; then
    if desktop-file-validate "$ROOT/viewer/ntfs-mode-viewer.desktop"; then
        pass "desktop-file-validate"
    else fail "desktop-file-validate"; fi
else skip "desktop-file-validate is not installed"; fi

echo "AppStream metadata"
if command -v appstreamcli >/dev/null 2>&1; then
    TMP="$(mktemp -d)"
    sed -e 's/@VERSION@/0.0.0/g' -e "s/@DATE@/$(date -u +%Y-%m-%d)/g" \
        "$HERE/ntfs-mode-viewer.metainfo.xml.in" > "$TMP/io.github.GreyDrew.NtfsModeViewer.metainfo.xml"
    if appstreamcli validate --no-net "$TMP/io.github.GreyDrew.NtfsModeViewer.metainfo.xml"; then
        pass "appstreamcli validate"
    else fail "appstreamcli validate"; fi
    rm -rf "$TMP"
else skip "appstreamcli is not installed"; fi

check_appimage() {
    local pkg tmp root missing rc libdirs
    pkg="$(readlink -f "$1")"
    tmp="$(mktemp -d)"
    (cd "$tmp" && "$pkg" --appimage-extract >/dev/null 2>&1) || { fail "could not extract $pkg"; return; }
    root="$tmp/squashfs-root"
    [ -f "$root/usr/lib/ntfs-mode-viewer/resources/icon.png" ] && pass "icon bundled" || fail "resources/icon.png is missing"
    [ -x "$root/usr/lib/ntfs-mode-viewer/ntfs-mode" ] && pass "command-line tool bundled" || fail "ntfs-mode is missing"
    [ -f "$root/ntfs-mode-viewer.desktop" ] && pass "desktop file at the top of the AppDir" || fail "ntfs-mode-viewer.desktop is missing"

    # ldd checks each file on its own, so give it every bundled library folder.
    libdirs="$(find "$root/usr/lib" -name '*.so*' -printf '%h\n' | sort -u | paste -sd: -)"
    missing="$(find "$root" -type f \( -name '*.so*' -o -name 'ntfs-mode*' \) -print0 \
        | LD_LIBRARY_PATH="$libdirs" xargs -0 -r ldd 2>/dev/null \
        | awk '/not found/ {print $1}' | sort -u)"
    if [ -z "$missing" ]; then pass "every shared library resolves"
    else fail "unresolved libraries: $(echo "$missing" | tr '\n' ' ')"; fi

    [ -f "$root/usr/share/man/man1/ntfs-mode-viewer.1" ] && pass "man page bundled" || fail "man page is missing"

    # The window opens and stays open: killed by the timeout (124) means it kept running.
    QT_QPA_PLATFORM=offscreen timeout 8 "$root/AppRun" >/dev/null 2>"$tmp/stderr"
    rc=$?
    if [ "$rc" -eq 124 ]; then pass "starts and keeps running (offscreen)"
    else fail "exited early with code $rc: $(head -c 400 "$tmp/stderr")"; fi
    rm -rf "$tmp"
}

check_rpm() {
    local pkg="$1" files
    files="$(rpm -qpl "$pkg" 2>/dev/null)"
    for want in '/opt/ntfs-mode-viewer/ntfs-mode-viewer$' '/usr/bin/ntfs-mode-viewer$' \
                'applications/ntfs-mode-viewer.desktop$' 'apps/ntfs-mode-viewer.png$' \
                '/opt/ntfs-mode-viewer/resources/icon.png$' \
                'man1/ntfs-mode-viewer\.1' 'man1/ntfs-mode\.1'; do
        if echo "$files" | grep -Eq "$want"; then pass "contains $want"
        else fail "does not contain $want"; fi
    done
    echo "  requires:"; rpm -qp --requires "$pkg" | sed 's/^/          /'
    if command -v rpmlint >/dev/null 2>&1; then
        rpmlint "$pkg" || echo "  (rpmlint reported issues; bundled applications often trigger a few)"
    else skip "rpmlint is not installed"; fi
}

check_deb() {
    local files
    files="$(dpkg-deb -c "$1")" || { fail "could not read $1"; return; }
    for want in 'opt/ntfs-mode-viewer/ntfs-mode-viewer$' 'usr/bin/ntfs-mode-viewer ->' \
                'applications/ntfs-mode-viewer.desktop$' 'apps/ntfs-mode-viewer.png$' \
                'man1/ntfs-mode-viewer\.1\.gz$' 'man1/ntfs-mode\.1\.gz$'; do
        if echo "$files" | grep -Eq -- "$want"; then pass "contains $want"
        else fail "does not contain $want"; fi
    done
}

for pkg in "${PACKAGES[@]}"; do
    echo "$pkg"
    case "$pkg" in
        *.AppImage) check_appimage "$pkg" ;;
        *.rpm)      check_rpm "$pkg" ;;
        *.deb)      check_deb "$pkg" ;;
        *)          fail "do not know how to check $pkg" ;;
    esac
done

echo
[ "$FAILED" -eq 0 ] && echo "smoke test passed" || echo "smoke test FAILED"
exit "$FAILED"
