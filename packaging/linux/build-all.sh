#!/usr/bin/env bash
# Copyright 2026 Midg.Inc Forensics. Licensed under the Apache License, Version 2.0.
# Freezes the viewer once, then builds the AppImage, RPM and DEB and smoke-tests them.
# Intended to run inside the container from packaging/linux/Dockerfile.
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

freeze_viewer
export SKIP_FREEZE=1

bash "$HERE/build-appimage.sh"
if command -v rpmbuild >/dev/null 2>&1; then
    bash "$HERE/build-rpm.sh"
else
    warn "rpmbuild not found: skipping the RPM"
fi
if command -v dpkg-deb >/dev/null 2>&1; then
    bash "$HERE/build-deb.sh"
else
    warn "dpkg-deb not found: skipping the DEB"
fi
bash "$HERE/smoke-test.sh"
