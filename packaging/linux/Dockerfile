# Copyright 2026 Midg.Inc Forensics. Licensed under the Apache License, Version 2.0.
# A build environment with an old glibc, so the AppImage and RPM run on older distributions.
#
#   docker build -t ntfs-mode-build packaging/linux
#   docker run --rm -v "$PWD:/src" -w /src ntfs-mode-build bash packaging/linux/build-all.sh
#
# For arm64:  docker build --build-arg BASE=quay.io/pypa/manylinux_2_28_aarch64 ...
ARG BASE=quay.io/pypa/manylinux_2_28_x86_64
FROM ${BASE}

# Packaging tools. The optional ones only add extra checks, so a missing package is not fatal.
RUN dnf install -y rpm-build desktop-file-utils curl file squashfs-tools \
 && (dnf install -y rpmlint appstream || true) \
 && dnf install -y epel-release && dnf install -y dpkg \
 && dnf clean all

# xcb libraries that get bundled into the AppImage. xcb-util-cursor comes from EPEL.
RUN (dnf install -y epel-release || true) \
 && dnf install -y libxkbcommon-x11 xcb-util xcb-util-image xcb-util-keysyms \
        xcb-util-renderutil xcb-util-wm \
 && (dnf install -y xcb-util-cursor || echo "xcb-util-cursor is unavailable; libxcb-cursor will not be bundled")

# Runtime libraries the Qt wheels link against, so the smoke test can resolve them here.
RUN (dnf install -y mesa-libGL mesa-libEGL libglvnd-glx libglvnd-egl libxkbcommon \
        fontconfig freetype dbus-libs libwayland-cursor libwayland-egl || true) \
 && dnf clean all

RUN curl -fsSL https://sh.rustup.rs | sh -s -- -y --profile minimal
ENV PATH=/opt/python/cp312-cp312/bin:/root/.cargo/bin:${PATH}

WORKDIR /src
