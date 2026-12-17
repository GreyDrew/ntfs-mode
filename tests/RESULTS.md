# Test results

The platform and image matrix below is filled in by hand from real runs. A row
that is blank or says "not run" means it has **not** been tested, and the
README must not claim it. The automated checks below do not replace that
matrix.

How to read a result: **pass** (everything expected happened), **fail** (describe it in Notes), **n/a** (cannot apply), or **not run**.

## Automated checks

Run locally on Windows on 2026-11-24:

| Check | Result |
|---|---|
| `cargo test --all-targets --features image` | 412 passed; 11 ignored |
| `cargo clippy --all-targets -- -D warnings` | passed |
| `python -m pytest -q` in `viewer/` (Python 3.14.10) | 30 passed |
| `cargo check --manifest-path engine-bridge/Cargo.toml` | passed |

## Environment

| Item | Value |
|---|---|
| ntfs-mode (command line) | 0.1.0 |
| ntfs-mode viewer | 1.0.0 |
| Date of run | |
| Tester | |

## Platforms

| Platform | Version | Command line | Viewer | Python / PySide6 | Notes |
|---|---|---|---|---|---|
| Linux (Parrot OS) | | not run | not run | | |
| Linux (Debian) | | not run | not run | | |
| Linux (Ubuntu) | | not run | not run | | |
| Linux (Fedora) | | not run | not run | | |
| Linux (Arch) | | not run | not run | | |
| Linux (other) | | not run | not run | | |
| Windows | | not run | not run | | |
| macOS | | not run | not run | | |

## Images

Run every image on every platform above, command line and viewer.

| Image | Container | Disk type | File system | Partitions | Platform | Result | Notes |
|---|---|---|---|---|---|---|---|
| | E01 | physical disk | NTFS | | | not run | |
| | raw / dd | physical disk | NTFS | | | not run | |
| | raw, split (.001) | physical disk | NTFS | | | not run | |
| | E01 | VMDK-derived | NTFS | | | not run | |
| | E01 | VDI-derived | NTFS | | | not run | |
| | Ex01 | | NTFS | | | not run | Detected only; not supported yet |
| | E01 | | not NTFS (expect a clear message) | | | not run | |
| | E01 | multiple NTFS partitions | NTFS | | | not run | |

## Features

| Feature | Command line | Viewer | Notes |
|---|---|---|---|
| List partitions | not run | not run | |
| Pick a partition / automatic | not run | not run | |
| Findings file (all six artefacts read) | not run | not run | |
| Findings file (an artefact missing) | not run | not run | |
| Records / timeline output | not run | not run | |
| Carving (free clusters) | not run | not run | |
| Carving (whole partition) | not run | not run | |
| Timestomp summary and per-entry list | not run | not run | |
| Triage report with case details | not run | not run | |
| Stop a running analysis | n/a | not run | |
| Image hashes | n/a | not run | |
| Themes, text size, high contrast | n/a | not run | |

## Totals

| | Count |
|---|---|
| Matrix entries recorded | 0 |
| Passed | 0 |
| Failed | 0 |
