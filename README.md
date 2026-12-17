<p align="center">
  <img src="viewer/src/ntfs_mode_viewer/ui/resources/icon.png" alt="ntfs-mode logo" width="150">
</p>

<h1 align="center">ntfs-mode</h1>

<p align="center">
  NTFS forensic triage for disk images and extracted artifacts
</p>

<p align="center">
  <a href="docs/CLI.md">Command line</a> ·
  <a href="docs/GUI.md">Desktop viewer</a> ·
  <a href="docs/FINDINGS_FORMAT.md">Findings format</a> ·
  <a href="packaging/README.md">Packaging</a>
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue.svg" alt="Apache 2.0 license"></a>
  <img src="https://img.shields.io/badge/Rust-1.85%2B-orange?logo=rust" alt="Rust 1.85 or newer">
  <img src="https://img.shields.io/badge/Python-3.11%2B-blue?logo=python" alt="Python 3.11 or newer for the viewer">
</p>

**ntfs-mode** reads NTFS journal, metadata and transaction-log evidence, then
produces structured records and findings for examiner review. Its command-line
program and desktop viewer use the same Rust analysis engine.

It keeps **observed facts**, **interpretation** and **interpretation limits**
separate. Findings are investigative leads, not verdicts; missing evidence is
reported rather than treated as a clean result.

<p align="center">
  <img src="docs/screenshots/findings.png" alt="ntfs-mode viewer showing findings, supporting facts and interpretation" width="75%">
</p>

<p align="center"><sub>Review findings alongside their source artifacts and stated limitations.</sub></p>

## At a glance

| Acquire context | Correlate | Examine | Deliver |
|---|---|---|---|
| Read E01 (EWF v1), raw and split-raw images, or extracted NTFS artifacts. | Rewind the USN journal, reconstruct paths and compare evidence across NTFS structures. | Read findings and exported records; explore them in the viewer's searchable tables and timeline. | Write findings, record exports, a standalone HTML triage report and a path tree. |

```mermaid
flowchart LR
    A["Disk image or artifacts"] --> B["Parse NTFS evidence"]
    B --> C["Rewind and correlate"]
    C --> D["Findings JSONL / text"]
    C --> E["HTML triage report"]
    C --> F["Exports and path tree"]
    C --> G["Desktop viewer"]
```

## Evidence sources

Image mode extracts the primary NTFS artifacts automatically. Artifact mode
reads files you have already acquired or extracted.

| Artifact | What it contributes |
|---|---|
| `$UsnJrnl:$J` | File-system change history; required for artifact-only analysis. |
| `$MFT` | Current file-record state, path reconstruction and MFT-based comparisons. |
| `$MFTMirr` | Checks the mirror against the corresponding beginning of `$MFT`. |
| `$LogFile` | Transaction-log context, findings from decoded operations and possible USN records absent from the journal. |
| `$Secure:$SDS` | Security descriptor, owner and ACL context for MFT records. |
| `$Bitmap` + `$Boot` | Cluster-allocation context for deleted files; artifact mode requires both. |
| `$I30` (optional) | Counts directory-index entries and reports plausible remnants in index slack; supply the raw stream separately. |

`$Bitmap` is extracted in image mode; `$Boot` supplies the volume geometry
needed to interpret it. The `$I30` reader is optional and has not been
validated against real-image data.

## What the analysis does

- **Reconstructs historical paths.** Journal records are rewound in time while
  tracking MFT entry and sequence pairs, helping distinguish a reused record
  from its earlier identity.
- **Correlates evidence.** Compares `$UsnJrnl`, `$MFT`, `$MFTMirr` and
  `$LogFile`, with owner and allocation context from `$Secure` and `$Bitmap`.
  A USN record found in `$LogFile` but not the journal is reported as a
  *ghost* record; this can be consistent with journal wrap or clearing.
- **Repairs `$LogFile` sector tails before extraction.** Update-sequence
  fixups are applied to valid pages so records crossing sector boundaries are
  not read with substituted bytes. Implausible records are set aside by
  default.
- **Carves when requested.** USN records and MFT entries can be carved from an
  image. The default scope is clusters marked free by `$Bitmap`; if a complete
  usable bitmap is unavailable, the engine falls back to the whole partition.
  The whole-partition scope is also available explicitly.
- **Reports, but does not recover, deleted-file data.** Cluster status says
  whether old clusters are currently free in the acquired volume. It does not
  establish that their contents are intact or recoverable.
- **Finds patterns for review.** Burst, timestamp, owner, security, journal,
  MFT mirror, deleted-file allocation, carving, `$LogFile` replay and `$I30`
  slack findings include the facts used and caveats about what they cannot
  establish.

## Quick start

### Build the command-line tool

The repository pins Rust 1.96 for development and declares Rust 1.85 as its
minimum supported version. Build with the `image` feature for disk-image
support; without it, the tool can analyze extracted artifacts.

```bash
git clone https://github.com/GreyDrew/ntfs-mode.git
cd ntfs-mode
cargo build --release --features image
```

The executable is `target/release/ntfs-mode` (`ntfs-mode.exe` on Windows).

### Run an analysis

```bash
# See NTFS partitions and journal availability
ntfs-mode --image evidence.E01 --list-partitions

# Quick triage report plus machine-readable findings
ntfs-mode --image evidence.E01 --quick-scan --findings findings.jsonl

# Deeper scan: also carve unallocated space and list per-entry timestamp indicators
ntfs-mode --image evidence.E01 --deep-scan --findings deep-findings.jsonl

# Analyze extracted artifacts
ntfs-mode --journal '$UsnJrnl_$J' --mft '$MFT' --findings findings.jsonl
```

Use `--partition N` to select a specific NTFS partition. Automatic image
selection tries NTFS partitions in table order and uses the first with a
readable `$UsnJrnl:$J`.

The quick and deep presets require `--image`. For all supported flags,
output formats, exit codes and examples, see the [CLI reference](docs/CLI.md).

### Build the desktop viewer

The viewer requires Python 3.11 or newer, Rust and maturin. From the repository
root:

```bash
cd viewer
python -m venv .venv
# Activate the environment:
#   Windows PowerShell: .venv\Scripts\Activate.ps1
#   macOS/Linux:        source .venv/bin/activate
python -m pip install -e ".[test]" maturin
cd ../engine-bridge
python -m maturin develop --release
cd ../viewer
ntfs-mode-viewer
```

The viewer loads images or extracted artifacts, shows findings and records,
plots a timeline, and opens the HTML report. See the [GUI guide](docs/GUI.md)
for its workflow and limitations. Windows MSI/MSIX build instructions are in
[Packaging](packaging/README.md); the local MSIX build uses a test certificate,
not a public-release signing certificate.

## Results and interpretation

| Output | Details |
|---|---|
| Findings (`--findings`, `--findings-text`) | JSON Lines and readable text; facts, interpretation and limits are distinct. |
| HTML report (`--report`, or `--quick-scan`) | Standalone triage report built from the findings, with case details, image-integrity information, corroboration bands and an evidence appendix. |
| Record exports | CSV, JSON Lines, SQLite, TLN or XML; JSON Lines identify allocated, carved and ghost records. |
| Path tree (`--tree`) | A directory-tree view of resolved paths. |

Findings JSONL is deterministic for identical inputs and does not include
wall-clock run time. It has no global findings cap, but selected per-entry
categories are capped at 2,000 and report their total/listed counts. There is
no severity ranking. Report confidence describes corroboration by distinct
artifacts—not probability—and the report and findings file contain the same
claims. Three or more distinct artifacts map to HIGH, two to MEDIUM, and one
or none to LOW.

MFT-derived file state and cluster status describe the acquired volume, not
necessarily the state at the time of a historical journal event. A missing or
unread artifact must not be interpreted as evidence that nothing happened.
See the [findings format](docs/FINDINGS_FORMAT.md) for the schema and category
details.

## Desktop viewer

The viewer runs the analysis engine in-process and adds a graphical workflow
for loading evidence, configuring scans, reviewing results and exporting
filtered findings or records.

<p align="center">
  <img src="docs/screenshots/timeline.png" alt="ntfs-mode viewer timeline with event sources, paths and findings" width="100%">
</p>

<p align="center"><sub>Explore journal events over time; the timeline distinguishes allocated, carved and ghost records.</sub></p>

The viewer also includes image hashing (MD5, SHA-1 and SHA-256), optional
case details for reports, themes and accessibility preferences. Image hashes
are calculated for the file as stored; for E01, they are hashes of the
container. They are not checked against an acquisition record.

## Supported inputs and known limits

| Input | Status |
|---|---|
| E01 (EWF v1) | Supported. |
| Raw image, including numbered split-raw segments (`.001`, `.002`, …) | Supported. |
| Bare NTFS volume | Supported. |
| Ex01 (EWF v2) | Detected but not validated; not supported for reliable analysis. |

Image containers are identified from their signatures, not just their file
extensions.

Other important limits:

- Timestamp indicators can have benign explanations and may match many files.
  Per-entry output is opt-in in the CLI and part of the viewer's Deep profile.
- `$LogFile` and carved records are recovered evidence, not proof of intent or
  a complete history.
- Data-location details may be incomplete when an MFT `$ATTRIBUTE_LIST`
  distributes attributes across records.

## Documentation

| Guide | Covers |
|---|---|
| [CLI reference](docs/CLI.md) | Flags, examples, output formats, JSON progress events and exit codes. |
| [GUI guide](docs/GUI.md) | Viewer workflow, evidence handling, tabs, menus, shortcuts and preferences. |
| [Findings format](docs/FINDINGS_FORMAT.md) | `findings/1` schema, categories, facts and limits. |
| [Packaging](packaging/README.md) | Source builds and local Windows MSI/MSIX packaging. |
| [Test results](tests/RESULTS.md) | Automated checks and the manual platform/image test matrix. |
| [Manifesto](MANIFESTO.md) | Project principles and design choices. |
| [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) | Contribution guidance and vulnerability reporting. |
| [Third-party notices](THIRD_PARTY_NOTICES.md) · [Changelog](CHANGELOG.md) | Dependency licenses and project history. |

## Credits and license

ntfs-mode is maintained by Theophelus Chirambiwa (GreyDrew) and Midg.Inc Forensics.
The command-line tool is a modified version of
[usnjrnl-forensic](https://github.com/SecurityRonin/usnjrnl-forensic) by
Albert Hui (Security Ronin), licensed under Apache-2.0. The viewer and
`engine-bridge` are original work by Midg.Inc Forensics. The upstream author
and Security Ronin are not affiliated with, and have not reviewed or endorsed,
ntfs-mode. See [NOTICE](NOTICE) and [third-party notices](THIRD_PARTY_NOTICES.md)
for attribution and licensing.

Huge thanks to Alexis Brignoni for the Szechuan Sauce forensic disk image
(forensicartifacts.com), which was used to analyze and capture the forensic
screenshots presented in this project.

The project builds on research and tools including the
[USN Journal Rewind method](https://cybercx.com.au/blog/ntfs-usnjrnl-rewind/),
[NTFS TriForce](https://www.hecfblog.com/2013/01/ntfs-triforce-deeper-look-inside.html),
[ntfs-linker](https://github.com/strozfriedberg/ntfs-linker),
[MFTECmd](https://github.com/EricZimmerman/MFTECmd) and
[dfir_ntfs](https://github.com/msuhanov/dfir_ntfs). See [NOTICE](NOTICE) for
modifications and the [Apache License 2.0](LICENSE) for license terms.

The Rust crate is not published to crates.io and its library interface may
change. The viewer uses PySide6 under LGPL-3.0; its license texts are included
in the repository.

---

Copyright 2026 Midg.Inc Forensics. Licensed under the Apache License, Version
2.0; see [LICENSE](LICENSE) and [NOTICE](NOTICE).
