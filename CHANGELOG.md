# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-14

First release of ntfs-mode, a modified version of usnjrnl-forensic by Security Ronin.
Attribution and the list of changes are in NOTICE.

### Added

- `--version` also prints the license, project address and upstream credit; `-V`
  prints the version alone.
- `source` in each `--jsonl` record: `allocated` (journal), `carved` or `ghost`
  (found only in `$LogFile`).
- The command line now lives in the library (`ntfs_mode::cli`), so a program
  can run exactly what the binary runs in-process, with progress callbacks and
  a cancel flag (`run_with_hooks`). `ntfs-mode` itself is a thin shell over it.
- Raw, split raw and E01 (EWF v1) images through one code path. Raw images no
  longer fail with an EWF signature error.
- `--list-partitions` and `--partition`. Automatic selection skips NTFS
  partitions without a readable `$UsnJrnl:$J` and says which it skipped and why.
- `$Secure:$SDS` and `$Bitmap` extraction and parsing, a pass over `$MFT` that
  joins them, and a statement of whether a deleted file's old clusters are
  still free. `--sds`, `--bitmap` and `--boot` supply them without `--image`.
- `--carve-scope`: carving scans free clusters by default; `all` scans the
  whole partition.
- `--findings` and `--findings-text`: findings from all six artefacts, facts
  kept apart from interpretation, identical output on repeated runs.
- The HTML triage report was rebuilt from the findings: case details, an
  executive summary, image integrity, claims grouped by confidence (HIGH,
  MEDIUM, LOW by how many artefacts a claim rests on) and an evidence appendix.
  `--case-evidence`, `--case-examiner`, `--case-email`, `--case-notes` and
  `--hash-md5`, `--hash-sha1`, `--hash-sha256` add case details and
  caller-supplied image hashes to it. The command line never prompts.
- `--tree`, `--quick-scan`, `--deep-scan`, `--quiet`, `--json-status`,
  `--timing` and `--include-implausible`.
- `docs/CLI.md`, checked against the CLI by a test.
- A Microsoft Store (MSIX) package, and a branded Windows installer built with WiX. The Store
  version leaves out Check for Updates, because the Store delivers updates itself.

### Changed

- Renamed the tool and binary from usnjrnl-forensic to ntfs-mode.
- README rewritten. CONTRIBUTING no longer requires signed commits, pre-commit
  hooks or separate test-first commits.
- Without `--carve-scope all`, `--carve-unallocated` no longer scans allocated
  clusters.
- The findings file no longer writes one finding per timestomp match by
  default. It carries one `mft.timestomp_summary` finding (a count and five
  examples); `--detect-timestomping` adds the per-entry findings.
- Ex01 (EWF v2) images are detected but not tested; E01 (EWF v1) and raw are
  the supported containers. Ex01 support is planned for a later version.

### Removed

- The original triage report (the Story and Explore tabs) and the code and tests
  behind it, replaced by the report above: `src/output/report.rs` and
  `tests/report_integration.rs`, and the report test in
  `tests/image_integration.rs`.
- Files that belong to the original project's own site, planning notes,
  measurements, demo, release automation and bot settings, or that do not fit
  ntfs-mode: 120 files in all. Each one is listed in `REMOVED_FILES.md`.
- The Windows command-line release build includes the `image` feature.

### Fixed

- `$LogFile` records crossing a 512-byte sector boundary were read with two
  wrong bytes (update-sequence fixups were not applied), producing huge USNs,
  wrong timestamps and damaged file names. Records with no LSN of their own
  showed a meaningless LSN.
- `$LogFile` junk is set aside instead of being reported as ghost records.
- Carving no longer allocates a buffer larger than the area being scanned.

## [Viewer 1.0.0] - 2026-11-12

First release of the ntfs-mode viewer, a desktop application released with
ntfs-mode 0.1.0. It is original work by Midg.Inc Forensics.

### Added

- Open an E01 or raw image, see its partitions and which hold a readable
  journal, pick one or let the engine choose, and run an analysis.
- The engine runs in-process through `engine-bridge` (a Python module), with
  phase progress and a working Stop. A stopped run writes no results.
- Findings tab: every finding with its facts, its interpretation and what it
  cannot tell you, with search and category filter. A banner names each
  artefact that was not read, with the reason.
- Records tab: every journal, `$LogFile` and carved record, filterable by
  path, reason and source.
- Timeline tab: events by path on a time ruler, an overview strip, zoom, pan
  and a pinned detail pane.
- Triage tab: opens the engine's HTML report in the default browser.
- Image hashes (MD5, SHA-1, SHA-256) of the file as stored, with progress.
- Themes (Cream, Light, Forest Green, Dark), text size (Normal, Medium, Large, Extra large, applied to the whole window) and high-contrast mode.
- A case-details dialog (evidence number, examiner, email, notes) before each run that writes a report. The details are not saved.
- Each run writes into its own timestamped folder; nothing is overwritten.
- An About dialog with the logo, version, website and copyright, plus Credits,
  License and Copy diagnostics buttons. Dialog cards have a high-contrast edge in
  every theme and in high-contrast mode.
- The application icon is bundled inside the package and set for every window,
  and Windows gives the viewer its own taskbar identity.
- `docs/GUI.md`, `packaging/README.md`, `MANIFESTO.md`,
  `THIRD_PARTY_NOTICES.md` and `tests/RESULTS.md`.

### Known limits

- Reading the partitions probes each NTFS journal and cannot be cancelled.
- Ex01 images are not yet supported (see the engine's limits).
- Carving reports no progress within its phase; on a large image it can run
  for several minutes before the next update.
- A deep scan (the per-entry timestomp list) on a large image can produce tens
  of thousands of findings, which makes the findings tab and the report large.

## Upstream history (usnjrnl-forensic)

### Changed

- **Normalized onto `forensicnomicon::report` (breaking).** The local 5-level
  `Severity` is now the re-exported `forensicnomicon::report::Severity`, and
  `RuleMatch` gains `to_finding()` — a pattern-rule match becomes a canonical
  `Finding` (dynamic `USN-<RULE>` code, code-derived category, filename/reason/
  timestamp evidence). The typed `Rule`/`RuleMatch`/`RuleSet` API is unchanged.
- **NTFS layer migrated onto `ntfs-forensic`.** Disk-image artifact extraction
  now runs through the sibling `ntfs-forensic` crate (now at
  0.3), which becomes the sole NTFS-layer dependency. NTFS volume parsing,
  `$ATTRIBUTE_LIST` traversal, and named-stream resolution come from a single
  self-owned reader shared across the SecurityRonin forensic tooling.

### Added

- **Named-stream `$UsnJrnl:$J` extraction.** The USN change journal is now read
  directly as the named `$DATA` stream `$UsnJrnl:$J` off the NTFS volume via
  `ntfs_forensic::NtfsFs::read_named_stream(r"\$Extend\$UsnJrnl", "$J")`, instead
  of reaching for the journal through a third-party MFT abstraction.

### Removed

- **Dropped the `mft` crate.** `$MFT` parsing and entry handling that previously
  depended on the external `mft` crate are gone; the functionality is provided by
  `ntfs-forensic` and this crate's own `mft` module.
- **Dropped the `ntfs` crate.** Volume and stream access through the external
  `ntfs` crate has been removed in favour of `ntfs-forensic`. Both legacy crates
  are no longer dependencies.

The full upstream history is in the
[usnjrnl-forensic repository](https://github.com/SecurityRonin/usnjrnl-forensic).
