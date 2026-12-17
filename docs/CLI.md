# ntfs-mode: command-line reference

Command-line analysis of NTFS artifacts: `$UsnJrnl:$J`, `$MFT`, `$MFTMirr`, `$LogFile`, `$Secure:$SDS` and `$Bitmap`, from a disk image or from files you extracted yourself. A raw `$I30` stream can be supplied separately as optional input.

```
ntfs-mode --image IMAGE [OPTIONS]
ntfs-mode --journal J [--mft MFT] [--mftmirr MIRR] [--logfile LOG] [OPTIONS]
```

Every flag below is checked against the program by a test, so this page cannot name a flag that does not exist or leave out a visible one.

## Input

Use `--image` or supply the main extracted artifacts directly, not both. The optional `--i30` stream can be supplied in either mode.

| Flag | Short | Description |
|---|---|---|
| `--image IMAGE` | `-i` | A disk image: E01 (EWF v1), raw, or split raw (`.001`, `.002`, ...). Also a bare NTFS volume. The NTFS partition is found and the main artifacts are extracted from it. Cannot be combined with `--journal`, `--mft`, `--mftmirr`, `--logfile`, `--sds`, `--bitmap` or `--boot`. |
| `--partition N` | | Use the Nth NTFS partition, counting from 0 in partition-table order. Needs `--image`. Without it the tool tries the NTFS partitions in order, skips any with no readable `$UsnJrnl:$J`, and reports each one it skipped and why, then which one it used. With `--partition` there is no fallback: if that partition has no usable journal, the run fails. |
| `--list-partitions` | | Print the NTFS partitions found, say whether each has a readable `$UsnJrnl:$J`, and say which one automatic selection would pick. Then exit without analysing. Needs `--image`. |
| `--journal FILE` | `-j` | A raw `$UsnJrnl:$J` stream. Required unless `--image` is given. |
| `--mft FILE` | `-m` | A raw `$MFT`. Enables full path reconstruction and MFT-dependent analysis; use with `$Secure:$SDS` for owner and ACL context. |
| `--mftmirr FILE` | | A raw `$MFTMirr`. Checks it against `$MFT`; needs `--mft`. |
| `--logfile FILE` | | A raw `$LogFile`. Replays readable log operations, reports removed directory-index entries, and can recover USN records the journal no longer holds ("ghost records"). |
| `--sds FILE` | | A raw `$Secure:$SDS` stream. Adds owner and ACL context. |
| `--bitmap FILE` | | A raw `$Bitmap`. Shows whether a deleted file's old clusters are still free. Needs `--boot`. |
| `--boot FILE` | | A raw `$Boot`. Its first sector gives the cluster size and count that `--bitmap` needs. Needs `--bitmap`. |
| `--i30 FILE` | | A raw NTFS directory `$I30` index allocation stream. With `--findings`, `--findings-text` or `--report`, adds a summary of live and slack entries and up to 2,000 per-entry findings for plausible entries found in slack. Slack remnants do not establish when or why an entry was removed. |

With `--image`, `$Secure:$SDS` and `$Bitmap` are extracted automatically. A failure to extract either one is reported and does not stop the run. `$I30` is not extracted automatically; supply its raw stream with `--i30`.

## Analysis

| Flag | Short | Description |
|---|---|---|
| `--detect-timestomping` | | Compare `$STANDARD_INFORMATION` times with `$FILE_NAME` times. Alias `--timestomp`. Requires `$MFT` (`--mft` or `--image`). Whenever findings are requested with `$MFT`, the output includes `mft.timestomp_summary` (count and up to five examples) and `mft.timestomp_precision_summary` (entries whose `$STANDARD_INFORMATION` created and modified times are both whole seconds, with up to five examples). With this flag, each matching entry is also listed as `mft.timestomp_indicator` and `mft.timestomp_precision`; either can produce many findings on a large volume. |
| `--carve-unallocated` | | Carve USN and MFT records from unallocated space. Alias `--carve`. Needs `--image`. |
| `--carve-scope free\|all` | | What carving scans. `free` (default) scans only clusters `$Bitmap` marks free, and falls back to the whole partition when no complete bitmap was read. `all` scans the whole partition, allocated clusters included. |
| `--include-implausible` | | Keep `$LogFile` records that would otherwise be set aside as implausible, including records with timestamps outside 2000-2100, an empty file name, or an empty reason mask. |
| `--quick-scan` | | Preset that writes an HTML triage report, named after the image, unless `--report` is given. Alias `--quick`. Needs `--image`. |
| `--deep-scan` | | Everything `--quick-scan` does, plus `--carve-unallocated` and `--detect-timestomping`. Alias `--deep`. Needs `--image`. Cannot be combined with `--quick-scan`. |

## Output

At least one output is needed when `--quiet` is used. Without any output flag the tool prints its summary and a reminder, then exits normally.

| Flag | Description |
|---|---|
| `--csv FILE` | One row per record, comma-separated. |
| `--jsonl FILE` | One JSON object per line. Each record has a `source`: `allocated`, `carved` or `ghost`. |
| `--sqlite FILE` | A SQLite database. |
| `--tln FILE` | A five-field pipe-delimited timeline. |
| `--xml FILE` | XML. |
| `--tree FILE` | Resolved paths as a directory tree. |
| `--report FILE` | A self-contained HTML triage report built from the findings: case details, a summary, image integrity, claims grouped by confidence, and an evidence appendix. See [The triage report](#the-triage-report). |
| `--findings FILE` | Findings as JSON lines: a run header, one line per finding, then a summary. Each finding keeps the facts read from the image apart from the tool's reading of them. No wall-clock times, so two runs on the same image give identical files. See the [README](../README.md) and [findings format](FINDINGS_FORMAT.md). |
| `--findings-text FILE` | The same findings as readable text. |
| `--output-dir DIR` | Keep the artifacts extracted from the image in DIR instead of a temporary folder. Needs `--image`. |

A hidden `--body FILE` writes a body file, and a hidden `--dump-scan FILE` writes one JSON line per security descriptor and per MFT record for diagnostics. Neither is part of the supported surface.

## The triage report

`--report FILE` writes one HTML file with five parts: case details, an executive summary, image integrity, the claims, and an evidence appendix. Each claim is one finding, so the report and the findings file always agree. Everything that comes from an image is escaped.

Confidence is **corroboration, not probability**. A claim citing three or more distinct artefacts is HIGH, two is MEDIUM, and one or none is LOW. It says how many sources the claim draws on, not how likely it is to be right. Claims are grouped by band and each says which artefacts it rests on. The summary's read/unread status covers the six primary artefacts; optional `$I30` findings can also appear in the report but are not part of that six-artefact status map.

The report is not byte-identical between runs, because it records the time it was generated. The findings file is.

Case details and image hashes are optional. They need `--report`.

| Flag | Description |
|---|---|
| `--case-evidence TEXT` | Evidence number. |
| `--case-examiner TEXT` | Examiner name. |
| `--case-email TEXT` | Examiner email. |
| `--case-notes TEXT` | Notes. |
| `--hash-md5 HEX`, `--hash-sha1 HEX`, `--hash-sha256 HEX` | Hashes of the image file, as you supply them. The report shows them and says they were supplied. ntfs-mode does not compute or verify them. |

The command line never prompts for these. A prompt would stop scripts and automated runs; the viewer asks for them in a dialog and passes them with these flags.

## Control

| Flag | Short | Description |
|---|---|---|
| `--quiet` | `-q` | Suppress progress and summary messages. Analysis needs at least one output option; `--list-partitions` is exempt. |
| `--json-status` | | Emit phase-by-phase progress as JSON lines, without timestamps. |
| `--timing` | | Print how long each phase took. |
| `--help` | `-h` | Print help. |
| `--version` | `-V` | Print the version. `--version` also adds the license, project address and upstream credit. |

## Examples

Analyse an image, carve free space, and write a triage report and findings:

```
ntfs-mode --image evidence.E01 --carve-unallocated --report triage.html --findings findings.jsonl
```

List the NTFS partitions without analysing:

```
ntfs-mode --image evidence.E01 --list-partitions
```

Use a specific partition:

```
ntfs-mode --image evidence.E01 --partition 1 --quick-scan
```

Analyse artifacts you extracted yourself, including security descriptors and cluster status:

```
ntfs-mode -j '$UsnJrnl_$J' -m '$MFT' --mftmirr '$MFTMirr' --logfile '$LogFile' --sds '$Secure_$SDS' --bitmap '$Bitmap' --boot '$Boot' --csv out.csv --findings findings.jsonl
```

## Progress events (`--json-status`)

With `--json-status` the tool writes one JSON object per line to stderr when a phase starts and when it finishes. The lines carry no timestamps, so the stream is the same on every run; durations are only given by `--timing`.

```
{"phase":"parse_usn","state":"start"}
{"phase":"parse_usn","state":"done","records":123456}
```

Phases, in the order they run. A phase that has nothing to work on does not run, so a consumer must not expect all of them.

| Phase | Runs when | Extra keys on `done` |
|---|---|---|
| `extract` | always | `partition_offset` |
| `parse_usn` | always | `records` |
| `parse_mft` | an `$MFT` is available | `entries` |
| `mft_join` | an `$MFT` is available and `$Secure`, `$Bitmap` or the scan dump is in use | none |
| `mftmirr` | `$MFT` and `$MFTMirr` are available | none |
| `logfile` | a `$LogFile` is available | `usn_records`, `implausible_set_aside` |
| `carve` | `--carve-unallocated` | `usn_records`, `mft_entries` |
| `rewind` | always | `resolved`, `unknown` |
| `correlate` | `$LogFile` records were recovered or an `$MFT` is available | `ghost_records` |
| `output` | always | none |

If the run fails while a phase is open, that phase has a `start` line followed by a `failed` line instead of `done`, and the process exits with a non-zero code (see below).

## Exit codes

| Code | Meaning |
|---|---|
| 0 | The run finished. |
| 1 | The run failed: an unreadable image, a parse failure, or a combination of flags the tool rejected after starting. |
| 2 | The arguments were not valid. |
