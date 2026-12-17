# Findings file format

Schema name: `findings/1`. Written by `--findings FILE` (JSON lines) and, as the same content in readable form, by `--findings-text FILE`.

This document was written from the code in `src/findings.rs`. When the two disagree, the code is right; tell us and we will fix the document.

## Shape

One JSON object per line, in this order:

1. one `run` line,
2. zero or more `finding` lines,
3. one `summary` line.

There is no global cap on findings, so a large volume can produce a large file.
Some per-entry categories have a 2,000-finding cap; their summary records the
total and how many entries were listed.

Output is deterministic: the same inputs give the same bytes. Nothing in the file depends on the time of the run, and keys appear in the order shown below.

## The `run` line

| Key | Value |
|---|---|
| `record` | `"run"` |
| `schema` | `"findings/1"` |
| `tool` | Name of the program (`ntfs-mode`) |
| `tool_version` | Version of the program |
| `image` | Image path as given on the command line, or `null` when artifacts were supplied directly |
| `container` | Container type of the image, or `null` |
| `partition` | `{"offset_bytes": N, "size_mb": N}` for the NTFS partition used, or `null` |
| `artefacts` | One entry per artefact, keyed by name: `$MFT`, `$MFTMirr`, `$LogFile`, `$UsnJrnl`, `$Secure`, `$Bitmap` |

Each artefact entry has `read` (true or false). When `read` is false it has `reason`, the reason the artefact was not read. When true it carries counts for that artefact:

| Artefact | Counts |
|---|---|
| `$MFT` | `records` |
| `$MFTMirr` | none |
| `$LogFile` | `record_pages`, `usn_records_recovered` |
| `$UsnJrnl` | `records` |
| `$Secure` | `descriptors` |
| `$Bitmap` | `clusters` |

A consumer must check `read` before treating "no findings" as "nothing found". A missing artefact is not a clean result.

`$I30` is an optional standalone input (`--i30`), not an entry in the `artefacts`
object. Findings from it name `$I30` in their `artefacts` array.

## A `finding` line

| Key | Value |
|---|---|
| `record` | `"finding"` |
| `id` | `F000001`, `F000002`, ... in file order. Stable for identical inputs, not across different runs of different inputs |
| `category` | One of the categories below |
| `artefacts` | The artefacts the finding draws on |
| `title` | One line |
| `summary` | One line |
| `facts` | An object. What was read from the artefacts, with no judgement |
| `interpretation` | `{"statement": "...", "limits": ["...", ...]}` |

`facts` and `interpretation` are kept apart on purpose. Facts are what the image contains. The interpretation is the tool's reading of it, and `limits` says what that reading cannot tell you. There is no severity field: every finding has equal weight.

Times are UTC text in ISO 8601 form, normally with a fractional second, for example `2026-01-02T03:04:05.123456700Z`. A value that is not available is `null`.

## The `summary` line

| Key | Value |
|---|---|
| `record` | `"summary"` |
| `findings` | Total number of findings |
| `by_category` | Count per category, in category order. Categories with no findings are absent |

## Order

Findings are sorted by category (the order of the table below), then by time,
MFT entry, USN, title, and summary. Ids follow that order.

## Categories and their facts

| Category | Artefacts | Fact keys |
|---|---|---|
| `usnjrnl.window` | `$UsnJrnl` | `records`, `first_usn`, `last_usn`, `first_time`, `last_time`, `journal_size_bytes` |
| `usnjrnl.rename_burst` | `$UsnJrnl` | `extension`, `window_start`, `window_end`, `span_seconds`, `files`, `events`, `rule_min_files`, `rule_window_seconds`, `examples` (up to five `{name, path}` objects) |
| `usnjrnl.delete_burst` | `$UsnJrnl` | `window_start`, `window_end`, `span_seconds`, `files`, `events`, `rule_min_files`, `rule_window_seconds`, `examples` (up to five `{name, path}` objects) |
| `usnjrnl.overwrite_burst` | `$UsnJrnl` | `window_start`, `window_end`, `span_seconds`, `files`, `events`, `rule_min_files`, `rule_window_seconds`, `examples` (up to five `{name, path}` objects) |
| `logfile.journal_clearing` | `$LogFile`, `$UsnJrnl` | `logfile_earliest`, `journal_earliest` |
| `logfile.ghost_record` | `$LogFile`, `$UsnJrnl` | `usn`, `time`, `mft_entry`, `mft_sequence`, `parent_entry`, `parent_sequence`, `filename`, `reasons`, `lsn`, and when the journal was parsed `last_parsed_journal_usn`, `journal_size_bytes` |
| `logfile.set_aside` | `$LogFile` | `set_aside`, `by_reason`, `recovered_total` |
| `logfile.replay_summary` | `$LogFile` | `pages`, `records`, `records_skipped`, `file_records_initialized`, `file_records_deallocated`, `index_entries_added`, `index_entries_removed`, `index_ops_undecoded`, `transactions_committed`, `listed` |
| `logfile.index_entry_removed` | `$LogFile` | `mft_entry`, `sequence`, `parent_entry`, `parent_sequence`, `name`, `created`, `modified`, `mft_modified`, `accessed`, `real_size`, `lsn`, `transaction`, `index` (`root` or `allocation`) |
| `mft.entry_reuse` | `$MFT`, `$UsnJrnl` | `mft_entry`, `old_sequence`, `old_filename`, `new_sequence`, `new_filename`, `reuse_observed_at` |
| `mft.timestamp_conflict` | `$MFT`, `$UsnJrnl` | `mft_entry`, `filename`, `si_created`, `usn_file_create` |
| `mft.timestomp_summary` | `$MFT` | `entries_matching`, `examples` (up to five `{mft_entry, filename, si_created, si_modified, fn_created}` objects), `each_entry_listed` |
| `mft.timestomp_indicator` | `$MFT` | `mft_entry`, `filename`, `path`, `si_created`, `si_modified`, `fn_created` |
| `mft.timestomp_precision_summary` | `$MFT` | `entries_matching`, `entries_with_fn_fraction`, `examples` (up to five `{mft_entry, filename, si_created, si_modified, fn_created}` objects), `each_entry_listed` |
| `mft.timestomp_precision` | `$MFT` | `mft_entry`, `mft_sequence`, `filename`, `path`, `in_use`, `is_directory`, `si_created`, `si_modified`, `fn_created`, `fn_created_has_fraction` |
| `mft.i30_slack_summary` | `$I30` | `pages`, `live_entries`, `slack_entries`, `listed` |
| `mft.i30_slack` | `$I30` | `mft_entry`, `sequence`, `parent_entry`, `parent_sequence`, `name`, `created`, `modified`, `mft_modified`, `accessed`, `real_size`, `stream_offset` |
| `mftmirr.consistency` | `$MFTMirr`, `$MFT` | `consistent`, and when not consistent `differing_entries` |
| `secure.unusual_owner` | `$Secure`, `$MFT` | `mft_entry`, `mft_sequence`, `filename`, `path`, `in_use`, `is_directory`, `security_id`, `owner`, `dacl` |
| `secure.malformed_header` | `$Secure` | `descriptors`, `malformed_headers`, `duplicate_ids`, `unresolved_ids_in_mft` |
| `bitmap.deleted_file` | `$MFT`, `$Bitmap`, `$Secure` | `mft_entry`, `mft_sequence`, `filename`, `path`, `is_directory`, `size`, `security_id`, `owner`, `data_status` |
| `carve.result` | `$Bitmap`, `$UsnJrnl`, `$MFT` | `scope`, `free_ranges`, `megabytes_read`, `partition_mb`, `usn_carved`, `mft_carved`, `duplicates_removed` |
| `carve.usn_record` | `$UsnJrnl` | `offset_in_scan`, `usn`, `time`, `mft_entry`, `mft_sequence`, `parent_entry`, `filename`, `reasons` |
| `carve.mft_entry` | `$MFT` | `offset_in_scan`, `mft_entry`, `mft_sequence`, `filename`, `parent_entry`, `is_directory` |

Notes:

- `mft.timestomp_summary` is always written when `$MFT` was read, even when the count is 0. `mft.timestomp_indicator` (one finding per entry) is written only with `--detect-timestomping`. On a large volume the second can run to very many.
- `mft.timestomp_precision_summary` is also always written when `$MFT` was read. It counts entries whose `$STANDARD_INFORMATION` created and modified times both fall on whole seconds, and includes up to five examples. `mft.timestomp_precision` lists every matching entry only with `--detect-timestomping`.
- Burst findings use a 60-second window: at least 100 distinct files renamed to the same extension, 200 deleted files, or 500 files with data overwritten. Overlapping or nearby windows are merged. Each burst includes up to five example names and paths; these patterns are not proof of intent.
- `logfile.index_entry_removed` and `mft.i30_slack` are each capped at 2,000 findings. Their corresponding summary's `listed` value is the number emitted; `index_entries_removed` and `slack_entries` retain the total counts.
- `$I30` findings are produced only when a raw `$I30` stream is supplied with `--i30`. Live entries are counted in the summary; per-entry findings are for plausible entries found in slack. The run line does not record `$I30` status.
- `bitmap.deleted_file` `data_status` is one of `all-clusters-free`, `clusters-partly-allocated`, `all-clusters-allocated`, `resident-in-record`, `no-data`, `unknown`, `not-assessed`. It says whether the clusters the file used are still unallocated. It does not mean the content is intact, and it does not recover anything.
- `mftmirr.consistency` is reported whether or not the mirror matches, whenever both `$MFT` and `$MFTMirr` were read, so that the file records what was checked.

## When each category appears

| Category | Written when |
|---|---|
| `usnjrnl.window` | The journal holds at least one record. |
| `usnjrnl.rename_burst`, `usnjrnl.delete_burst`, `usnjrnl.overwrite_burst` | A journal event pattern reaches its fixed distinct-file threshold within 60 seconds. |
| `logfile.journal_clearing` | Correlation finds `$LogFile` records older than the oldest journal entry. |
| `logfile.ghost_record` | One per `$LogFile` record that is not in the journal. |
| `logfile.set_aside` | At least one `$LogFile` record was set aside as implausible. Not written otherwise. |
| `logfile.replay_summary` | `$LogFile` was read successfully and a findings output was requested. |
| `logfile.index_entry_removed` | One per decoded index-entry removal in `$LogFile`, up to 2,000. |
| `mft.entry_reuse` | One per reuse found, when correlation runs (a `$LogFile` record or an `$MFT` is available). |
| `mft.timestamp_conflict` | One per conflict found, when correlation runs. |
| `mft.timestomp_summary` | `$MFT` was read. Always, even for a count of 0. |
| `mft.timestomp_indicator` | `$MFT` was read and `--detect-timestomping` was given. |
| `mft.timestomp_precision_summary` | `$MFT` was read. Always, even for a count of 0. |
| `mft.timestomp_precision` | `$MFT` was read and `--detect-timestomping` was given. |
| `mft.i30_slack_summary` | `$I30` was read successfully from `--i30` and a findings output was requested. |
| `mft.i30_slack` | One per plausible entry found in `$I30` slack, up to 2,000. |
| `mftmirr.consistency` | Both `$MFT` and `$MFTMirr` were read. Always, matching or not. |
| `secure.unusual_owner` | The `$MFT` join ran (`$MFT` read, with `$Secure` or `$Bitmap` supplied) and found matching entries. |
| `secure.malformed_header` | `$Secure` was read and a malformed header, duplicate id or unresolved id was found. |
| `bitmap.deleted_file` | The `$MFT` join ran and found deleted files. |
| `carve.result` | `--carve-unallocated` was given. |
| `carve.usn_record`, `carve.mft_entry` | One per carved record, when carving ran. |

With `--image`, `$Secure` and `$Bitmap` are extracted automatically; with extracted files you supply them yourself.

## The triage report

Each claim in the HTML triage report is one finding, and its anchor is the finding id (`#F000001`), so the report and this file can be read side by side.

## What the file does not contain

Case details (evidence number, examiner, email, notes) and image hashes belong to the triage report only. This file carries no wall-clock time, no severity and no confidence score.

## Example

An illustrative file, produced by the findings code from made-up input: one image, one finding and a summary. Real files have many more findings.

```
{"record":"run","schema":"findings/1","tool":"ntfs-mode","tool_version":"0.1.0","image":"evidence.E01","container":"E01","partition":{"offset_bytes":1048576,"size_mb":238418},"artefacts":{"$MFT":{"read":true,"records":100},"$MFTMirr":{"read":true},"$LogFile":{"read":false,"reason":"not supplied"},"$UsnJrnl":{"read":true,"records":50},"$Secure":{"read":false,"reason":"not supplied"},"$Bitmap":{"read":false,"reason":"not supplied"}}}
{"record":"finding","id":"F000001","category":"mftmirr.consistency","artefacts":["$MFTMirr","$MFT"],"title":"$MFTMirr matches $MFT","summary":"The mirror copy agrees with the first entries of $MFT.","facts":{"consistent":true},"interpretation":{"statement":"No sign of damage or edits to the first $MFT records.","limits":["Covers only the entries the mirror holds."]}}
{"record":"summary","findings":1,"by_category":{"mftmirr.consistency":1}}
```

## Changing the format

Within `findings/1` the following may be added: new categories, new fact keys, new artefact counts. A consumer should ignore keys it does not know.

A rename, a removal, a changed meaning or a changed type of an existing key gets a new schema name (`findings/2`).
