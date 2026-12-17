# ntfs-mode desktop viewer

The viewer is a desktop front end for the same analysis engine used by the
command-line program. It can inspect a disk image or read extracted NTFS
artifacts, then present findings, records, a timeline and an HTML triage report.
It runs on Windows, macOS and Linux.

This guide describes the current viewer workflow and controls. For output
schemas and command-line options, see the [findings format](FINDINGS_FORMAT.md)
and [CLI reference](CLI.md).

## On this page

- [Quick start](#quick-start)
- [Workspace](#workspace)
- [Evidence inputs](#evidence-inputs)
- [Configure and run an analysis](#configure-and-run-an-analysis)
- [Review results](#review-results)
- [Menus and keyboard shortcuts](#menus-and-keyboard-shortcuts)
- [Display and saved preferences](#display-and-saved-preferences)
- [Data handling and limitations](#data-handling-and-limitations)

## Quick start

1. Choose **File > Open Image or Artifact…** (`Ctrl+O`), use **Browse…** on
   the Configuration tab, or drag files onto the window.
2. For an image, choose **Automatic** or a listed NTFS partition. For
   artifact-only analysis, load `$UsnJrnl:$J` and any other artifacts you need.
3. Choose a results folder and scan profile. Adjust the options if needed.
4. Click **Analyze** (`Ctrl+Enter`). If the HTML report is enabled, complete or
   skip the case-details dialog before the run starts.
5. Review the Findings tab first, then use Records, Timeline and Triage as
   needed.

The viewer opens on the Configuration tab each time. It does not create a
saved case file; loaded evidence and case details must be entered again in a
new session.

## Workspace

The main window has three resizable areas: the evidence pane on the left, the
work area in the centre, and progress on the right.

![Main viewer window before evidence is loaded](screenshots/main_window.png)

### Evidence pane

The pane shows the loaded image or artifacts, the image's detected partitions,
and (after a run) the status of the six primary artifacts reported by the
engine. A partition without a readable `$UsnJrnl:$J` is marked with a warning.
Select a loaded image or artifact and choose **Remove selected** to unload it.
**Clear evidence** removes all loaded inputs after confirmation; it does not
delete results already written to disk.

### Work area

The centre contains five tabs:

1. **Configuration** - evidence, partition, results folder and scan options.
2. **Findings** - findings with their facts and interpretation.
3. **Records** - the exported record set, when enabled for the run.
4. **Timeline** - events and timed findings, when records are available.
5. **Triage** - a preview of the generated HTML report, when enabled.

After a successful run the viewer selects Findings and adds the result counts
to the Findings, Records and Timeline tab labels.

### Progress and status

The right pane shows the current phase, an estimated progress bar and a
timestamped progress log. Some phases are conditional, so progress is an
estimate rather than a fixed measure of work. Use **Copy log** to copy the
visible log or **Clear log** to clear it; clearing the log does not affect a
run or its results. The pane retains at most the latest 5,000 log lines.

The status bar shows the application state, current image or artifact mode,
phase progress, image-hash status and viewer version. The hash-status button
opens the Image Hashes dialog.

## Evidence inputs

### Disk images

Open an E01 (EWF v1), raw or split-raw image (`.001`, `.002`, and so on), or a
bare NTFS volume. The viewer inspects the partition table and probes NTFS
partitions for a readable `$UsnJrnl:$J`; probing can take time on large images.
The partition list uses NTFS indexes and identifies partitions without a
readable journal. Choose **Automatic: first NTFS partition with a readable
journal**, or select a specific NTFS partition. A usable journal is required
for analysis. Only one image can be active; opening another replaces the
current image.

The main artifacts are extracted automatically in image mode. `$I30` streams
are not extracted from the image; provide a raw stream separately if you want
to analyze one. The file picker includes Ex01 extensions, but Ex01 images are
not supported by the engine.

Opening an image starts partition inspection and image hashing in background
workers. Hashing computes MD5, SHA-1 and SHA-256 for the image file as stored.
For an E01, these are hashes of the E01 container, not of a reconstructed disk.

![Image and partition information in the Evidence pane](screenshots/disk_loaded.png)

### Extracted artifacts

Use **File > Open Artifact** to select a specific artifact type, or choose
**Auto-detect and load…** to identify one by its filename or signature. Some
artifacts cannot be reliably distinguished from content alone: `$MFT` and
`$MFTMirr` share a signature, and `$Bitmap` has no identifying header. Use a
recognizable filename or choose the explicit artifact type from the menu;
`$Bitmap` must be loaded explicitly. Loading another file of an already-loaded
type replaces that type's current path.

| Artifact | Use and requirements |
|---|---|
| `$UsnJrnl:$J` | Required for artifact-only analysis. |
| `$MFT` | Enables path reconstruction and MFT analysis; requires `$UsnJrnl:$J` in artifact mode. |
| `$MFTMirr` | Compared with `$MFT` when both are available. |
| `$LogFile` | Supplies log-operation findings and may provide USN ghost records. |
| `$Secure:$SDS` | Adds security-descriptor, owner and ACL context. |
| `$Bitmap` and `$Boot` | Must be supplied together; provide cluster-allocation context. |
| `$I30` | Optional raw directory index-allocation stream; contributes a summary and findings for plausible entries in slack. It still needs `$UsnJrnl:$J` for artifact-only analysis. |

Image and artifact inputs may both appear in the evidence pane. If an image is
loaded, the run uses image mode and ignores the separately loaded artifacts.
Remove the image to run against the loaded artifacts instead.

The file picker opens one path at a time. Drag-and-drop can load several
artifacts at once; if several images are dropped, only the first image is
opened. When artifacts and images are dropped together, the artifacts are
loaded but the image takes precedence for the run.

## Configure and run an analysis

On the Configuration tab, set the NTFS partition (image mode), results folder,
scan profile and output options. The default results folder is
`Documents/ntfs-mode-results`, falling back to a folder of that name under the
home directory if the Documents location is unavailable. You can choose a
different folder with **Browse…**.

### Scan profiles

| Profile | Behavior |
|---|---|
| **Quick** | Parses, rebuilds paths, and correlates artifacts. This is the default. |
| **Deep** | Also carves unallocated space and lists per-entry timestomping indicators. |
| **Custom** | Use the individual options to choose carving and per-entry timestomping. |

The profile controls carving and per-entry timestomping. Other checkboxes,
such as whether to write the report or records file, are independent.

### Options

| Option | Default | Effect |
|---|---:|---|
| **List every timestomp indicator** | Off | Adds per-entry findings for the timestomping and whole-second timestamp indicators. When `$MFT` is read, its summary findings are included even when this option is off. A large MFT can produce many per-entry findings. |
| **Carve unallocated space** | Off | Searches image space for USN and MFT records. This option requires an image. |
| **Carve scope: Free clusters only** | Free | With carving enabled, scans clusters marked free by `$Bitmap`. If a complete usable bitmap is unavailable, the engine falls back to the whole partition. **Whole partition** includes allocated clusters. |
| **Keep implausible `$LogFile` records** | Off | Retains records that would otherwise be set aside, including timestamps outside 2000-2100, an empty filename or an empty reason mask. |
| **Write the HTML triage report** | On | Writes `triage.html` and opens the case-details dialog before the run. |
| **Write the records file** | On | Writes `records.jsonl`, used to populate Records and Timeline. |
| **Re-hash the image after the run** | On | Recomputes image hashes after analysis and compares them with the initial hashes, if those are ready. Reading the image again adds time. |

A normally completed analysis always writes findings in JSON Lines and
readable text formats. Turning off the records option leaves Findings
available but gives Records no rows and Timeline no event records; timed
findings can still appear in the Timeline findings lane. Turning off the
report option skips the case-details dialog.

### Case details and image hashes

When the report is enabled, the viewer asks for case details before starting
analysis. **Evidence number** and **Examiner name** are required to choose
**Run**; email and notes are optional. **Skip** runs without case details, and
**Cancel** prevents the run from starting. These values are included in the
report only and are not saved for the next run.

If image hashing is still in progress, the viewer asks whether to continue
without recording the hashes in the report. When hashes are ready, the report
includes the computed values and labels them as supplied; this does not verify
them against an acquisition record.

![Case-details dialog shown before a report run](screenshots/case_details.png)

### Starting, stopping and errors

Analysis runs in a background worker so the interface can continue to show
progress. **Stop** (`Ctrl+.`) requests cancellation at the next engine phase
boundary; it may take a moment to take effect. A stopped or failed run is not
loaded into the result tabs. An empty run folder is removed; files already
written before a stop or error are left in the results folder.

If analysis is running when you close the viewer, it asks whether to stop the
run and quit. Partition inspection while opening an image cannot be cancelled;
the viewer can ignore an obsolete inspection result, but the worker must finish.

## Review results

Each run gets a new timestamped folder inside the selected results folder.
Image runs use the image name and partition selection (`auto` or a partition
index) in the folder name; artifact-only runs use the computer name. Existing
results are not overwritten; if a generated folder name already exists, the
run reports a collision instead of replacing it.

| File | When it is written | Purpose |
|---|---|---|
| `findings.jsonl` | Every completed run | Machine-readable findings and artifact-read status. |
| `findings.txt` | Every completed run | Readable form of the same findings. |
| `records.jsonl` | When **Write the records file** is on | Records used by the Records and Timeline tabs. |
| `triage.html` | When **Write the HTML triage report** is on | Full, standalone report. |

Use **File > Open Results Folder** to open the most recent run folder.
**File > Save a Copy Of** copies an available findings, records or report file
to another location. These actions copy outputs; they do not move or delete the
run folder.

### Findings

Findings is the primary review view. The banner reports which of the six
primary artifacts were not read; a missing or unread artifact is not a clean
result. `$I30` is an optional additional input and is not part of that
six-artifact status list.

Search matches finding ID, category, title, summary and artifact names. The
category menu narrows the list, and table headers sort the results. Select a
row to see its facts, the engine's interpretation and the limits of that
interpretation. **Export CSV…** exports the findings currently shown after
filtering, including their facts, interpretation and limits.

![Findings table and evidence details](screenshots/findings.png)

### Records

Records shows parsed journal records and, when present, records recovered from
`$LogFile` or carving. Sources are:

- `allocated` - present in the live `$UsnJrnl`.
- `carved` - recovered from unallocated space.
- `ghost` - found in `$LogFile` but absent from the journal.

Times are UTC. Search filters by path or reason; the source menu filters by
record source. Click a column header to sort. **Export CSV…** exports the
filtered rows with the full record fields. Select rows and press `Ctrl+C` to
copy the displayed columns as tab-separated text (up to 50,000 selected rows).
Unreadable or unparseable lines in the records file are counted in the banner
and are not shown.

![Records table](screenshots/records.png)

### Timeline

Timeline plots events by UTC USN-record time. Rows are paths; the overview
histogram summarizes the filtered events across the current time bounds,
grouped by source. If far-off timestamps would compress the main activity, the
initial view focuses on the bulk of events. When available, **Show full span**
includes those far-off timestamps; **Fit bulk** returns to the busier span.
The path limit defaults to the top 40 paths. Increase it or choose **All
paths** to show more.

Filters include path, operation (created, deleted, renamed, data written,
security changed, or other/close-only) and source. The count shows how many
events are visible in the time window and how many paths or overlapping
markers are omitted. A findings lane marks findings that have usable time
facts; click a finding marker to open that finding on the Findings tab.

Source is shown by marker shape as well as color: circle for allocated, square
for carved, diamond for ghost. The mark inside an event identifies common
operations: `+` created, `x` deleted, and `=` renamed. Shaded time ranges lie
outside the live journal's coverage; the journal provides no record for those
periods. Carved or ghost records may still appear there. A leading `?` on a
path row means its parent path could not be fully rebuilt.

| Control | Effect |
|---|---|
| Mouse wheel | Scroll path rows. |
| `Ctrl` + wheel (`Command` on macOS) | Zoom around the pointer. |
| `Shift` + wheel or horizontal wheel | Pan in time. |
| Drag | Pan in time. |
| Click an event | Pin its details; `Esc` unpins. Hover previews details. |
| Click a finding marker | Open that finding on the Findings tab. |
| Left / Right | Pan in time. |
| Up / Down, Page Up / Page Down | Scroll path rows. |
| `+` / `-` | Zoom in or out. |
| `Home` or **Fit** | Fit the current time span. |
| Click the overview | Jump to that time range; double-click to fit the overview's current bounds. |

The pinned event panel includes a **Copy path** button.

![Timeline overview, filters and event rows](screenshots/timeline.png)

### Triage report

The Triage tab previews the beginning of the generated HTML report (up to
6,000 body characters). Use **Open in Browser** for the complete report or
**Open File Location** to open its folder. The report contains case details,
an executive summary, image integrity, findings grouped by corroboration
band, and an evidence appendix. Each report claim corresponds to a finding
shown on the Findings tab.

Confidence is corroboration, not probability: a finding citing three or more
distinct artifacts is High, two is Medium, and one or none is Low. The
summary's read/unread status covers the six primary artifacts; optional
`$I30` findings can also appear in the report.

![Triage report preview](screenshots/triage.png)

## Menus and keyboard shortcuts

| Menu | Actions |
|---|---|
| **File** | Open Image or Artifact; Recent Images; Open Artifact submenu; Save a Copy Of; Open Results Folder; Quit. |
| **Edit** | Find Record; Copy Progress Log; Clear Progress Log. |
| **View** | Show each of the five tabs; Full Screen; Theme. |
| **Tools** | Analyze; Stop; Image Hashes; Open Terminal Here. |
| **Settings** | Preferences. |
| **Help** | Documentation; How to use; Keyboard shortcuts; Check for Updates; Report a Bug; Support the Project (when support destinations are configured); About. |

Recent Images keeps up to five existing image paths and includes **Clear
Recent Images**. The Open Artifact submenu offers auto-detection and explicit
choices for `$MFT`, `$MFTMirr`, `$LogFile`, `$UsnJrnl:$J`, `$Secure:$SDS`,
`$Bitmap`, `$Boot` and `$I30`.

| Shortcut | Action |
|---|---|
| `Ctrl+O` | Open an image or artifact. |
| `Ctrl+Q` | Quit. |
| `Ctrl+F` | Find Record; focuses the Records path/reason filter. |
| `Ctrl+Enter` | Analyze. |
| `Ctrl+.` | Stop the active analysis. |
| `Ctrl+1` through `Ctrl+5` | Show Configuration, Findings, Records, Timeline or Triage. |
| `Ctrl+Shift+L` | Clear the progress log. |
| `Ctrl+,` | Open Preferences. |
| `F11` | Toggle full screen. |
| `Ctrl+C` (Records table) | Copy selected rows. |

The Timeline also has its own pointer and keyboard controls described above.
Choose **Help > Keyboard shortcuts…** for the in-app shortcut list and filter.

**Open Terminal Here** opens a terminal in the most recent results folder; before
a run, it uses the image folder or a loaded artifact's folder. If no evidence
is loaded, it uses the viewer's current working directory.

**Check for Updates…** opens the updates page in the default browser:
[sceneitnow.org/ntfs-mode/updates](https://sceneitnow.org/ntfs-mode/updates).
It does not install updates. **Report a Bug…** opens a
[new GitHub issue](https://github.com/GreyDrew/ntfs-mode/issues/new).

## Display and saved preferences

Choose **View > Theme** to switch between Cream, Light, Forest Green and Dark.
**Settings > Preferences…** controls text size (Normal, Medium, Large or Extra
large), font and high contrast. Font choices include system default, clear
sans-serif, dyslexia-friendly, low-vision, monospace and compact. Fonts are not
bundled; if a preferred font is unavailable, the viewer uses an installed
fallback and reports which one in Preferences.

The viewer remembers display choices, window and pane sizes, the results
folder and recent image paths. It does not remember the loaded evidence list
or case details. `F11` toggles full screen. The About dialog shows the
viewer, engine and runtime versions with the project website and copyright.
Credits lists the authors and the work it builds on, License shows the license
notice, and Copy diagnostics puts the versions on the clipboard for a bug report.

## Data handling and limitations

- The viewer reads the selected image or artifact files and writes run outputs
  to the results folder. It does not edit the evidence files.
- Evidence paths, filenames and other image-derived strings are displayed as
  plain text; they are not treated as markup or format strings.
- Image hashes are hashes of the file as stored. For E01, that is the
  container. Hashing does not compare the values with an acquisition record.
- Partition probing while opening an image cannot be cancelled. Analysis
  cancellation is checked at engine phase boundaries.
- Records are held in memory; large datasets and timelines can require
  substantial RAM.
- `$I30` must be supplied as an extracted raw stream. Automatic extraction
  from images is not implemented, and the standalone reader has not been
  verified against real-image data.
- Ex01 images are not supported.
- Findings and report interpretations are leads for examiner review, not
  conclusions. Confidence indicates corroboration, not probability.

The Help menu opens support and project links only when you choose them.
**Support the Project** opens an in-app dialog; its buttons open configured
destinations in your browser.
Check for Updates opens the project's update page. It is not shown in the Microsoft Store
version, which updates through the Store.
