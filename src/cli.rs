// Modified by Midg.Inc Forensics (ntfs-mode), 2026. Originally part of
// usnjrnl-forensic, Copyright 2024 Security Ronin, licensed under the Apache
// License 2.0. See NOTICE for the list of changes.
//
//! The command-line interface, kept in the library so that other programs (the
//! desktop viewer's bridge) can run exactly what the `ntfs-mode` binary runs,
//! in the same process, with progress events and a cancel flag
//! ([`run_with_hooks`]). `src/main.rs` is a thin shell over [`run_from_env`].
use std::cell::RefCell;
use std::collections::{BTreeMap, HashSet};
use std::io::{BufWriter, Write};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use clap::Parser;

use crate::bitmap::ClusterBitmap;
use crate::findings as fnd;
use crate::secure::SecurityIndex;
use crate::usn;
use ntfs_core::mft::MftData;
use ntfs_core::rewind::{RecordSource, RewindEngine};

thread_local! {
    /// Set by `--quiet`; silences progress text for this thread's current run.
    /// Errors still surface through `anyhow`. Thread-local so parallel runs
    /// (the desktop bridge) never silence each other.
    static QUIET: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

struct JoinMftOptions<'a> {
    record_size: usize,
    sds: Option<&'a SecurityIndex>,
    bitmap: Option<&'a ClusterBitmap>,
    mft_data: Option<&'a MftData>,
    collect: bool,
    dump: Option<&'a std::path::Path>,
}

/// Sets `--quiet` for this thread and restores the previous value when dropped,
/// so a quiet run cannot leave the thread silenced afterwards.
struct QuietGuard(bool);

impl QuietGuard {
    fn set(quiet: bool) -> Self {
        QuietGuard(QUIET.with(|q| q.replace(quiet)))
    }
}

impl Drop for QuietGuard {
    fn drop(&mut self) {
        QUIET.with(|q| q.set(self.0));
    }
}

/// Output options named in the `--quiet` error and the "no output" hint.
const OUTPUT_FLAGS: &str =
    "--csv, --jsonl, --sqlite, --tln, --xml, --tree, --report, --findings, --findings-text";

/// Callbacks and a cancel flag for running the CLI inside another program.
///
/// Installed for the calling thread only, for the duration of one
/// [`run_with_hooks`] call, so runs on different threads (and the unit tests,
/// which run in parallel) never see each other's hooks.
pub struct Hooks {
    /// Called with one JSON object per phase start and finish (`"state"` is
    /// `start`, `done`, or `failed` when the run errors inside a phase) — the same
    /// lines `--json-status` prints. When both hooks and `--json-status` are set,
    /// each line goes to both the host and stderr.
    pub on_event: Box<dyn Fn(&serde_json::Value)>,
    /// Called with each text line the CLI would print: progress, the reason
    /// statistics, `--timing` and `--list-partitions` output. `--quiet` does not
    /// silence it; the host decides what to show.
    pub on_log: Box<dyn Fn(&str)>,
    /// Set to `true` to stop the run at the next phase boundary.
    pub cancel: Arc<AtomicBool>,
}

/// Returned (inside an `anyhow::Error`) when a run was stopped through
/// [`Hooks::cancel`]. Nothing is written for the phase that was about to start,
/// and the output files are only written at the end, so a stopped run leaves
/// no results.
#[derive(Debug)]
pub struct Cancelled;

impl std::fmt::Display for Cancelled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("analysis cancelled")
    }
}

impl std::error::Error for Cancelled {}

thread_local! {
    static HOOKS: RefCell<Option<Rc<Hooks>>> = const { RefCell::new(None) };
}

fn current_hooks() -> Option<Rc<Hooks>> {
    HOOKS.with(|h| h.borrow().clone())
}

/// Removes the installed hooks when dropped, also on an early return or a panic.
struct HooksGuard;

impl HooksGuard {
    fn install(hooks: Hooks) -> Result<Self> {
        HOOKS.with(|slot| {
            let mut slot = slot.borrow_mut();
            if slot.is_some() {
                bail!("an analysis is already running on this thread");
            }
            *slot = Some(Rc::new(hooks));
            Ok(HooksGuard)
        })
    }
}

impl Drop for HooksGuard {
    fn drop(&mut self) {
        HOOKS.with(|slot| *slot.borrow_mut() = None);
    }
}

/// `Err(Cancelled)` when hooks are installed and their cancel flag is set.
fn check_cancel() -> Result<()> {
    if let Some(h) = current_hooks() {
        if h.cancel.load(Ordering::Relaxed) {
            return Err(Cancelled.into());
        }
    }
    Ok(())
}

/// Progress text: to the hooks when installed, otherwise to stderr unless `--quiet`.
fn emit_log(args: std::fmt::Arguments<'_>) {
    if let Some(h) = current_hooks() {
        (h.on_log)(&args.to_string());
    } else if !QUIET.with(std::cell::Cell::get) {
        eprintln!("{args}");
    }
}

/// Output the user asked for (`--timing`): to the hooks when installed, otherwise
/// to stderr even under `--quiet`.
fn emit_requested(text: &str) {
    if let Some(h) = current_hooks() {
        (h.on_log)(text);
    } else {
        eprintln!("{text}");
    }
}

/// A result printed on stdout (`--list-partitions`): to the hooks when installed.
#[cfg(feature = "image")]
fn emit_out(args: std::fmt::Arguments<'_>) {
    if let Some(h) = current_hooks() {
        (h.on_log)(&args.to_string());
    } else {
        println!("{args}");
    }
}

/// A phase line: to the hooks when installed, and to stderr with `--json-status`.
fn emit_phase(line: &serde_json::Value, json_status: bool) {
    if let Some(h) = current_hooks() {
        (h.on_event)(line);
    }
    if json_status {
        eprintln!("{line}");
    }
}

/// Progress/status text, silenced by `--quiet`.
macro_rules! say {
    ($($arg:tt)*) => {
        emit_log(format_args!($($arg)*))
    };
}

/// A result on stdout, redirected to the hooks when installed.
#[cfg(feature = "image")]
macro_rules! out {
    ($($arg:tt)*) => {
        emit_out(format_args!($($arg)*))
    };
}

/// Which part of the volume `--carve-unallocated` scans.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
enum CarveScope {
    /// Only clusters marked free in `$Bitmap` (the whole partition if no usable bitmap)
    Free,
    /// The whole partition, allocated clusters included (the earlier behaviour)
    All,
}
#[derive(Parser)]
#[command(
    name = "ntfs-mode",
    about = "NTFS forensic triage: $UsnJrnl, $MFT, $LogFile, $Secure and $Bitmap analysis with path reconstruction and findings",
    long_about = "Parses $UsnJrnl:$J with optional $MFT correlation to reconstruct full file paths.\n\
                  Implements the CyberCX 'Rewind' algorithm for complete path resolution even when\n\
                  MFT entries have been reallocated. Supports V2/V3/V4 records, timestomping\n\
                  detection, $MFTMirr integrity checks, and $LogFile gap analysis. Also reads $Secure and\n\
                  $Bitmap, and can write findings (--findings) and an HTML triage report.\n\n\
                  Can directly open E01 (EWF v1) and raw (dd, including split .001/.002) disk images with\n\
                  --image (requires 'image' feature; Ex01 is not tested). On disks with several NTFS partitions the one\n\
                  holding $UsnJrnl is chosen automatically; use --list-partitions to inspect the disk\n\
                  and --partition to force a choice.",
    version,
    long_version = concat!(
        env!("CARGO_PKG_VERSION"),
        "\nMidg.Inc Forensics, Apache-2.0",
        "\nhttps://github.com/GreyDrew/ntfs-mode"
    ),
    author = "Author : Theophelus Chirambiwa, Midg.Inc Forensics",
    help_template = "{name} {version}\n{author-with-newline}{about-with-newline}\n{usage-heading}\n{usage}\n\n{all-args}{after-help}",
    after_help = "Project: https://github.com/GreyDrew/ntfs-mode\nLicense: Apache-2.0"
)]
struct Cli {
    /// Path to raw $UsnJrnl:$J file (not needed when using --image)
    #[arg(short = 'j', long, required_unless_present = "image")]
    journal: Option<PathBuf>,

    /// Path to raw $MFT file (enables full path resolution and rewind)
    #[arg(short = 'm', long)]
    mft: Option<PathBuf>,

    /// Path to $MFTMirr file (enables integrity check)
    #[arg(long)]
    mftmirr: Option<PathBuf>,

    /// Path to $LogFile (enables gap detection)
    #[arg(long)]
    logfile: Option<PathBuf>,

    /// Path to E01 or raw disk image (extracts all NTFS artifacts automatically)
    #[arg(short = 'i', long, conflicts_with_all = ["journal", "mft", "mftmirr", "logfile"])]
    image: Option<PathBuf>,

    /// NTFS partition to extract from, 0-based among NTFS partitions only (requires --image).
    /// Default: try each NTFS partition in table order and use the first with a readable
    /// $UsnJrnl:$J. See --list-partitions for the numbering.
    #[arg(long, requires = "image")]
    partition: Option<usize>,

    /// List the partitions in --image, show which are NTFS and whether each holds a readable
    /// $UsnJrnl:$J, then exit. Probing reads each journal, so large volumes take a moment.
    #[arg(long, requires = "image")]
    list_partitions: bool,

    /// Directory to save extracted artifacts when using --image (default: temp dir)
    #[arg(long)]
    output_dir: Option<PathBuf>,

    /// Output CSV file
    #[arg(long)]
    csv: Option<PathBuf>,

    /// Output JSON Lines file
    #[arg(long)]
    jsonl: Option<PathBuf>,

    /// Output SQLite database
    #[arg(long)]
    sqlite: Option<PathBuf>,

    /// Output Sleuthkit body file (pipe-delimited, for mactime/log2timeline).
    /// Power-user format: still accepted, hidden from --help.
    #[arg(long, hide = true)]
    body: Option<PathBuf>,

    /// Output TLN (5-field pipe-delimited timeline) file
    #[arg(long)]
    tln: Option<PathBuf>,

    /// Output XML file
    #[arg(long)]
    xml: Option<PathBuf>,

    /// Output HTML triage report
    #[arg(long)]
    report: Option<PathBuf>,

    /// Evidence number to show in the triage report
    #[arg(long, value_name = "TEXT")]
    case_evidence: Option<String>,

    /// Examiner name to show in the triage report
    #[arg(long, value_name = "TEXT")]
    case_examiner: Option<String>,

    /// Examiner email to show in the triage report
    #[arg(long, value_name = "TEXT")]
    case_email: Option<String>,

    /// Notes to show in the triage report
    #[arg(long, value_name = "TEXT")]
    case_notes: Option<String>,

    /// MD5 of the image file, as supplied; shown in the report, not computed or verified
    #[arg(long, value_name = "HEX")]
    hash_md5: Option<String>,

    /// SHA-1 of the image file, as supplied; shown in the report, not computed or verified
    #[arg(long, value_name = "HEX")]
    hash_sha1: Option<String>,

    /// SHA-256 of the image file, as supplied; shown in the report, not computed or verified
    #[arg(long, value_name = "HEX")]
    hash_sha256: Option<String>,

    /// Output resolved paths as a plain-text directory tree
    #[arg(long)]
    tree: Option<PathBuf>,

    /// Detect timestomping (requires --mft or --image)
    #[arg(long, visible_alias = "timestomp")]
    detect_timestomping: bool,

    /// Path to a raw `$INDEX_ALLOCATION:$I30` stream: adds directory index entries
    /// found in slack space to the findings (needs --findings, --findings-text or --report)
    #[arg(long)]
    i30: Option<PathBuf>,

    /// Carve USN records and MFT entries from unallocated space (requires --image)
    #[arg(long, visible_alias = "carve")]
    carve_unallocated: bool,

    /// Part of the volume to carve: free clusters (default) or the whole partition
    #[arg(long, value_enum, default_value_t = CarveScope::Free)]
    carve_scope: CarveScope,

    /// Path to a raw $Secure:$SDS stream (adds owner and ACL context; not with --image)
    #[arg(long)]
    sds: Option<PathBuf>,

    /// Path to a raw $Bitmap stream (needs --boot; not with --image)
    #[arg(long)]
    bitmap: Option<PathBuf>,

    /// Path to a raw $Boot file; its first sector gives the volume geometry (needs --bitmap; not with --image)
    #[arg(long)]
    boot: Option<PathBuf>,

    /// Diagnostic: write one JSON line per security id and per MFT record to FILE
    #[arg(long, hide = true)]
    dump_scan: Option<PathBuf>,

    /// Write a findings file (JSON lines) that combines what all six artefacts show
    #[arg(long, value_name = "FILE")]
    findings: Option<PathBuf>,

    /// Write the same findings as readable text
    #[arg(long, value_name = "FILE")]
    findings_text: Option<PathBuf>,

    /// Preset: write an HTML triage report (default name <image>.triage.html unless --report is given)
    #[arg(
        long,
        visible_alias = "quick",
        requires = "image",
        conflicts_with = "deep_scan"
    )]
    quick_scan: bool,

    /// Preset: --quick-scan plus --carve-unallocated and --detect-timestomping
    #[arg(long, visible_alias = "deep", requires = "image")]
    deep_scan: bool,

    /// Suppress progress text on stderr (errors still print); needs an output option
    #[arg(short = 'q', long)]
    quiet: bool,

    /// Emit one JSON object per phase start/finish on stderr (machine-readable progress)
    #[arg(long)]
    json_status: bool,

    /// Print how long each phase took
    #[arg(long)]
    timing: bool,

    /// Keep implausible $LogFile records (timestamp outside 2000-2100, empty file
    /// name or empty reason mask) instead of setting them aside before correlation
    #[arg(long)]
    include_implausible: bool,
}

/// Expand `--quick-scan` / `--deep-scan` into the flags they stand for.
fn apply_presets(cli: &mut Cli) {
    if !(cli.quick_scan || cli.deep_scan) {
        return;
    }
    if cli.report.is_none() {
        let name = cli
            .image
            .as_ref()
            .and_then(|p| p.file_name())
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "image".to_string());
        cli.report = Some(PathBuf::from(format!("{name}.triage.html")));
    }
    if cli.deep_scan {
        cli.carve_unallocated = true;
        cli.detect_timestomping = true;
    }
}

/// `--case-*` and `--hash-*` only mean something in the triage report.
///
/// Checked after `apply_presets`, because `--quick-scan` / `--deep-scan` supply the
/// report themselves and clap's own `requires` cannot see that.
fn check_report_options(cli: &Cli) -> Result<()> {
    let uses_report_options = cli.case_evidence.is_some()
        || cli.case_examiner.is_some()
        || cli.case_email.is_some()
        || cli.case_notes.is_some()
        || cli.hash_md5.is_some()
        || cli.hash_sha1.is_some()
        || cli.hash_sha256.is_some();
    if uses_report_options && cli.report.is_none() {
        bail!("--case-* and --hash-* options need --report (or --quick-scan / --deep-scan)");
    }
    Ok(())
}

/// True when at least one output file was requested.
fn has_output(cli: &Cli) -> bool {
    cli.csv.is_some()
        || cli.jsonl.is_some()
        || cli.sqlite.is_some()
        || cli.body.is_some()
        || cli.tln.is_some()
        || cli.xml.is_some()
        || cli.tree.is_some()
        || cli.report.is_some()
        || cli.findings.is_some()
        || cli.findings_text.is_some()
        || cli.dump_scan.is_some()
}

/// Phase bookkeeping for `--timing` and `--json-status`.
///
/// `--json-status` lines carry no timestamps so the stream is deterministic;
/// durations only appear in the `--timing` summary.
struct Phases {
    timing: bool,
    json: bool,
    current: Option<(&'static str, Instant)>,
    done: Vec<(&'static str, Duration)>,
}

impl Phases {
    fn new(timing: bool, json: bool) -> Self {
        Self {
            timing,
            json,
            current: None,
            done: Vec::new(),
        }
    }

    /// Open a phase. Fails with [`Cancelled`] when the hooks' cancel flag is set.
    fn begin(&mut self, name: &'static str) -> Result<()> {
        self.end(serde_json::json!({}));
        check_cancel()?;
        emit_phase(
            &serde_json::json!({"phase": name, "state": "start"}),
            self.json,
        );
        self.current = Some((name, Instant::now()));
        Ok(())
    }

    /// Close the open phase (no-op when none is open), merging `detail` into its JSON line.
    fn end(&mut self, detail: serde_json::Value) {
        let Some((name, started)) = self.current.take() else {
            return;
        };
        self.done.push((name, started.elapsed()));
        let mut line = serde_json::json!({"phase": name, "state": "done"});
        if let (Some(obj), Some(extra)) = (line.as_object_mut(), detail.as_object()) {
            for (k, v) in extra {
                obj.insert(k.clone(), v.clone());
            }
        }
        emit_phase(&line, self.json);
    }

    fn print_timings(&self) {
        if !self.timing {
            return;
        }
        emit_requested("[*] Phase timings:");
        let mut total = Duration::ZERO;
        for (name, d) in &self.done {
            total += *d;
            emit_requested(&format!("    {:<12} {:>9.3} s", name, d.as_secs_f64()));
        }
        emit_requested(&format!(
            "    {:<12} {:>9.3} s",
            "total",
            total.as_secs_f64()
        ));
    }
}

impl Drop for Phases {
    /// A phase still open when the run ends was cut short by an error; say so,
    /// so a host never sees a `start` with no matching finish.
    fn drop(&mut self) {
        if let Some((name, _)) = self.current.take() {
            emit_phase(
                &serde_json::json!({"phase": name, "state": "failed"}),
                self.json,
            );
        }
    }
}

#[derive(Default)]
struct TreeNode {
    children: BTreeMap<String, TreeNode>,
}

/// Write `paths` as a directory tree. Output is sorted, so it is deterministic.
/// Components are written exactly as recorded (no case folding, no dropping).
fn write_tree<'a, W: Write>(
    paths: impl Iterator<Item = &'a str>,
    w: &mut W,
) -> std::io::Result<()> {
    let mut root = TreeNode::default();
    for path in paths {
        let mut node = &mut root;
        for part in path
            .split(['\\', '/'])
            .filter(|p| !p.is_empty() && *p != ".")
        {
            node = node.children.entry(part.to_string()).or_default();
        }
    }
    writeln!(w, ".")?;
    write_tree_children(&root, "", w)
}

fn write_tree_children<W: Write>(node: &TreeNode, prefix: &str, w: &mut W) -> std::io::Result<()> {
    let last = node.children.len().saturating_sub(1);
    for (i, (name, child)) in node.children.iter().enumerate() {
        let is_last = i == last;
        writeln!(w, "{prefix}{}{name}", if is_last { "└── " } else { "├── " })?;
        let next = format!("{prefix}{}", if is_last { "    " } else { "│   " });
        write_tree_children(child, &next, w)?;
    }
    Ok(())
}

/// Outcome of loading an optional artifact, so the findings never claim a file
/// was missing when it was present but unreadable.
///
/// `Loaded` means it is in the parsed data; `Absent` means no path was supplied;
/// `Unreadable` means a path was supplied (or extracted) but could not be parsed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ArtefactGap {
    Loaded,
    Absent,
    Unreadable,
}

impl ArtefactGap {
    /// Reason text for a findings `read: false` entry.
    fn reason(self, absent: &str) -> &str {
        match self {
            ArtefactGap::Unreadable => "present but could not be read or parsed",
            ArtefactGap::Absent | ArtefactGap::Loaded => absent,
        }
    }
}

/// Resolved artifact paths — either from CLI flags or extracted from a disk image.
struct ArtifactPaths {
    journal: PathBuf,
    mft: Option<PathBuf>,
    mftmirr: Option<PathBuf>,
    logfile: Option<PathBuf>,
    /// NTFS partition the artifacts were extracted from (image mode only). Carving
    /// scans this same partition so it always matches the extracted artifacts.
    partition: Option<crate::image::PartitionEntry>,
    /// Raw `$Secure:$SDS` (image mode: extracted; direct mode: `--sds`).
    sds: Option<PathBuf>,
    /// Extracted `$Bitmap` (image mode only).
    bitmap: Option<PathBuf>,
    /// Volume geometry from the boot sector (image mode only).
    geometry: Option<crate::bitmap::VolumeGeometry>,
    /// Container description, e.g. `EWF v1 (E01/S01)` (image mode only).
    container: Option<String>,
}

/// Parse the process's command line and run it. What `ntfs-mode` does.
pub fn run_from_env() -> Result<()> {
    run(Cli::parse())
}

/// Run the CLI with `args` (without the program name) inside this process.
///
/// Exactly what `ntfs-mode <args>` does, including every validation, except
/// that progress goes to `hooks` instead of stderr and the run can be stopped
/// through `hooks.cancel` (the error is then [`Cancelled`]). A bad argument is
/// an `Err` with clap's message, not a process exit.
pub fn run_with_hooks<S: AsRef<str>>(args: &[S], hooks: Hooks) -> Result<()> {
    let argv = std::iter::once(std::ffi::OsString::from("ntfs-mode"))
        .chain(args.iter().map(|a| std::ffi::OsString::from(a.as_ref())));
    let cli = Cli::try_parse_from(argv).map_err(|e| anyhow::anyhow!(e.to_string()))?;
    let _guard = HooksGuard::install(hooks)?;
    run(cli)
}

fn run(mut cli: Cli) -> Result<()> {
    let _quiet = QuietGuard::set(cli.quiet);

    // `requires = "image"` is not enforced by clap when `-j` is present (`--image`
    // conflicts with `--journal`, and clap treats a conflicting required arg as
    // satisfied), so image-only flags are checked here, before presets expand.
    if cli.image.is_none() {
        if cli.partition.is_some() {
            bail!("--partition can only be used with --image");
        }
        if cli.list_partitions {
            bail!("--list-partitions can only be used with --image");
        }
        if cli.quick_scan || cli.deep_scan {
            bail!("--quick-scan and --deep-scan can only be used with --image");
        }
    }

    apply_presets(&mut cli);
    check_report_options(&cli)?;
    let mut phases = Phases::new(cli.timing, cli.json_status);
    let want_findings =
        cli.findings.is_some() || cli.findings_text.is_some() || cli.report.is_some();
    let mut findings_list: Vec<fnd::Finding> = Vec::new();

    // ─── Validate CLI constraints ────────────────────────────────────────────

    if cli.quiet && !cli.list_partitions && !has_output(&cli) {
        bail!(
            "--quiet hides all progress text, so an output option is required \
             ({OUTPUT_FLAGS}, --body or --dump-scan)"
        );
    }

    if cli.detect_timestomping && cli.image.is_none() && cli.mft.is_none() {
        bail!("--detect-timestomping requires --mft or --image");
    }

    if cli.output_dir.is_some() && cli.image.is_none() {
        bail!("--output-dir can only be used with --image");
    }

    if cli.carve_unallocated && cli.image.is_none() {
        bail!("--carve-unallocated can only be used with --image");
    }

    if cli.image.is_some() && (cli.bitmap.is_some() || cli.boot.is_some()) {
        bail!(
            "--bitmap and --boot cannot be combined with --image (the image's own $Bitmap is used)"
        );
    }
    if cli.bitmap.is_some() != cli.boot.is_some() {
        bail!(
            "--bitmap and --boot must be used together (the boot sector gives the cluster count)"
        );
    }

    if cli.sds.is_some() && cli.image.is_some() {
        bail!("--sds cannot be combined with --image (the image's own $Secure:$SDS is used)");
    }

    // ─── Inspect-only mode ──────────────────────────────────────────────────

    if cli.list_partitions {
        // clap guarantees --image is present (requires = "image")
        let image_path = cli.image.as_deref().unwrap();
        return list_image_partitions(image_path);
    }

    // ─── Resolve artifact paths ─────────────────────────────────────────────

    phases.begin("extract")?;
    let (_temp_dir, artifacts) = resolve_artifacts(&cli)?;
    phases.end(serde_json::json!({
        "partition_offset": artifacts.partition.as_ref().map(|p| p.offset),
    }));

    // ─── Parse USN Journal ───────────────────────────────────────────────────

    phases.begin("parse_usn")?;
    say!(
        "[*] Reading $UsnJrnl:$J from {}",
        artifacts.journal.display()
    );
    let usn_data = std::fs::read(&artifacts.journal)
        .with_context(|| format!("Failed to read journal: {}", artifacts.journal.display()))?;
    say!(
        "[*] Journal size: {} bytes ({:.1} MB)",
        usn_data.len(),
        usn_data.len() as f64 / 1_048_576.0
    );

    say!("[*] Parsing USN records...");
    let records = usn::parse_usn_journal(&usn_data).context("Failed to parse USN journal")?;
    let journal_size = usn_data.len() as u64;
    // The raw journal can be gigabytes; only the parsed records are needed from here on.
    drop(usn_data);
    say!("[+] {} USN records parsed", records.len());
    let journal_window = if want_findings {
        journal_window_of(&records, journal_size)
    } else {
        None
    };
    if let Some(w) = &journal_window {
        findings_list.push(fnd::journal_window(w));
    }
    phases.end(serde_json::json!({ "records": records.len() }));

    // Print reason breakdown
    if !cli.quiet {
        print_reason_stats(&records);
    }

    // ─── Parse MFT (optional) ────────────────────────────────────────────────

    if artifacts.mft.is_some() {
        phases.begin("parse_mft")?;
    }
    // Data locations (logical clusters, byte offsets), built from the same bytes the
    // parse below reads, so the `$MFT` is not read again for them.
    let mut location_map: Option<crate::location::LocationMap> = None;
    let mut file_map: Option<crate::bodytimes::FileMap> = None;
    let mft_data = if let Some(ref mft_path) = artifacts.mft {
        say!("[*] Reading $MFT from {}", mft_path.display());
        let raw = std::fs::read(mft_path)
            .with_context(|| format!("Failed to read MFT: {}", mft_path.display()))?;
        say!(
            "[*] MFT size: {} bytes ({:.1} MB)",
            raw.len(),
            raw.len() as f64 / 1_048_576.0
        );

        say!("[*] Parsing $MFT...");
        let mft = MftData::parse(&raw).context("Failed to parse $MFT")?;
        say!("[+] {} MFT entries parsed", mft.entries.len());
        file_map = Some(crate::bodytimes::FileMap::build(&mft.entries));
        {
            let record_size = artifacts
                .geometry
                .map_or(1024, |g| g.mft_record_size as usize);
            let map = crate::location::LocationMap::build(
                &raw,
                record_size,
                artifacts.geometry.map(|g| g.cluster_size()),
                artifacts.partition.as_ref().map(|p| p.offset),
            );
            say!("[+] Data locations read for {} MFT records", map.len());
            location_map = Some(map);
        }

        // Timestomping detection
        if cli.detect_timestomping {
            let suspicious = mft.detect_timestomping();
            if suspicious.is_empty() {
                say!("[+] No timestomping indicators detected");
            } else {
                say!(
                    "[!] {} potential timestomping indicators:",
                    suspicious.len()
                );
                for entry in suspicious.iter().take(20) {
                    say!(
                        "    Entry {} ({}): SI_Created={:?} < FN_Created={:?}",
                        entry.entry_number,
                        entry.full_path,
                        entry.si_created,
                        entry.fn_created
                    );
                }
                if suspicious.len() > 20 {
                    say!("    ... and {} more", suspicious.len() - 20);
                }
            }
        }

        // Created and modified times that both fall on a whole second, read from the
        // raw records so the 100 ns part is never lost to a conversion.
        if want_findings {
            let record_size = artifacts
                .geometry
                .map_or(1024, |g| g.mft_record_size as usize);
            let mut tally = fnd::PrecisionTally::new(cli.detect_timestomping);
            crate::mftscan::scan_times(&raw, record_size, |t| {
                if !t.si_whole_seconds() {
                    return;
                }
                // Name and path come from the parsed $MFT; the sequence must match,
                // or the slot has since been given to another file.
                let parsed = mft
                    .by_entry
                    .get(&t.entry)
                    .map(|&i| &mft.entries[i])
                    .filter(|e| e.sequence_number == t.sequence);
                tally.add(fnd::PrecisionHit {
                    mft_entry: t.entry,
                    mft_sequence: t.sequence,
                    filename: parsed.map(|e| e.filename.clone()),
                    path: parsed.map(|e| e.full_path.clone()),
                    in_use: t.in_use,
                    is_directory: t.is_dir,
                    si_created: fnd::filetime_rfc3339(t.si.created),
                    si_modified: fnd::filetime_rfc3339(t.si.modified),
                    fn_created: t.file_name.map(|n| fnd::filetime_rfc3339(n.created)),
                    fn_created_has_subsecond: t.file_name_created_has_subsecond(),
                });
            });
            say!(
                "[+] {} MFT entries have whole-second $STANDARD_INFORMATION created and modified times",
                tally.total()
            );
            findings_list.extend(tally.into_findings());
        }

        Some(mft)
    } else {
        None
    };
    phases.end(serde_json::json!({
        "entries": mft_data.as_ref().map(|m| m.entries.len()),
    }));

    // ─── $Secure / $Bitmap join (optional) ───────────────────────────────────

    let (security_index, sds_gap) = load_security_index(artifacts.sds.as_deref());
    let (cluster_bitmap, bitmap_gap) =
        load_cluster_bitmap(artifacts.bitmap.as_deref(), artifacts.geometry);
    if let (Some(mft_path), true) = (
        artifacts.mft.as_ref(),
        security_index.is_some() || cluster_bitmap.is_some() || cli.dump_scan.is_some(),
    ) {
        phases.begin("mft_join")?;
        let joined = join_mft(
            mft_path,
            JoinMftOptions {
                record_size: artifacts
                    .geometry
                    .map_or(1024, |g| g.mft_record_size as usize),
                sds: security_index.as_ref(),
                bitmap: cluster_bitmap.as_ref(),
                mft_data: mft_data.as_ref(),
                collect: want_findings,
                dump: cli.dump_scan.as_deref(),
            },
            file_map.as_mut(),
        )?;
        if want_findings {
            findings_list.extend(joined.deleted.iter().map(fnd::deleted_file));
            findings_list.extend(joined.unusual.iter().map(fnd::unusual_owner));
            if let Some(idx) = &security_index {
                findings_list.extend(fnd::malformed_header(
                    idx.len(),
                    idx.malformed,
                    idx.duplicate_ids,
                    joined.unresolved_ids,
                ));
            }
        }
        phases.end(serde_json::json!({}));
    }

    // ─── MFTMirr integrity check ─────────────────────────────────────────────

    if artifacts.mftmirr.is_some() && artifacts.mft.is_none() {
        say!("[!] --mftmirr was given without --mft; the $MFTMirr check was skipped");
    }
    if artifacts.mft.is_some() && artifacts.mftmirr.is_some() {
        phases.begin("mftmirr")?;
    }
    if let (Some(ref mft_path), Some(ref mirr_path)) = (&artifacts.mft, &artifacts.mftmirr) {
        say!("[*] Checking $MFTMirr integrity...");
        let mft_raw = std::fs::read(mft_path)
            .with_context(|| format!("Failed to read MFT: {}", mft_path.display()))?;
        let mirr_raw = std::fs::read(mirr_path)
            .with_context(|| format!("Failed to read $MFTMirr: {}", mirr_path.display()))?;
        let comparison = ntfs_core::mftmirr::compare_mft_mirror(&mft_raw, &mirr_raw)?;
        if want_findings {
            let names = ["$MFT", "$MFTMirr", "$LogFile", "$Volume"];
            let differing: Vec<(usize, String, usize)> = comparison
                .matches
                .iter()
                .enumerate()
                .filter(|(_, ok)| !**ok)
                .map(|(i, _)| {
                    (
                        i,
                        names.get(i).copied().unwrap_or("entry").to_string(),
                        comparison.diff_offsets[i].len(),
                    )
                })
                .collect();
            findings_list.push(fnd::mftmirr(comparison.is_consistent, &differing));
        }
        if comparison.is_consistent {
            say!("[+] $MFTMirr is consistent with $MFT");
        } else {
            say!("[!] $MFTMirr INCONSISTENCY DETECTED:");
            for (i, matches) in comparison.matches.iter().enumerate() {
                let name = ["$MFT", "$MFTMirr", "$LogFile", "$Volume"]
                    .get(i)
                    .copied()
                    .unwrap_or("entry");
                if !matches {
                    say!(
                        "    Entry {} ({}): {} byte differences",
                        i,
                        name,
                        comparison.diff_offsets[i].len()
                    );
                }
            }
        }
    }

    phases.end(serde_json::json!({}));

    // ─── LogFile analysis + USN extraction ──────────────────────────────────

    let mut implausible_count: usize = 0;
    let mut logfile_pages: Option<u64> = None;
    let mut logfile_recovered: usize = 0;
    let mut set_aside_reasons: Vec<(String, usize)> = Vec::new();
    if artifacts.logfile.is_some() {
        phases.begin("logfile")?;
    }
    let mut replay_findings: Vec<fnd::Finding> = Vec::new();
    let logfile_usn_records = if let Some(ref logfile_path) = artifacts.logfile {
        say!("[*] Analyzing $LogFile...");
        let log_raw = std::fs::read(logfile_path)
            .with_context(|| format!("Failed to read $LogFile: {}", logfile_path.display()))?;
        let summary = ntfs_core::logfile::parse_logfile(&log_raw)?;
        logfile_pages = Some(summary.record_page_count as u64);
        // ntfs-core's summary.highest_lsn reads RCRD header bytes that are not an LSN
        // (see `logfile`), so the figure shown here is computed from the raw log.
        let highest_rcrd_lsn = crate::logfile::highest_rcrd_lsn(&log_raw)
            .map_or_else(|| "n/a".to_string(), |lsn| lsn.to_string());
        say!(
            "[+] $LogFile: {} restart areas, {} record pages, highest RCRD LSN={}",
            summary.restart_areas.len(),
            summary.record_page_count,
            highest_rcrd_lsn
        );
        if summary.has_gaps {
            say!("[!] GAPS DETECTED in $LogFile - possible journal clearing");
        }
        if ntfs_core::logfile::detect_journal_clearing(&summary) {
            say!("[!] Evidence of journal clearing detected");
        }

        // Extract embedded USN records from $LogFile RCRD pages
        say!("[*] Extracting USN records embedded in $LogFile...");
        // The extractor reads raw pages, so a record crossing a 512-byte sector
        // boundary comes back with two wrong bytes. Hand it a fixed-up copy instead.
        let (log_fixed, fixups) = crate::logfile::apply_page_fixups(&log_raw);
        if fixups.skipped > 0 {
            say!(
                "[!] {} of {} $LogFile record pages failed their update-sequence check and were read as stored",
                fixups.skipped,
                fixups.pages
            );
        }
        if want_findings {
            replay_findings = replay_findings_from(&log_fixed);
        }
        let mut extracted = ntfs_core::logfile::usn_extractor::extract_usn_from_logfile(&log_fixed);
        let mut lsn_corrected = 0usize;
        for r in &mut extracted {
            if let Some(lsn) = crate::logfile::corrected_lsn(&log_fixed, r.page_offset, r.lsn) {
                r.lsn = lsn;
                lsn_corrected += 1;
            }
        }
        if lsn_corrected > 0 {
            say!(
                "[*] {lsn_corrected} records had no LSN of their own; showing their page's last LSN"
            );
        }
        logfile_recovered = extracted.len();
        say!(
            "[+] {} USN records recovered from $LogFile",
            extracted.len()
        );
        if cli.include_implausible {
            extracted
        } else {
            // The extractor accepts anything shaped like a record header, so junk
            // (1970 / year-20000 timestamps, empty names, empty reason masks) gets
            // through. Set it aside and say so; --include-implausible keeps it.
            let (kept, rejected) = crate::logfile::screen_logfile_records(extracted);
            implausible_count = rejected.len();
            if !rejected.is_empty() {
                say!(
                    "[!] Set aside {} implausible $LogFile records (rerun with --include-implausible to keep them):",
                    rejected.len()
                );
                let by_reason = crate::logfile::count_by_reason(&rejected);
                for (reason, n) in &by_reason {
                    say!("    {}: {}", reason.label(), n);
                }
                set_aside_reasons = by_reason
                    .iter()
                    .map(|(r, n)| (r.label().to_string(), *n))
                    .collect();
            }
            kept
        }
    } else {
        Vec::new()
    };
    phases.end(serde_json::json!({
        "usn_records": logfile_usn_records.len(),
        "implausible_set_aside": implausible_count,
    }));
    if want_findings {
        findings_list.extend(fnd::set_aside(
            implausible_count,
            &set_aside_reasons,
            logfile_recovered,
        ));
        findings_list.append(&mut replay_findings);
    }

    // ─── Unallocated space carving (optional) ─────────────────────────────────

    if cli.carve_unallocated {
        phases.begin("carve")?;
    }

    let mut carved_usn_count: usize = 0;
    let mut carved_mft_count: usize = 0;
    let mut carved_usn_offsets: HashSet<i64> = HashSet::new();

    let mut records = records;
    let carved_mft_entries = if cli.carve_unallocated {
        if let Some(ref image_path) = cli.image {
            // Carve the same partition the artifacts came from.
            let carve_partition = artifacts
                .partition
                .as_ref()
                .context("No NTFS partition recorded for carving")?;
            let carve_ranges = carve_ranges_for(
                cli.carve_scope,
                cluster_bitmap.as_ref(),
                artifacts.geometry.as_ref(),
            );
            let carve_results = perform_carving(
                image_path,
                carve_partition,
                &records,
                mft_data.as_ref(),
                carve_ranges.as_deref(),
            )?;
            if want_findings {
                findings_list.push(fnd::carve_result(&fnd::CarveResult {
                    scope: if carve_ranges.is_some() {
                        "free"
                    } else {
                        "all"
                    }
                    .to_string(),
                    ranges: carve_ranges.as_ref().map(Vec::len),
                    scanned_mb: carve_results.stats.bytes_scanned as f64 / 1_048_576.0,
                    partition_mb: carve_partition.size as f64 / 1_048_576.0,
                    usn_carved: carve_results.usn_records.len(),
                    mft_carved: carve_results.mft_entries.len(),
                    duplicates_removed: carve_results.stats.usn_duplicates_removed
                        + carve_results.stats.mft_duplicates_removed,
                }));
                findings_list.extend(
                    carve_results
                        .usn_records
                        .iter()
                        .map(|c| fnd::carved_usn(&ghost_view(&c.record, 0), c.offset)),
                );
                findings_list.extend(carve_results.mft_entries.iter().map(|e| {
                    fnd::carved_mft(&fnd::CarvedMft {
                        offset: e.offset,
                        mft_entry: e.entry_number,
                        mft_sequence: e.sequence_number,
                        filename: e.filename.clone(),
                        parent_entry: e.parent_entry,
                        is_directory: e.is_directory,
                    })
                }));
            }

            say!(
                "[+] Carved {} USN records from unallocated space",
                carve_results.usn_records.len()
            );
            say!(
                "[+] Carved {} MFT entries from unallocated space",
                carve_results.mft_entries.len()
            );
            say!(
                "[*] Carving stats: {:.1} MB scanned, {} chunks, {} USN dupes removed, {} MFT dupes removed",
                carve_results.stats.bytes_scanned as f64 / 1_048_576.0,
                carve_results.stats.chunks_processed,
                carve_results.stats.usn_duplicates_removed,
                carve_results.stats.mft_duplicates_removed,
            );

            // Counts for the progress line and the findings
            carved_usn_count = carve_results.usn_records.len();
            carved_mft_count = carve_results.mft_entries.len();

            // Track carved USN offsets so we can tag them after rewind
            let carved_usns: HashSet<i64> = carve_results
                .usn_records
                .iter()
                .map(|c| c.record.usn)
                .collect();
            carved_usn_offsets = carved_usns;

            // Merge carved USN records into the record list
            records.extend(carve_results.usn_records.into_iter().map(|c| c.record));
            records.sort_by_key(|r| r.usn);

            if carved_usn_count > 0 {
                say!(
                    "[+] Merged {} carved USN records into timeline ({} total)",
                    carved_usn_count,
                    records.len()
                );
            }

            carve_results.mft_entries
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };

    phases.end(serde_json::json!({
        "usn_records": carved_usn_count,
        "mft_entries": carved_mft_count,
    }));

    // ─── Rewind: full path reconstruction ────────────────────────────────────

    phases.begin("rewind")?;
    say!("[*] Running journal rewind for full path reconstruction...");
    let mut engine = if let Some(ref mft) = mft_data {
        say!(
            "[*] Seeding rewind engine with {} MFT entries",
            mft.entries.len()
        );
        mft.seed_rewind()
    } else {
        say!("[*] No MFT provided - paths will be reconstructed from journal only");
        RewindEngine::new()
    };

    // Seed rewind with carved MFT entries (won't overwrite allocated data)
    if !carved_mft_entries.is_empty() {
        say!(
            "[*] Seeding rewind engine with {} carved MFT entries",
            carved_mft_entries.len()
        );
        engine.seed_from_carved(&carved_mft_entries);
    }

    let mut resolved = engine.rewind(&records);
    say!("[+] {} records resolved with full paths", resolved.len());

    // Tag carved records by matching their USN offset
    if !carved_usn_offsets.is_empty() {
        let mut tagged = 0usize;
        for r in resolved.iter_mut() {
            if carved_usn_offsets.contains(&r.record.usn) {
                r.source = RecordSource::Carved;
                tagged += 1;
            }
        }
        if tagged > 0 {
            say!("[+] Tagged {tagged} resolved records as carved");
        }
    }

    // Count unknown paths
    let unknown_count = resolved
        .iter()
        .filter(|r| r.parent_path.contains("UNKNOWN"))
        .count();
    if unknown_count > 0 {
        say!(
            "[!] {} records with unresolvable parent paths ({:.1}%)",
            unknown_count,
            (unknown_count as f64 / resolved.len() as f64) * 100.0
        );
    } else {
        say!("[+] All paths fully resolved (0 UNKNOWN)");
    }
    phases.end(serde_json::json!({
        "resolved": resolved.len(),
        "unknown": unknown_count,
    }));

    // ─── TriForce Correlation ───────────────────────────────────────────────

    let mut ghost_records_for_report: Vec<ntfs_forensic::correlation::GhostRecord> = Vec::new();

    if !logfile_usn_records.is_empty() || mft_data.is_some() {
        phases.begin("correlate")?;
        say!("[*] Running TriForce correlation (MFT + LogFile + UsnJrnl)...");
        let correlation = ntfs_forensic::correlation::CorrelationEngine::new();
        let mft_entries_slice = mft_data
            .as_ref()
            .map(|m| m.entries.as_slice())
            .unwrap_or(&[]);
        let report = correlation.generate_report(&records, &logfile_usn_records, mft_entries_slice);

        say!("[+] TriForce Report:");
        say!(
            "    Unified timeline events: {}",
            report.timeline_event_count
        );
        say!(
            "    Ghost records (LogFile-only): {}",
            report.ghost_record_count
        );
        say!(
            "    MFT entry reuses detected: {}",
            report.entry_reuse_count
        );
        say!(
            "    Timestamp conflicts: {}",
            report.timestamp_conflict_count
        );

        if want_findings {
            findings_list.extend(correlation.detect_entry_reuse(&records).iter().map(|r| {
                fnd::entry_reuse(&fnd::Reuse {
                    mft_entry: r.mft_entry,
                    old_sequence: r.old_sequence,
                    new_sequence: r.new_sequence,
                    old_filename: r.old_filename.clone(),
                    new_filename: r.new_filename.clone(),
                    time: fmt_time(&r.reuse_timestamp),
                })
            }));
            findings_list.extend(
                correlation
                    .find_timestamp_conflicts(&records, mft_entries_slice)
                    .iter()
                    .map(|c| {
                        fnd::timestamp_conflict(&fnd::TimestampConflict {
                            mft_entry: c.mft_entry,
                            filename: c.filename.clone(),
                            si_created: fmt_time(&c.si_timestamp),
                            usn_file_create: fmt_time(&c.usn_timestamp),
                        })
                    }),
            );
            if report.journal_clearing_suspected {
                let logfile_earliest = report
                    .coverage
                    .logfile_earliest_ts
                    .as_ref()
                    .map_or_else(|| "unknown".to_string(), fmt_time);
                findings_list.push(fnd::journal_clearing(
                    &logfile_earliest,
                    &fmt_time(&report.coverage.usn_earliest_ts),
                ));
            }
        }

        if report.ghost_record_count > 0 {
            ghost_records_for_report =
                correlation.find_ghost_records(&records, &logfile_usn_records);
            if want_findings {
                findings_list.extend(ghost_records_for_report.iter().map(|g| {
                    fnd::ghost_record(&ghost_view(&g.record, g.lsn), journal_window.as_ref())
                }));
            }
            let ghosts = &ghost_records_for_report;

            say!(
                "[+] {} ghost records found in $LogFile (not present in $UsnJrnl)",
                ghosts.len()
            );
            say!("    Ghost records appear when $LogFile retains USN records that $UsnJrnl");
            say!("    has cycled past (normal wrapping) or that were deliberately cleared.");
            if report.journal_clearing_suspected {
                say!("[!] NOTE: $LogFile contains records OLDER than the oldest $UsnJrnl entry.");
                say!(
                    "    This is consistent with journal wrapping or intentional journal clearing."
                );
                say!("    Review ghost record timestamps and context to determine which.");
            }

            for ghost in ghosts.iter().take(20) {
                say!(
                    "    LSN={} USN={} {} [{}] {}",
                    ghost.lsn,
                    ghost.record.usn,
                    ghost
                        .record
                        .timestamp
                        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
                    ghost.record.reason,
                    ghost.record.filename,
                );
            }
            if ghosts.len() > 20 {
                say!("    ... and {} more ghost records", ghosts.len() - 20);
            }
        }
    }

    phases.end(serde_json::json!({ "ghost_records": ghost_records_for_report.len() }));

    // Append ghost records to the resolved list tagged as Ghost source.
    // Ghost records come from $LogFile and lack parent info, so path = filename.
    if !ghost_records_for_report.is_empty() {
        let ghost_count = ghost_records_for_report.len();
        for ghost in &ghost_records_for_report {
            resolved.push(ntfs_core::rewind::ResolvedRecord {
                full_path: format!(".\\{}", ghost.record.filename),
                parent_path: ".".to_string(),
                record: ghost.record.clone(),
                source: RecordSource::Ghost,
            });
        }
        say!("[+] Added {ghost_count} ghost records to resolved list (tagged as ghost source)");
    }

    // ─── Output ──────────────────────────────────────────────────────────────

    if want_findings {
        findings_list.extend(behaviour_findings(&resolved));
        if let Some(path) = &cli.i30 {
            findings_list.extend(i30_findings(path)?);
        }
        if let Some(mft) = &mft_data {
            let stomps: Vec<fnd::Timestomp> = mft
                .detect_timestomping()
                .into_iter()
                .map(|e| fnd::Timestomp {
                    mft_entry: e.entry_number,
                    filename: e.filename.clone(),
                    path: e.full_path.clone(),
                    si_created: e.si_created.as_ref().map(fmt_time),
                    si_modified: e.si_modified.as_ref().map(fmt_time),
                    fn_created: e.fn_created.as_ref().map(fmt_time),
                })
                .collect();
            // One summary always; one finding per entry only when asked for.
            findings_list.push(fnd::timestomp_summary(&stomps, cli.detect_timestomping));
            if cli.detect_timestomping {
                findings_list.extend(stomps.iter().map(fnd::timestomp_indicator));
            }
        }
    }

    phases.begin("output")?;
    let output_requested = has_output(&cli);
    let mft_entries = mft_data.as_ref().map(|m| m.entries.as_slice());
    let event_map = crate::bodytimes::EventMap::build(&resolved, &records, mft_entries);

    if want_findings {
        let missing = if cli.image.is_some() {
            "could not be extracted from the image"
        } else {
            "not supplied"
        };
        let artefacts = vec![
            match &mft_data {
                Some(m) => fnd::ArtefactStatus::read(
                    "$MFT",
                    vec![("records".into(), fnd::Json::UInt(m.entries.len() as u64))],
                ),
                None => fnd::ArtefactStatus::missing("$MFT", "not supplied"),
            },
            if artifacts.mftmirr.is_some() && artifacts.mft.is_some() {
                fnd::ArtefactStatus::read("$MFTMirr", Vec::new())
            } else if artifacts.mftmirr.is_some() {
                fnd::ArtefactStatus::missing(
                    "$MFTMirr",
                    "$MFTMirr was supplied but $MFT was not, so the mirror could not be checked",
                )
            } else {
                fnd::ArtefactStatus::missing("$MFTMirr", "not supplied")
            },
            match logfile_pages {
                Some(pages) => fnd::ArtefactStatus::read(
                    "$LogFile",
                    vec![
                        ("record_pages".into(), fnd::Json::UInt(pages)),
                        (
                            "usn_records_recovered".into(),
                            fnd::Json::UInt(logfile_recovered as u64),
                        ),
                    ],
                ),
                None => fnd::ArtefactStatus::missing("$LogFile", "not supplied"),
            },
            fnd::ArtefactStatus::read(
                "$UsnJrnl",
                vec![(
                    "records".into(),
                    fnd::Json::UInt(journal_window.as_ref().map_or(0, |w| w.records)),
                )],
            ),
            match &security_index {
                Some(idx) => fnd::ArtefactStatus::read(
                    "$Secure",
                    vec![("descriptors".into(), fnd::Json::UInt(idx.len() as u64))],
                ),
                None => fnd::ArtefactStatus::missing("$Secure", sds_gap.reason(missing)),
            },
            match (&cluster_bitmap, artifacts.geometry) {
                (Some(_), Some(g)) => fnd::ArtefactStatus::read(
                    "$Bitmap",
                    vec![("clusters".into(), fnd::Json::UInt(g.total_clusters()))],
                ),
                _ if artifacts.bitmap.is_some() && artifacts.geometry.is_none() => {
                    fnd::ArtefactStatus::missing(
                        "$Bitmap",
                        "supplied but the boot-sector geometry was not readable, so the cluster count is unknown",
                    )
                }
                _ => fnd::ArtefactStatus::missing(
                    "$Bitmap",
                    bitmap_gap.reason(if cli.image.is_some() {
                        missing
                    } else {
                        "not supplied (needs --bitmap and --boot)"
                    }),
                ),
            },
        ];
        let run_info = fnd::RunInfo {
            tool: env!("CARGO_PKG_NAME").to_string(),
            tool_version: env!("CARGO_PKG_VERSION").to_string(),
            image: cli.image.as_ref().map(|p| p.display().to_string()),
            container: artifacts.container.clone(),
            partition: artifacts
                .partition
                .as_ref()
                .map(|p| (p.offset, p.size as f64 / 1_048_576.0)),
            artefacts,
        };
        let report = fnd::Report::new(run_info, std::mem::take(&mut findings_list));
        if let Some(path) = &cli.findings {
            say!("[*] Writing findings to {}", path.display());
            std::fs::write(path, report.to_jsonl())
                .with_context(|| format!("Failed to write {}", path.display()))?;
            say!("[+] {} findings written", report.findings.len());
        }
        if let Some(path) = &cli.findings_text {
            say!("[*] Writing findings text to {}", path.display());
            std::fs::write(path, report.to_text())
                .with_context(|| format!("Failed to write {}", path.display()))?;
        }
        if let Some(path) = &cli.report {
            say!("[*] Writing triage report to {}", path.display());
            let case = crate::output::triage_report::CaseInfo {
                evidence_number: cli.case_evidence.clone().unwrap_or_default(),
                examiner: cli.case_examiner.clone().unwrap_or_default(),
                email: cli.case_email.clone().unwrap_or_default(),
                notes: cli.case_notes.clone().unwrap_or_default(),
            };
            let hashes = crate::output::triage_report::ImageHashes {
                md5: cli.hash_md5.clone(),
                sha1: cli.hash_sha1.clone(),
                sha256: cli.hash_sha256.clone(),
            };
            let generated = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
            let html = crate::output::triage_report::render(&report, &case, &hashes, &generated);
            std::fs::write(path, html)
                .with_context(|| format!("Failed to write {}", path.display()))?;
            say!("[+] Triage report written to {}", path.display());
        }
    }

    if let Some(ref csv_path) = cli.csv {
        say!("[*] Writing CSV to {}", csv_path.display());
        let file = std::fs::File::create(csv_path)?;
        let mut writer = BufWriter::new(file);
        crate::output::csv_output::export_csv(
            &resolved,
            file_map.as_ref(),
            location_map.as_ref(),
            Some(&event_map),
            &mut writer,
        )?;
        say!("[+] CSV export complete");
    }

    if let Some(ref jsonl_path) = cli.jsonl {
        say!("[*] Writing JSON Lines to {}", jsonl_path.display());
        let file = std::fs::File::create(jsonl_path)?;
        let mut writer = BufWriter::new(file);
        crate::output::json_output::export_jsonl_with_maps(
            &resolved,
            file_map.as_ref(),
            location_map.as_ref(),
            Some(&event_map),
            &mut writer,
        )?;
        say!("[+] JSON Lines export complete");
    }

    if let Some(ref sqlite_path) = cli.sqlite {
        say!("[*] Writing SQLite to {}", sqlite_path.display());
        crate::output::sqlite_output::export_sqlite(
            sqlite_path,
            &resolved,
            mft_entries,
            file_map.as_ref(),
            location_map.as_ref(),
            Some(&event_map),
        )?;
        say!("[+] SQLite export complete");
    }

    if let Some(ref body_path) = cli.body {
        say!("[*] Writing Sleuthkit body file to {}", body_path.display());
        let file = std::fs::File::create(body_path)?;
        let mut writer = BufWriter::new(file);
        let mft_entries = mft_data.as_ref().map(|m| m.entries.as_slice());
        crate::output::body_output::export_body(&resolved, mft_entries, &mut writer)?;
        say!("[+] Body file export complete");
    }

    if let Some(ref tln_path) = cli.tln {
        say!("[*] Writing TLN to {}", tln_path.display());
        let file = std::fs::File::create(tln_path)?;
        let mut writer = BufWriter::new(file);
        crate::output::tln_output::export_tln(
            &resolved,
            file_map.as_ref(),
            location_map.as_ref(),
            Some(&event_map),
            &mut writer,
        )?;
        say!("[+] TLN export complete");
    }

    if let Some(ref xml_path) = cli.xml {
        say!("[*] Writing XML to {}", xml_path.display());
        let file = std::fs::File::create(xml_path)?;
        let mut writer = BufWriter::new(file);
        crate::output::xml_output::export_xml_with_context(
            &resolved,
            file_map.as_ref(),
            location_map.as_ref(),
            Some(&event_map),
            &mut writer,
        )?;
        say!("[+] XML export complete");
    }

    if let Some(ref tree_path) = cli.tree {
        say!("[*] Writing directory tree to {}", tree_path.display());
        let file = std::fs::File::create(tree_path)?;
        let mut writer = BufWriter::new(file);
        write_tree(resolved.iter().map(|r| r.full_path.as_str()), &mut writer)?;
        writer.flush()?;
        say!("[+] Directory tree complete");
    }

    phases.end(serde_json::json!({}));

    if !output_requested {
        say!("\n[*] No output format specified. Use one of {OUTPUT_FLAGS}.");
        say!("[*] Example: ntfs-mode -j $J -m $MFT --csv output.csv");
        say!("[*] Example: ntfs-mode --image evidence.E01 --quick-scan");
    }

    phases.print_timings();
    Ok(())
}

/// Resolve artifact paths: either from direct CLI flags or by extracting from a disk image.
///
/// Returns an optional `TempDir` handle (kept alive to prevent cleanup when using a temp dir)
/// and the resolved paths.
fn resolve_artifacts(cli: &Cli) -> Result<(Option<tempfile::TempDir>, ArtifactPaths)> {
    if let Some(ref image_path) = cli.image {
        resolve_from_image(image_path, cli.output_dir.as_deref(), cli.partition)
    } else {
        // Direct artifact mode — journal is guaranteed present by clap's required_unless_present
        Ok((
            None,
            ArtifactPaths {
                journal: cli.journal.clone().unwrap(),
                mft: cli.mft.clone(),
                mftmirr: cli.mftmirr.clone(),
                logfile: cli.logfile.clone(),
                partition: None,
                sds: cli.sds.clone(),
                bitmap: cli.bitmap.clone(),
                geometry: cli
                    .boot
                    .as_deref()
                    .map(geometry_from_boot_file)
                    .transpose()?,
                container: None,
            },
        ))
    }
}

/// Extract NTFS artifacts from a disk image and return their paths.
///
/// Without `--partition`, every NTFS partition is tried in table order and the first
/// one with a readable `$UsnJrnl:$J` is used. Skipped partitions are reported, never
/// dropped silently.
#[cfg(feature = "image")]
fn resolve_from_image(
    image_path: &std::path::Path,
    output_dir: Option<&std::path::Path>,
    partition_index: Option<usize>,
) -> Result<(Option<tempfile::TempDir>, ArtifactPaths)> {
    use crate::image::PartitionSelect;

    say!("[*] Opening disk image: {}", image_path.display());

    let format = crate::image::ImageFormat::detect(image_path)
        .with_context(|| format!("Failed to read image: {}", image_path.display()))?;
    say!("[*] Detected format: {format:?} ({})", format.description());

    // Determine output directory: user-specified or temp
    let (temp_dir, extract_dir) = if let Some(dir) = output_dir {
        std::fs::create_dir_all(dir)
            .with_context(|| format!("Failed to create output dir: {}", dir.display()))?;
        say!("[*] Extracting artifacts to {}", dir.display());
        (None, dir.to_path_buf())
    } else {
        let td = tempfile::TempDir::new().context("Failed to create temp directory")?;
        say!("[*] Extracting artifacts to {}", td.path().display());
        let path = td.path().to_path_buf();
        (Some(td), path)
    };

    let select = PartitionSelect::from_option(partition_index);
    let extracted = crate::image::extract_artifacts_with(image_path, &extract_dir, select)
        .context("Failed to extract NTFS artifacts from disk image")?;

    for skipped in &extracted.skipped {
        say!(
            "[!] Skipped NTFS partition #{} (offset {}): {}",
            skipped.index,
            skipped.offset,
            skipped.reason
        );
    }
    say!(
        "[+] Using NTFS partition #{} at offset {} ({:.1} MB)",
        extracted.partition_index,
        extracted.partition.offset,
        extracted.partition.size as f64 / 1_048_576.0
    );
    if partition_index.is_none() && extracted.ntfs_partition_count > 1 {
        say!(
            "[!] Image has {} NTFS partitions; artifacts came from #{}. \
             Use --list-partitions to review them or --partition N to choose another.",
            extracted.ntfs_partition_count,
            extracted.partition_index
        );
    }

    say!("[+] Extracted $MFT:      {}", extracted.mft.display());
    say!("[+] Extracted $MFTMirr:  {}", extracted.mftmirr.display());
    say!("[+] Extracted $LogFile:  {}", extracted.logfile.display());
    say!("[+] Extracted $UsnJrnl:  {}", extracted.usnjrnl.display());
    if let Some(ref p) = extracted.sds {
        say!("[+] Extracted $Secure:$SDS: {}", p.display());
    }
    if let Some(ref p) = extracted.bitmap {
        say!("[+] Extracted $Bitmap:  {}", p.display());
    }
    for note in &extracted.notes {
        say!("[!] {note}");
    }

    Ok((
        temp_dir,
        ArtifactPaths {
            journal: extracted.usnjrnl,
            mft: Some(extracted.mft),
            mftmirr: Some(extracted.mftmirr),
            logfile: Some(extracted.logfile),
            partition: Some(extracted.partition),
            sds: extracted.sds,
            bitmap: extracted.bitmap,
            geometry: extracted.geometry,
            container: Some(format.description().to_string()),
        },
    ))
}

/// Stub when the `image` feature is not enabled — gives a clear compile-time-safe error.
#[cfg(not(feature = "image"))]
fn resolve_from_image(
    _image_path: &std::path::Path,
    _output_dir: Option<&std::path::Path>,
    _partition_index: Option<usize>,
) -> Result<(Option<tempfile::TempDir>, ArtifactPaths)> {
    bail!(
        "Disk image support requires the 'image' feature.\n\
         Rebuild with: cargo build --release --features image"
    );
}

/// `--list-partitions`: show every partition, which are NTFS, and whether each holds a
/// readable `$UsnJrnl:$J`, then say which one automatic selection would pick.
#[cfg(feature = "image")]
fn list_image_partitions(image_path: &std::path::Path) -> Result<()> {
    use crate::image::{inspect_image, ImageFormat, PartitionStatus};

    say!("[*] Opening disk image: {}", image_path.display());
    let format = ImageFormat::detect(image_path)
        .with_context(|| format!("Failed to read image: {}", image_path.display()))?;
    say!("[*] Detected format: {format:?} ({})", format.description());

    let reports = inspect_image(image_path).context("Failed to inspect disk image")?;
    if reports.is_empty() {
        out!("No partition table or bare NTFS volume recognised in this image.");
        return Ok(());
    }

    out!(
        "{:<5} {:<10} {:<6} {:>14} {:>10}  STATUS",
        "SLOT",
        "SCHEME",
        "NTFS#",
        "OFFSET",
        "SIZE (MB)"
    );
    for r in &reports {
        let ntfs = r
            .info
            .ntfs_index
            .map_or_else(|| "-".to_string(), |i| i.to_string());
        out!(
            "{:<5} {:<10} {:<6} {:>14} {:>10.1}  {}",
            r.info.slot,
            format!("{:?}", r.info.scheme),
            ntfs,
            r.info.entry.offset,
            r.info.entry.size as f64 / 1_048_576.0,
            r.status.summary()
        );
    }

    let auto = reports
        .iter()
        .find(|r| matches!(r.status, PartitionStatus::UsnJournal { .. }));
    match auto.and_then(|r| r.info.ntfs_index) {
        Some(i) => out!(
            "\nAutomatic selection would use NTFS partition #{i}. Force another with --partition N."
        ),
        None => out!(
            "\nNo NTFS partition has a readable $UsnJrnl:$J, so extraction from this image would fail."
        ),
    }
    Ok(())
}

/// Stub when the `image` feature is not enabled.
#[cfg(not(feature = "image"))]
fn list_image_partitions(_image_path: &std::path::Path) -> Result<()> {
    bail!(
        "Disk image support requires the 'image' feature.\n\
         Rebuild with: cargo build --release --features image"
    );
}

/// Scan unallocated space in a disk image for carved USN records and MFT entries.
///
/// Re-opens the image (any supported container), builds deduplication sets from the
/// already-parsed allocated records, and scans the NTFS partition the artifacts were
/// extracted from.
#[cfg(feature = "image")]
fn perform_carving(
    image_path: &std::path::Path,
    partition: &crate::image::PartitionEntry,
    allocated_records: &[usn::UsnRecord],
    mft_data: Option<&MftData>,
    ranges: Option<&[(u64, u64)]>,
) -> Result<crate::image::unallocated::UnallocatedScanResults> {
    say!("[*] Scanning unallocated space for carved records...");

    // Build deduplication sets from allocated artifacts
    let known_usn: HashSet<i64> = allocated_records.iter().map(|r| r.usn).collect();
    let known_mft: HashSet<(u64, u16)> = mft_data
        .map(|m| {
            m.entries
                .iter()
                .map(|e| (e.entry_number, e.sequence_number))
                .collect()
        })
        .unwrap_or_default();

    say!(
        "[*] Dedup sets: {} known USN offsets, {} known MFT entries",
        known_usn.len(),
        known_mft.len()
    );

    // Re-open the image through the same container-aware path used for extraction
    let mut reader =
        crate::image::open_image(image_path).context("Failed to re-open image for carving")?;

    say!(
        "[*] Scanning partition: offset={}, size={:.1} MB",
        partition.offset,
        partition.size as f64 / 1_048_576.0
    );

    if let Some(ranges) = ranges {
        let total: u64 = ranges.iter().map(|r| r.1).sum();
        say!(
            "[*] Carve scope: {} free ranges, {:.1} MB",
            ranges.len(),
            total as f64 / 1_048_576.0
        );
        return crate::image::unallocated::scan_ranges(
            &mut reader,
            partition.offset,
            ranges,
            &known_usn,
            &known_mft,
            0, // default chunk size
        )
        .context("Failed to scan free clusters");
    }

    crate::image::unallocated::scan_for_unallocated(
        &mut reader,
        partition.offset,
        partition.size,
        &known_usn,
        &known_mft,
        0, // default chunk size
    )
    .context("Failed to scan unallocated space")
}

/// Stub when the `image` feature is not enabled.
#[cfg(not(feature = "image"))]
fn perform_carving(
    _image_path: &std::path::Path,
    _partition: &crate::image::PartitionEntry,
    _allocated_records: &[usn::UsnRecord],
    _mft_data: Option<&MftData>,
    _ranges: Option<&[(u64, u64)]>,
) -> Result<crate::image::unallocated::UnallocatedScanResults> {
    bail!(
        "Unallocated carving requires the 'image' feature.\n\
         Rebuild with: cargo build --release --features image"
    );
}

/// Volume geometry from the first sector of a raw `$Boot` file.
fn geometry_from_boot_file(path: &std::path::Path) -> Result<crate::bitmap::VolumeGeometry> {
    let mut file = std::fs::File::open(path)
        .with_context(|| format!("Failed to open $Boot: {}", path.display()))?;
    let mut sector = [0u8; 512];
    std::io::Read::read_exact(&mut file, &mut sector)
        .with_context(|| format!("{} is shorter than one sector", path.display()))?;
    crate::bitmap::VolumeGeometry::parse(&sector)
        .ok_or_else(|| anyhow::anyhow!("{} does not hold an NTFS boot sector", path.display()))
}

/// Read and index `$SDS`; a missing or unreadable file only costs the owner/ACL context.
fn load_security_index(path: Option<&std::path::Path>) -> (Option<SecurityIndex>, ArtefactGap) {
    let Some(path) = path else {
        return (None, ArtefactGap::Absent);
    };
    match std::fs::read(path) {
        Ok(raw) => {
            let idx = SecurityIndex::parse(&raw);
            say!(
                "[+] $Secure:$SDS: {} descriptors ({} duplicate ids, {} malformed headers)",
                idx.len(),
                idx.duplicate_ids,
                idx.malformed
            );
            if idx.is_empty() {
                say!("[!] $SDS held no readable descriptors; owner/ACL context unavailable");
            }
            (Some(idx), ArtefactGap::Loaded)
        }
        Err(e) => {
            say!("[!] Could not read $SDS {}: {e}", path.display());
            (None, ArtefactGap::Unreadable)
        }
    }
}

/// Read `$Bitmap`; needs the boot-sector geometry to know the cluster count.
fn load_cluster_bitmap(
    path: Option<&std::path::Path>,
    geometry: Option<crate::bitmap::VolumeGeometry>,
) -> (Option<ClusterBitmap>, ArtefactGap) {
    let Some(path) = path else {
        return (None, ArtefactGap::Absent);
    };
    let Some(geometry) = geometry else {
        say!("[!] $Bitmap supplied but boot-sector geometry unreadable; ignoring bitmap");
        return (None, ArtefactGap::Unreadable);
    };
    match std::fs::read(path) {
        Ok(raw) => {
            let bm = ClusterBitmap::new(raw, geometry.total_clusters());
            say!(
                "[+] $Bitmap: {} clusters, {} free, {} allocated",
                geometry.total_clusters(),
                bm.free_clusters(),
                bm.allocated_clusters()
            );
            if bm.covered_clusters() < geometry.total_clusters() {
                say!(
                    "[!] $Bitmap covers {} of {} clusters; the rest is treated as unknown",
                    bm.covered_clusters(),
                    geometry.total_clusters()
                );
            }
            (Some(bm), ArtefactGap::Loaded)
        }
        Err(e) => {
            say!("[!] Could not read $Bitmap {}: {e}", path.display());
            (None, ArtefactGap::Unreadable)
        }
    }
}

/// Byte ranges to carve, or `None` for the whole partition.
///
/// Free scope without a complete bitmap falls back to the whole partition, because
/// skipping clusters on a bad bitmap could silently lose records.
fn carve_ranges_for(
    scope: CarveScope,
    bitmap: Option<&ClusterBitmap>,
    geometry: Option<&crate::bitmap::VolumeGeometry>,
) -> Option<Vec<(u64, u64)>> {
    if scope == CarveScope::All {
        say!("[*] Carve scope: whole partition (--carve-scope all)");
        return None;
    }
    match (bitmap, geometry) {
        (Some(b), Some(g)) if b.covered_clusters() >= g.total_clusters() => {
            Some(b.free_byte_ranges(g))
        }
        _ => {
            say!("[!] No complete $Bitmap; carving the whole partition instead of free clusters");
            None
        }
    }
}

/// What the `$MFT` join found that the findings file needs.
#[derive(Default)]
struct JoinOutcome {
    deleted: Vec<fnd::DeletedFile>,
    unusual: Vec<fnd::UnusualOwner>,
    /// Distinct security ids used by `$MFT` but absent from `$SDS`.
    unresolved_ids: usize,
}

/// RFC 3339 text with nanoseconds, the form the other outputs use.
fn fmt_time(t: &chrono::DateTime<chrono::Utc>) -> String {
    t.to_rfc3339_opts(chrono::SecondsFormat::Nanos, true)
}

/// A USN record in the shape the findings builders take.
fn ghost_view(r: &usn::UsnRecord, lsn: u64) -> fnd::Ghost {
    fnd::Ghost {
        usn: r.usn,
        time: fmt_time(&r.timestamp),
        mft_entry: r.mft_entry,
        mft_sequence: r.mft_sequence,
        parent_entry: r.parent_mft_entry,
        parent_sequence: r.parent_mft_sequence,
        filename: r.filename.clone(),
        reasons: r
            .reason
            .to_string()
            .split('|')
            .map(str::to_string)
            .collect(),
        lsn,
    }
}

/// Span of the parsed journal, or `None` when it holds no records.
fn journal_window_of(records: &[usn::UsnRecord], size_bytes: u64) -> Option<fnd::JournalWindow> {
    let first = records.iter().min_by_key(|r| (r.timestamp, r.usn))?;
    let last = records.iter().max_by_key(|r| (r.timestamp, r.usn))?;
    Some(fnd::JournalWindow {
        records: records.len() as u64,
        first_usn: records.iter().map(|r| r.usn).min()?,
        last_usn: records.iter().map(|r| r.usn).max()?,
        first_time: fmt_time(&first.timestamp),
        last_time: fmt_time(&last.timestamp),
        size_bytes,
    })
}

fn index_hit(
    e: &crate::i30::IndexEntry,
    location: u64,
    transaction: Option<u32>,
    in_root: bool,
) -> fnd::IndexEntryHit {
    fnd::IndexEntryHit {
        mft_entry: e.entry,
        sequence: e.sequence,
        parent_entry: e.parent_entry,
        parent_sequence: e.parent_sequence,
        name: e.name.clone(),
        created: e.created,
        modified: e.modified,
        mft_modified: e.mft_modified,
        accessed: e.accessed,
        real_size: e.real_size,
        location,
        transaction,
        in_root,
    }
}

/// Findings from a raw `$I30` stream: names left in index slack space.
fn i30_findings(path: &std::path::Path) -> Result<Vec<fnd::Finding>> {
    let data = std::fs::read(path)
        .with_context(|| format!("Failed to read $I30 stream: {}", path.display()))?;
    say!("[*] Reading $I30 index pages ({} bytes)...", data.len());
    let scan = crate::i30::scan_index_allocation(&data, crate::i30::DEFAULT_PAGE_SIZE);
    let live = scan.live().count() as u64;
    let slack: Vec<fnd::IndexEntryHit> = scan
        .slack()
        .map(|e| index_hit(e, e.stream_offset, None, false))
        .collect();
    say!(
        "[+] $I30: {} pages, {live} live entries, {} in slack space",
        scan.pages,
        slack.len()
    );
    Ok(fnd::i30_slack_findings(&slack, scan.pages, live))
}

/// Findings from the operations recorded in a fixed-up `$LogFile`.
fn replay_findings_from(log_fixed: &[u8]) -> Vec<fnd::Finding> {
    use crate::logfile as lr;
    let scan = lr::scan_log_records(log_fixed);
    let counts = fnd::ReplayCounts {
        pages: scan.pages,
        records: scan.records,
        records_skipped: scan.records_skipped,
        file_records_initialized: scan.count(lr::OP_INITIALIZE_FILE_RECORD),
        file_records_deallocated: scan.count(lr::OP_DEALLOCATE_FILE_RECORD),
        index_entries_added: scan.added_count(),
        index_entries_removed: scan.removed().count() as u64,
        index_ops_undecoded: scan.index_ops_undecoded,
        transactions_committed: scan.count(lr::OP_COMMIT_TRANSACTION),
    };
    let removed: Vec<fnd::IndexEntryHit> = scan
        .removed()
        .map(|o| index_hit(&o.entry, o.lsn, Some(o.transaction_id), o.in_root))
        .collect();
    fnd::logfile_replay_findings(&counts, &removed)
}

/// Bursts of renames, deletions and overwrites in the resolved journal records.
///
/// Ghost and carved records are included: they are journal records too, and they can
/// reach back past the live journal. The rules and their fixed thresholds are in
/// [`fnd::BurstEvents`].
fn behaviour_findings(resolved: &[ntfs_core::rewind::ResolvedRecord]) -> Vec<fnd::Finding> {
    let mut events = fnd::BurstEvents::default();
    for (index, r) in resolved.iter().enumerate() {
        let rec = &r.record;
        events.push(
            index,
            rec.timestamp.timestamp_millis(),
            rec.mft_entry,
            rec.mft_sequence,
            &rec.filename,
            &rec.reason.to_string(),
        );
    }
    events.into_findings(|index| {
        let r = &resolved[index];
        (r.record.filename.clone(), r.full_path.clone())
    })
}

/// One pass over `$MFT` joining security descriptors and cluster status.
///
/// With `collect` set, also gathers every deleted record and every record with a
/// non-built-in owner for the findings file.
fn join_mft(
    mft_path: &std::path::Path,
    options: JoinMftOptions<'_>,
    mut file_map: Option<&mut crate::bodytimes::FileMap>,
) -> Result<JoinOutcome> {
    let JoinMftOptions {
        record_size,
        sds,
        bitmap,
        mft_data,
        collect,
        dump,
    } = options;
    use crate::scansummary::Recoverability;
    use std::io::Write;
    let raw = std::fs::read(mft_path)
        .with_context(|| format!("Failed to read MFT: {}", mft_path.display()))?;
    let mut out = match dump {
        Some(p) => Some(std::io::BufWriter::new(
            std::fs::File::create(p)
                .with_context(|| format!("Failed to create {}", p.display()))?,
        )),
        None => None,
    };
    if let (Some(out), Some(sds)) = (out.as_mut(), sds) {
        for e in sds.iter() {
            let line = serde_json::json!({
                "kind": "security",
                "id": e.id,
                "from_mirror": e.from_mirror,
                "owner": e.descriptor.as_ref().map(|d| d.owner_label()),
                "dacl": e.descriptor.as_ref().map(|d| d.dacl_summary()),
            });
            writeln!(out, "{line}")?;
        }
    }
    let mut outcome = JoinOutcome::default();
    let mut write_err: Option<std::io::Error> = None;
    let summary = crate::scansummary::summarize(&raw, record_size, sds, bitmap, |row| {
        let m = row.meta;
        let descriptor = row.security.and_then(|e| e.descriptor.as_ref());
        if m.base_entry.is_none() {
            if let Some(file) = file_map
                .as_deref_mut()
                .and_then(|files| files.get_mut(m.entry, m.sequence))
            {
                file.owner = descriptor.map(|d| d.owner_label());
                file.clusters_allocated =
                    row.recoverability.map(|status| status.label().to_string());
            }
        }
        if let (Some(out), None) = (out.as_mut(), write_err.as_ref()) {
            let line = serde_json::json!({
                "kind": "mft",
                "entry": m.entry,
                "sequence": m.sequence,
                "in_use": m.in_use,
                "is_dir": m.is_dir,
                "base_entry": m.base_entry,
                "security_id": m.security_id,
                "owner": descriptor.map(|d| d.owner_label()),
                "recoverability": row.recoverability.map(|r| r.label()),
            });
            if let Err(e) = writeln!(out, "{line}") {
                write_err = Some(e);
            }
        }
        if !collect || m.base_entry.is_some() {
            return;
        }
        // Name, path and size come from the parsed $MFT; the sequence must match,
        // or the slot has since been given to another file.
        let parsed = mft_data
            .and_then(|d| d.by_entry.get(&m.entry).map(|&i| &d.entries[i]))
            .filter(|e| e.sequence_number == m.sequence);
        let owner_label = descriptor.map(|d| d.owner_label());
        if let Some(d) = descriptor {
            if let Some(sid) = d.owner.as_deref() {
                if !fnd::is_builtin_owner(sid) {
                    outcome.unusual.push(fnd::UnusualOwner {
                        mft_entry: m.entry,
                        mft_sequence: m.sequence,
                        name: parsed.map(|e| e.filename.clone()),
                        path: parsed.map(|e| e.full_path.clone()),
                        in_use: m.in_use,
                        is_directory: m.is_dir,
                        security_id: m.security_id.unwrap_or(0),
                        owner: d.owner_label(),
                        dacl: d.dacl_summary(),
                    });
                }
            }
        }
        if m.in_use {
            return;
        }
        let status = match (row.recoverability, &m.data) {
            (Some(Recoverability::AllFree), _) => fnd::DataStatus::AllFree,
            (Some(Recoverability::PartiallyAllocated), _) => fnd::DataStatus::PartlyAllocated,
            (Some(Recoverability::AllAllocated), _) => fnd::DataStatus::AllAllocated,
            (Some(Recoverability::NoClusters), _) => fnd::DataStatus::NoData,
            (Some(Recoverability::Unknown), _) => fnd::DataStatus::Unknown,
            (None, Some(d)) if d.resident => fnd::DataStatus::Resident,
            (None, None) => fnd::DataStatus::NoData,
            (None, Some(_)) => fnd::DataStatus::NotAssessed,
        };
        outcome.deleted.push(fnd::DeletedFile {
            mft_entry: m.entry,
            mft_sequence: m.sequence,
            name: parsed.map(|e| e.filename.clone()),
            path: parsed.map(|e| e.full_path.clone()),
            is_directory: m.is_dir,
            size: m.data.as_ref().map(|d| d.size),
            security_id: m.security_id,
            owner: owner_label,
            status,
        });
    });
    if let Some(e) = write_err {
        return Err(e).context("Failed to write --dump-scan output");
    }
    if let Some(mut out) = out {
        out.flush()?;
    }
    outcome.unresolved_ids = summary.unresolved_ids.len();
    let st = &summary.stats;
    say!(
        "[+] MFT join: {} slots, {} parsed, {} not file records, {} bad fixup, {} malformed",
        st.slots,
        st.parsed,
        st.not_file_records,
        st.bad_fixup,
        st.malformed
    );
    if sds.is_some() {
        say!(
            "[+] Security ids: {} distinct in use, {} unresolved in $SDS, {} records without id",
            summary.security_id_use.len(),
            summary.unresolved_ids.len(),
            summary.without_security_id
        );
    }
    if bitmap.is_some() {
        for (status, n) in &summary.deleted_by_status {
            say!("[+] Deleted records, {}: {}", status.label(), n);
        }
    }
    Ok(outcome)
}

fn print_reason_stats(records: &[usn::UsnRecord]) {
    let mut buf: Vec<u8> = Vec::new();
    crate::output::stats::write_reason_stats(records, &mut buf).ok();
    for line in String::from_utf8_lossy(&buf).lines() {
        say!("{line}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn i30_flag_takes_a_path() {
        let cli = Cli::try_parse_from(["ntfs-mode", "-j", "test.bin", "--i30", "dir.i30"]).unwrap();
        assert_eq!(cli.i30.as_deref(), Some(std::path::Path::new("dir.i30")));
        let none = Cli::try_parse_from(["ntfs-mode", "-j", "test.bin"]).unwrap();
        assert!(none.i30.is_none());
    }

    #[test]
    fn test_cli_accepts_body_flag() {
        let cli =
            Cli::try_parse_from(["ntfs-mode", "-j", "test.bin", "--body", "out.body"]).unwrap();
        assert_eq!(cli.body, Some(PathBuf::from("out.body")));
    }

    #[test]
    fn test_cli_accepts_tln_flag() {
        let cli = Cli::try_parse_from(["ntfs-mode", "-j", "test.bin", "--tln", "out.tln"]).unwrap();
        assert_eq!(cli.tln, Some(PathBuf::from("out.tln")));
    }

    #[test]
    fn test_cli_accepts_xml_flag() {
        let cli = Cli::try_parse_from(["ntfs-mode", "-j", "test.bin", "--xml", "out.xml"]).unwrap();
        assert_eq!(cli.xml, Some(PathBuf::from("out.xml")));
    }

    #[test]
    fn test_cli_all_output_formats_simultaneously() {
        let cli = Cli::try_parse_from([
            "ntfs-mode",
            "-j",
            "test.bin",
            "--csv",
            "a.csv",
            "--jsonl",
            "a.jsonl",
            "--sqlite",
            "a.db",
            "--body",
            "a.body",
            "--tln",
            "a.tln",
            "--xml",
            "a.xml",
        ])
        .unwrap();
        assert!(cli.csv.is_some());
        assert!(cli.jsonl.is_some());
        assert!(cli.sqlite.is_some());
        assert!(cli.body.is_some());
        assert!(cli.tln.is_some());
        assert!(cli.xml.is_some());
    }

    #[test]
    fn test_cli_no_output_formats_is_valid() {
        let cli = Cli::try_parse_from(["ntfs-mode", "-j", "test.bin"]).unwrap();
        assert!(cli.body.is_none());
        assert!(cli.tln.is_none());
        assert!(cli.xml.is_none());
    }

    // ─── --image CLI tests ──────────────────────────────────────────────────

    #[test]
    fn test_cli_accepts_image_flag() {
        let cli = Cli::try_parse_from(["ntfs-mode", "--image", "evidence.E01", "--csv", "out.csv"])
            .unwrap();
        assert_eq!(cli.image, Some(PathBuf::from("evidence.E01")));
        assert!(cli.journal.is_none());
    }

    #[test]
    fn test_cli_image_short_flag() {
        let cli =
            Cli::try_parse_from(["ntfs-mode", "-i", "evidence.E01", "--csv", "out.csv"]).unwrap();
        assert_eq!(cli.image, Some(PathBuf::from("evidence.E01")));
    }

    #[test]
    fn test_cli_image_with_output_dir() {
        let cli = Cli::try_parse_from([
            "ntfs-mode",
            "--image",
            "evidence.E01",
            "--output-dir",
            "/tmp/artifacts",
            "--csv",
            "out.csv",
        ])
        .unwrap();
        assert_eq!(cli.image, Some(PathBuf::from("evidence.E01")));
        assert_eq!(cli.output_dir, Some(PathBuf::from("/tmp/artifacts")));
    }

    #[test]
    fn test_cli_image_conflicts_with_journal() {
        let result =
            Cli::try_parse_from(["ntfs-mode", "--image", "evidence.E01", "-j", "journal.bin"]);
        assert!(result.is_err());
    }

    #[test]
    fn test_cli_image_conflicts_with_mft() {
        let result = Cli::try_parse_from(["ntfs-mode", "--image", "evidence.E01", "-m", "mft.bin"]);
        assert!(result.is_err());
    }

    #[test]
    fn test_cli_output_dir_parses_with_journal() {
        // --output-dir parses successfully with --journal (runtime validation rejects it)
        let cli = Cli::try_parse_from([
            "ntfs-mode",
            "-j",
            "test.bin",
            "--output-dir",
            "/tmp/artifacts",
        ])
        .unwrap();
        // Validation would reject at runtime: --output-dir requires --image
        assert!(cli.output_dir.is_some());
        assert!(cli.image.is_none());
    }

    #[test]
    fn test_cli_requires_journal_or_image() {
        let result = Cli::try_parse_from(["ntfs-mode", "--csv", "out.csv"]);
        assert!(result.is_err());
    }

    // ─── --carve-unallocated CLI tests ──────────────────────────────────────

    #[test]
    fn test_cli_accepts_carve_unallocated_with_image() {
        let cli = Cli::try_parse_from([
            "ntfs-mode",
            "--image",
            "evidence.E01",
            "--carve-unallocated",
            "--csv",
            "out.csv",
        ])
        .unwrap();
        assert!(cli.carve_unallocated);
        assert!(cli.image.is_some());
    }

    #[test]
    fn test_cli_carve_unallocated_defaults_false() {
        let cli = Cli::try_parse_from(["ntfs-mode", "-j", "test.bin", "--csv", "out.csv"]).unwrap();
        assert!(!cli.carve_unallocated);
    }

    // ─── --report CLI tests ────────────────────────────────────────────────

    #[test]
    fn test_cli_accepts_report_flag() {
        let cli =
            Cli::try_parse_from(["ntfs-mode", "-j", "$J", "--report", "triage.html"]).unwrap();
        assert_eq!(cli.report.unwrap().to_str().unwrap(), "triage.html");
    }

    #[test]
    fn test_cli_report_with_image_and_carve() {
        let cli = Cli::try_parse_from([
            "ntfs-mode",
            "--image",
            "evidence.E01",
            "--carve-unallocated",
            "--report",
            "triage.html",
        ])
        .unwrap();
        assert!(cli.report.is_some());
        assert!(cli.carve_unallocated);
    }

    #[test]
    fn test_cli_report_alongside_other_outputs() {
        let cli = Cli::try_parse_from([
            "ntfs-mode",
            "-j",
            "test.bin",
            "--csv",
            "out.csv",
            "--report",
            "triage.html",
        ])
        .unwrap();
        assert!(cli.csv.is_some());
        assert!(cli.report.is_some());
    }

    // ─── Pipeline integration tests ──────────────────────────────────────

    /// Build a minimal USN V2 record in binary format.
    fn build_v2_record_bytes(
        entry: u64,
        seq: u16,
        parent: u64,
        parent_seq: u16,
        usn_offset: i64,
        reason: u32,
        name: &str,
    ) -> Vec<u8> {
        let name_utf16: Vec<u16> = name.encode_utf16().collect();
        let name_bytes_len = name_utf16.len() * 2;
        let record_len = 0x3C + name_bytes_len;
        let aligned_len = (record_len + 7) & !7;
        let mut buf = vec![0u8; aligned_len];
        buf[0..4].copy_from_slice(&(record_len as u32).to_le_bytes());
        buf[4..6].copy_from_slice(&2u16.to_le_bytes());
        let file_ref = entry | ((seq as u64) << 48);
        buf[0x08..0x10].copy_from_slice(&file_ref.to_le_bytes());
        let parent_ref = parent | ((parent_seq as u64) << 48);
        buf[0x10..0x18].copy_from_slice(&parent_ref.to_le_bytes());
        buf[0x18..0x20].copy_from_slice(&usn_offset.to_le_bytes());
        let ts: i64 = 133_500_480_000_000_000;
        buf[0x20..0x28].copy_from_slice(&ts.to_le_bytes());
        buf[0x28..0x2C].copy_from_slice(&reason.to_le_bytes());
        buf[0x34..0x38].copy_from_slice(&0x20u32.to_le_bytes());
        buf[0x38..0x3A].copy_from_slice(&(name_bytes_len as u16).to_le_bytes());
        buf[0x3A..0x3C].copy_from_slice(&0x3Cu16.to_le_bytes());
        for (i, &ch) in name_utf16.iter().enumerate() {
            let off = 0x3C + i * 2;
            buf[off..off + 2].copy_from_slice(&ch.to_le_bytes());
        }
        buf
    }

    /// Create a synthetic $UsnJrnl:$J file with known records.
    fn create_synthetic_journal(dir: &std::path::Path) -> PathBuf {
        let mut data = Vec::new();
        data.extend_from_slice(&build_v2_record_bytes(
            100, 1, 5, 1, 1000, 0x100, "test.txt",
        ));
        data.extend_from_slice(&build_v2_record_bytes(100, 1, 5, 1, 2000, 0x02, "test.txt"));
        data.extend_from_slice(&build_v2_record_bytes(200, 1, 5, 1, 3000, 0x200, "old.log"));
        data.extend_from_slice(&build_v2_record_bytes(
            300,
            1,
            5,
            1,
            4000,
            0x1000,
            "moved.exe",
        ));
        data.extend_from_slice(&build_v2_record_bytes(
            400,
            1,
            5,
            1,
            5000,
            0x800 | 0x8000,
            "secure.dll",
        ));
        let path = dir.join("$UsnJrnl");
        std::fs::write(&path, &data).unwrap();
        path
    }

    /// Build a minimal valid 1024-byte MFT FILE entry (mostly zeros).
    /// The `mft` crate needs `total_entry_size` (offset 0x1C) != 0 to avoid
    /// divide-by-zero in `MftParser::from_buffer`.
    fn build_mft_entry_bytes() -> Vec<u8> {
        let mut entry = vec![0u8; 1024];
        // "FILE" signature
        entry[0..4].copy_from_slice(b"FILE");
        // USA offset = 0x30
        entry[4..6].copy_from_slice(&0x0030u16.to_le_bytes());
        // USA size = 3 (1 fixup value + 2 sector fixup entries)
        entry[6..8].copy_from_slice(&0x0003u16.to_le_bytes());
        // Sequence number = 1 at offset 0x10
        entry[0x10..0x12].copy_from_slice(&1u16.to_le_bytes());
        // First attribute offset = 0x38 at offset 0x14
        entry[0x14..0x16].copy_from_slice(&0x0038u16.to_le_bytes());
        // Flags = 0x01 (IN_USE) at offset 0x16
        entry[0x16..0x18].copy_from_slice(&0x0001u16.to_le_bytes());
        // Used entry size at offset 0x18
        entry[0x18..0x1C].copy_from_slice(&0x0040u32.to_le_bytes());
        // Total entry size = 1024 at offset 0x1C (CRITICAL)
        entry[0x1C..0x20].copy_from_slice(&0x0400u32.to_le_bytes());
        // End-of-attributes marker at first attribute offset
        entry[0x38..0x3C].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        // USA and sector endings are all zeros → fixups match trivially
        entry
    }

    /// Create a minimal $MFT with one valid FILE entry (rest are zero entries).
    fn create_synthetic_mft(dir: &std::path::Path) -> PathBuf {
        let mut data = build_mft_entry_bytes();
        // Pad with 3 more zero entries (4096 total = 4 × 1024)
        data.resize(4 * 1024, 0);
        let path = dir.join("$MFT");
        std::fs::write(&path, &data).unwrap();
        path
    }

    /// Create a minimal $MFTMirr matching the synthetic MFT.
    /// If `tampered`, one byte in the first entry differs.
    fn create_synthetic_mftmirr(dir: &std::path::Path, tampered: bool) -> PathBuf {
        let mut data = build_mft_entry_bytes();
        data.resize(4 * 1024, 0);
        if tampered {
            // Flip a byte inside the first entry (but not the header fields
            // that would break parsing) to trigger mismatch detection
            data[0x100] = 0xFF;
        }
        let path = dir.join("$MFTMirr");
        std::fs::write(&path, &data).unwrap();
        path
    }

    /// Create a minimal $LogFile (no RCRD pages → empty extraction).
    fn create_synthetic_logfile(dir: &std::path::Path) -> PathBuf {
        let data = vec![0u8; 2 * 4096];
        let path = dir.join("$LogFile");
        std::fs::write(&path, &data).unwrap();
        path
    }

    /// Create a $LogFile with an RCRD page containing a ghost USN record.
    fn create_logfile_with_ghost(dir: &std::path::Path) -> PathBuf {
        let mut data = vec![0u8; 4096];
        // RCRD page signature
        data[0..4].copy_from_slice(b"RCRD");
        // page_lsn at offset 0x18
        data[0x18..0x20].copy_from_slice(&55555u64.to_le_bytes());
        // Data area starts at RCRD_DATA_OFFSET (0x40).
        // Build a fake log record header so extract_from_rcrd_page processes it.
        let data_offset = 0x40;
        // this_lsn at record+0x00
        data[data_offset..data_offset + 8].copy_from_slice(&55555u64.to_le_bytes());
        // client_data_length at record+0x18
        let ghost_rec = build_v2_record_bytes(500, 1, 5, 1, 99999, 0x100, "ghost.txt");
        let ghost_len = ghost_rec.len();
        data[data_offset + 0x18..data_offset + 0x1C]
            .copy_from_slice(&(ghost_len as u32).to_le_bytes());
        // redo_offset at record+0x34 (relative to record+0x30)
        let redo_rel_offset = 0x10u16; // 16 bytes past record+0x30
        data[data_offset + 0x34..data_offset + 0x36]
            .copy_from_slice(&redo_rel_offset.to_le_bytes());
        // redo_length at record+0x36
        data[data_offset + 0x36..data_offset + 0x38]
            .copy_from_slice(&(ghost_len as u16).to_le_bytes());
        // Place the ghost USN record at record+0x30+redo_offset = record+0x40
        let ghost_start = data_offset + 0x30 + redo_rel_offset as usize;
        if ghost_start + ghost_len <= data.len() {
            data[ghost_start..ghost_start + ghost_len].copy_from_slice(&ghost_rec);
        }
        let path = dir.join("$LogFile");
        std::fs::write(&path, &data).unwrap();
        path
    }

    // ─── run() tests ─────────────────────────────────────────────────────

    #[test]
    fn test_run_csv_output() {
        let tmp = tempfile::tempdir().unwrap();
        let journal = create_synthetic_journal(tmp.path());
        let csv_out = tmp.path().join("out.csv");
        let cli = Cli::try_parse_from([
            "ntfs-mode",
            "-j",
            journal.to_str().unwrap(),
            "--csv",
            csv_out.to_str().unwrap(),
        ])
        .unwrap();
        run(cli).unwrap();
        let content = std::fs::read_to_string(&csv_out).unwrap();
        assert!(content.contains("test.txt"));
        assert!(content.contains("old.log"));
    }

    #[test]
    fn test_run_jsonl_output() {
        let tmp = tempfile::tempdir().unwrap();
        let journal = create_synthetic_journal(tmp.path());
        let out = tmp.path().join("out.jsonl");
        let cli = Cli::try_parse_from([
            "ntfs-mode",
            "-j",
            journal.to_str().unwrap(),
            "--jsonl",
            out.to_str().unwrap(),
        ])
        .unwrap();
        run(cli).unwrap();
        let content = std::fs::read_to_string(&out).unwrap();
        assert!(content.contains("test.txt"));
    }

    #[test]
    fn test_run_body_output() {
        let tmp = tempfile::tempdir().unwrap();
        let journal = create_synthetic_journal(tmp.path());
        let out = tmp.path().join("out.body");
        let cli = Cli::try_parse_from([
            "ntfs-mode",
            "-j",
            journal.to_str().unwrap(),
            "--body",
            out.to_str().unwrap(),
        ])
        .unwrap();
        run(cli).unwrap();
        let content = std::fs::read_to_string(&out).unwrap();
        // bodyfile: 0|path|entry|...
        assert!(content.contains("test.txt"));
    }

    #[test]
    fn test_run_tln_output() {
        let tmp = tempfile::tempdir().unwrap();
        let journal = create_synthetic_journal(tmp.path());
        let out = tmp.path().join("out.tln");
        let cli = Cli::try_parse_from([
            "ntfs-mode",
            "-j",
            journal.to_str().unwrap(),
            "--tln",
            out.to_str().unwrap(),
        ])
        .unwrap();
        run(cli).unwrap();
        let content = std::fs::read_to_string(&out).unwrap();
        assert!(content.contains("USN"));
    }

    #[test]
    fn test_run_xml_output() {
        let tmp = tempfile::tempdir().unwrap();
        let journal = create_synthetic_journal(tmp.path());
        let out = tmp.path().join("out.xml");
        let cli = Cli::try_parse_from([
            "ntfs-mode",
            "-j",
            journal.to_str().unwrap(),
            "--xml",
            out.to_str().unwrap(),
        ])
        .unwrap();
        run(cli).unwrap();
        let content = std::fs::read_to_string(&out).unwrap();
        assert!(content.contains("<usnjrnl>"));
        assert!(content.contains("test.txt"));
    }

    #[test]
    fn test_run_sqlite_output() {
        let tmp = tempfile::tempdir().unwrap();
        let journal = create_synthetic_journal(tmp.path());
        let out = tmp.path().join("out.db");
        let cli = Cli::try_parse_from([
            "ntfs-mode",
            "-j",
            journal.to_str().unwrap(),
            "--sqlite",
            out.to_str().unwrap(),
        ])
        .unwrap();
        run(cli).unwrap();
        assert!(out.exists());
        assert!(std::fs::metadata(&out).unwrap().len() > 0);
    }

    #[test]
    fn test_run_report_output() {
        let tmp = tempfile::tempdir().unwrap();
        let journal = create_synthetic_journal(tmp.path());
        let out = tmp.path().join("report.html");
        let cli = Cli::try_parse_from([
            "ntfs-mode",
            "-j",
            journal.to_str().unwrap(),
            "--report",
            out.to_str().unwrap(),
        ])
        .unwrap();
        run(cli).unwrap();
        let content = std::fs::read_to_string(&out).unwrap();
        assert!(content.contains("<!DOCTYPE html>"));
        assert!(content.contains("NTFS Artefact Triage Report"));
        assert!(content.contains("None were provided for this run."));
    }

    #[test]
    fn test_run_report_carries_case_details_and_hashes() {
        let tmp = tempfile::tempdir().unwrap();
        let journal = create_synthetic_journal(tmp.path());
        let out = tmp.path().join("report.html");
        let cli = Cli::try_parse_from([
            "ntfs-mode",
            "-j",
            journal.to_str().unwrap(),
            "--report",
            out.to_str().unwrap(),
            "--case-evidence",
            "EXH-<1>",
            "--case-examiner",
            "G. Drew",
            "--hash-sha256",
            "abc123",
        ])
        .unwrap();
        run(cli).unwrap();
        let html = std::fs::read_to_string(&out).unwrap();
        assert!(html.contains("EXH-&lt;1&gt;"));
        assert!(!html.contains("EXH-<1>"));
        assert!(html.contains("G. Drew"));
        assert!(html.contains("abc123"));
        assert!(html.contains("does not compute or verify"));
    }

    #[test]
    fn test_case_and_hash_flags_need_a_report() {
        // Checked in run() (after presets expand), not by clap, so parsing succeeds.
        for flag in ["--case-notes", "--case-evidence", "--hash-md5"] {
            let cli = Cli::try_parse_from(["ntfs-mode", "-j", "$J", flag, "x"]).unwrap();
            let err = check_report_options(&cli).unwrap_err().to_string();
            assert!(err.contains("--report"), "{flag}: {err}");
        }
        assert!(Cli::try_parse_from([
            "ntfs-mode",
            "-j",
            "$J",
            "--report",
            "r.html",
            "--case-notes",
            "x"
        ])
        .is_ok());
    }

    #[test]
    fn test_run_all_outputs_simultaneously() {
        let tmp = tempfile::tempdir().unwrap();
        let journal = create_synthetic_journal(tmp.path());
        let cli = Cli::try_parse_from([
            "ntfs-mode",
            "-j",
            journal.to_str().unwrap(),
            "--csv",
            tmp.path().join("o.csv").to_str().unwrap(),
            "--jsonl",
            tmp.path().join("o.jsonl").to_str().unwrap(),
            "--body",
            tmp.path().join("o.body").to_str().unwrap(),
            "--tln",
            tmp.path().join("o.tln").to_str().unwrap(),
            "--xml",
            tmp.path().join("o.xml").to_str().unwrap(),
            "--sqlite",
            tmp.path().join("o.db").to_str().unwrap(),
            "--report",
            tmp.path().join("o.html").to_str().unwrap(),
        ])
        .unwrap();
        run(cli).unwrap();
        assert!(tmp.path().join("o.csv").exists());
        assert!(tmp.path().join("o.jsonl").exists());
        assert!(tmp.path().join("o.body").exists());
        assert!(tmp.path().join("o.tln").exists());
        assert!(tmp.path().join("o.xml").exists());
        assert!(tmp.path().join("o.db").exists());
        assert!(tmp.path().join("o.html").exists());
    }

    #[test]
    fn test_run_no_output_format() {
        let tmp = tempfile::tempdir().unwrap();
        let journal = create_synthetic_journal(tmp.path());
        let cli = Cli::try_parse_from(["ntfs-mode", "-j", journal.to_str().unwrap()]).unwrap();
        // Should succeed — just parses and prints stats, no output file written
        run(cli).unwrap();
    }

    #[test]
    fn test_run_with_mft() {
        let tmp = tempfile::tempdir().unwrap();
        let journal = create_synthetic_journal(tmp.path());
        let mft = create_synthetic_mft(tmp.path());
        let out = tmp.path().join("out.csv");
        let cli = Cli::try_parse_from([
            "ntfs-mode",
            "-j",
            journal.to_str().unwrap(),
            "-m",
            mft.to_str().unwrap(),
            "--csv",
            out.to_str().unwrap(),
        ])
        .unwrap();
        run(cli).unwrap();
        assert!(out.exists());
    }

    #[test]
    fn test_run_with_mft_and_timestomping() {
        let tmp = tempfile::tempdir().unwrap();
        let journal = create_synthetic_journal(tmp.path());
        let mft = create_synthetic_mft(tmp.path());
        let out = tmp.path().join("out.csv");
        let cli = Cli::try_parse_from([
            "ntfs-mode",
            "-j",
            journal.to_str().unwrap(),
            "-m",
            mft.to_str().unwrap(),
            "--detect-timestomping",
            "--csv",
            out.to_str().unwrap(),
        ])
        .unwrap();
        run(cli).unwrap();
    }

    #[test]
    fn test_run_with_mftmirr_consistent() {
        let tmp = tempfile::tempdir().unwrap();
        let journal = create_synthetic_journal(tmp.path());
        let mft = create_synthetic_mft(tmp.path());
        let mftmirr = create_synthetic_mftmirr(tmp.path(), false);
        let out = tmp.path().join("out.csv");
        let cli = Cli::try_parse_from([
            "ntfs-mode",
            "-j",
            journal.to_str().unwrap(),
            "-m",
            mft.to_str().unwrap(),
            "--mftmirr",
            mftmirr.to_str().unwrap(),
            "--csv",
            out.to_str().unwrap(),
        ])
        .unwrap();
        run(cli).unwrap();
    }

    #[test]
    fn test_run_with_mftmirr_inconsistent() {
        let tmp = tempfile::tempdir().unwrap();
        let journal = create_synthetic_journal(tmp.path());
        let mft = create_synthetic_mft(tmp.path());
        let mftmirr = create_synthetic_mftmirr(tmp.path(), true);
        let out = tmp.path().join("out.csv");
        let cli = Cli::try_parse_from([
            "ntfs-mode",
            "-j",
            journal.to_str().unwrap(),
            "-m",
            mft.to_str().unwrap(),
            "--mftmirr",
            mftmirr.to_str().unwrap(),
            "--csv",
            out.to_str().unwrap(),
        ])
        .unwrap();
        run(cli).unwrap();
    }

    #[test]
    fn test_run_with_logfile() {
        let tmp = tempfile::tempdir().unwrap();
        let journal = create_synthetic_journal(tmp.path());
        let mft = create_synthetic_mft(tmp.path());
        let logfile = create_synthetic_logfile(tmp.path());
        let out = tmp.path().join("out.csv");
        let cli = Cli::try_parse_from([
            "ntfs-mode",
            "-j",
            journal.to_str().unwrap(),
            "-m",
            mft.to_str().unwrap(),
            "--logfile",
            logfile.to_str().unwrap(),
            "--csv",
            out.to_str().unwrap(),
        ])
        .unwrap();
        run(cli).unwrap();
    }

    #[test]
    fn test_run_with_logfile_ghost_records() {
        let tmp = tempfile::tempdir().unwrap();
        let journal = create_synthetic_journal(tmp.path());
        let mft = create_synthetic_mft(tmp.path());
        let logfile = create_logfile_with_ghost(tmp.path());
        let report = tmp.path().join("report.html");
        let cli = Cli::try_parse_from([
            "ntfs-mode",
            "-j",
            journal.to_str().unwrap(),
            "-m",
            mft.to_str().unwrap(),
            "--logfile",
            logfile.to_str().unwrap(),
            "--report",
            report.to_str().unwrap(),
        ])
        .unwrap();
        run(cli).unwrap();
        // If ghost records were found, the report should contain them
        let html = std::fs::read_to_string(&report).unwrap();
        assert!(html.contains("<!DOCTYPE html>"));
    }

    #[test]
    fn test_cli_findings_flags_parse_and_count_as_output() {
        let cli = Cli::try_parse_from([
            "ntfs-mode",
            "-j",
            "j.bin",
            "--findings",
            "f.jsonl",
            "--findings-text",
            "f.txt",
        ])
        .unwrap();
        assert!(cli.findings.is_some() && cli.findings_text.is_some());
        assert!(has_output(&cli));
        let only_dump =
            Cli::try_parse_from(["ntfs-mode", "-j", "j.bin", "--dump-scan", "d.jsonl"]).unwrap();
        assert!(has_output(&only_dump));
    }

    #[test]
    fn test_cli_findings_needs_a_value() {
        assert!(Cli::try_parse_from(["ntfs-mode", "-j", "j.bin", "--findings"]).is_err());
    }

    fn run_findings(tmp: &std::path::Path, mirror_bad: bool, tag: &str) -> (String, String) {
        let journal = create_synthetic_journal(tmp);
        let mft = create_synthetic_mft(tmp);
        let mftmirr = create_synthetic_mftmirr(tmp, mirror_bad);
        let logfile = create_logfile_with_ghost(tmp);
        let json = tmp.join(format!("{tag}.jsonl"));
        let text = tmp.join(format!("{tag}.txt"));
        let cli = Cli::try_parse_from([
            "ntfs-mode",
            "-j",
            journal.to_str().unwrap(),
            "-m",
            mft.to_str().unwrap(),
            "--mftmirr",
            mftmirr.to_str().unwrap(),
            "--logfile",
            logfile.to_str().unwrap(),
            "--findings",
            json.to_str().unwrap(),
            "--findings-text",
            text.to_str().unwrap(),
        ])
        .unwrap();
        run(cli).unwrap();
        (
            std::fs::read_to_string(json).unwrap(),
            std::fs::read_to_string(text).unwrap(),
        )
    }

    #[test]
    fn test_run_findings_has_header_window_summary_and_unread_artefacts() {
        let tmp = tempfile::tempdir().unwrap();
        let (json, text) = run_findings(tmp.path(), false, "a");
        let lines: Vec<&str> = json.lines().collect();
        assert!(lines.first().unwrap().contains("\"record\":\"run\""));
        assert!(lines.last().unwrap().contains("\"record\":\"summary\""));
        assert!(json.contains("\"category\":\"usnjrnl.window\""));
        assert!(json.contains("\"category\":\"mftmirr.consistency\""));
        assert!(json.contains("\"consistent\":true"));
        // Direct input supplies no $Secure or $Bitmap, and the file says so.
        assert!(json.contains("\"$Secure\":{\"read\":false,\"reason\":\"not supplied\"}"));
        assert!(json.contains("\"$Bitmap\":{\"read\":false"));
        assert!(text.contains("FINDINGS"));
        assert!(text.contains("NOT READ"));
    }

    #[test]
    fn test_run_findings_reports_a_mirror_mismatch() {
        let tmp = tempfile::tempdir().unwrap();
        let (json, _) = run_findings(tmp.path(), true, "b");
        assert!(json.contains("\"consistent\":false"));
        assert!(json.contains("$MFTMirr does not match $MFT"));
    }

    #[test]
    fn test_run_findings_has_a_timestomp_summary_without_the_flag() {
        let tmp = tempfile::tempdir().unwrap();
        let (json, _) = run_findings(tmp.path(), false, "s");
        assert!(json.contains("\"category\":\"mft.timestomp_summary\""));
        assert!(json.contains("\"each_entry_listed\":false"));
        assert!(!json.contains("\"category\":\"mft.timestomp_indicator\""));
    }

    #[test]
    fn test_run_findings_has_a_whole_second_summary_with_an_mft() {
        let tmp = tempfile::tempdir().unwrap();
        let (json, _) = run_findings(tmp.path(), false, "w");
        assert!(json.contains("\"category\":\"mft.timestomp_precision_summary\""));
        assert!(json.contains("\"entries_matching\":"));
        // Without --detect-timestomping there is no finding per entry.
        assert!(!json.contains("\"category\":\"mft.timestomp_precision\""));
    }

    #[test]
    fn test_run_findings_flag_marks_the_summary_as_listed() {
        let tmp = tempfile::tempdir().unwrap();
        let journal = create_synthetic_journal(tmp.path());
        let mft = create_synthetic_mft(tmp.path());
        let out = tmp.path().join("t.jsonl");
        let cli = Cli::try_parse_from([
            "ntfs-mode",
            "-j",
            journal.to_str().unwrap(),
            "-m",
            mft.to_str().unwrap(),
            "--detect-timestomping",
            "--findings",
            out.to_str().unwrap(),
        ])
        .unwrap();
        run(cli).unwrap();
        let json = std::fs::read_to_string(out).unwrap();
        assert!(json.contains("\"category\":\"mft.timestomp_summary\""));
        assert!(json.contains("\"each_entry_listed\":true"));
    }

    #[test]
    fn test_run_findings_output_is_identical_between_runs() {
        let tmp = tempfile::tempdir().unwrap();
        let (json1, text1) = run_findings(tmp.path(), false, "c1");
        let (json2, text2) = run_findings(tmp.path(), false, "c2");
        assert_eq!(json1, json2);
        assert_eq!(text1, text2);
    }

    #[test]
    fn test_cli_bitmap_and_boot_rules() {
        assert_image_only_flag_rejected(
            &[
                "ntfs-mode",
                "--image",
                "x.E01",
                "--bitmap",
                "b.bin",
                "--boot",
                "boot.bin",
            ],
            "--bitmap",
        );
        let cli = Cli::try_parse_from(["ntfs-mode", "-j", "j.bin", "--bitmap", "b.bin"]).unwrap();
        let err = run(cli).unwrap_err().to_string();
        assert!(err.contains("--bitmap and --boot must be used together"));
        let cli = Cli::try_parse_from(["ntfs-mode", "-j", "j.bin", "--boot", "boot.bin"]).unwrap();
        assert!(run(cli).is_err());
    }

    /// --help says what the tool does and who wrote it, and ends with the project and license.
    #[test]
    fn test_help_names_the_author_and_what_the_tool_does() {
        use clap::CommandFactory;
        let mut cmd = Cli::command();
        let help = cmd.render_long_help().to_string();
        assert!(help.contains("Theophelus Chirambiwa, Midg.Inc Forensics"));
        assert!(help.contains("Project: https://github.com/GreyDrew/ntfs-mode"));
        assert!(help.contains("License: Apache-2.0"));
    }

    /// Every flag the CLI doc names exists, and every visible flag is in the doc.
    #[test]
    fn test_cli_doc_matches_the_cli() {
        use clap::CommandFactory;
        let doc = include_str!("../docs/CLI.md");
        let cmd = Cli::command();
        let mut real: std::collections::BTreeSet<String> =
            ["help".to_string(), "version".to_string()].into();
        for a in cmd.get_arguments() {
            real.extend(a.get_long().map(str::to_string));
            real.extend(
                a.get_all_aliases()
                    .into_iter()
                    .flatten()
                    .map(str::to_string),
            );
        }
        let bytes = doc.as_bytes();
        let mut documented = std::collections::BTreeSet::new();
        for i in 0..bytes.len().saturating_sub(2) {
            let prev_dash = i > 0 && bytes[i - 1] == b'-';
            if &bytes[i..i + 2] == b"--" && !prev_dash && bytes[i + 2].is_ascii_lowercase() {
                let name: String = doc[i + 2..]
                    .chars()
                    .take_while(|c| c.is_ascii_lowercase() || *c == '-' || c.is_ascii_digit())
                    .collect();
                documented.insert(name.trim_end_matches('-').to_string());
            }
        }
        for name in &documented {
            assert!(
                real.contains(name),
                "docs/CLI.md names --{name}, which does not exist"
            );
        }
        for a in cmd.get_arguments() {
            if let (Some(long), false) = (a.get_long(), a.is_hide_set()) {
                assert!(
                    documented.contains(long),
                    "docs/CLI.md does not document --{long}"
                );
            }
        }
    }

    #[test]
    fn test_run_with_report_and_mft() {
        let tmp = tempfile::tempdir().unwrap();
        let journal = create_synthetic_journal(tmp.path());
        let mft = create_synthetic_mft(tmp.path());
        let report = tmp.path().join("report.html");
        let cli = Cli::try_parse_from([
            "ntfs-mode",
            "-j",
            journal.to_str().unwrap(),
            "-m",
            mft.to_str().unwrap(),
            "--report",
            report.to_str().unwrap(),
        ])
        .unwrap();
        run(cli).unwrap();
        let html = std::fs::read_to_string(&report).unwrap();
        assert!(html.contains("<!DOCTYPE html>"));
    }

    #[test]
    fn test_run_validation_output_dir_without_image() {
        let tmp = tempfile::tempdir().unwrap();
        let journal = create_synthetic_journal(tmp.path());
        let cli = Cli::try_parse_from([
            "ntfs-mode",
            "-j",
            journal.to_str().unwrap(),
            "--output-dir",
            "/tmp/artifacts",
        ])
        .unwrap();
        let result = run(cli);
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("--output-dir can only be used with --image"));
    }

    #[test]
    fn test_run_validation_carve_without_image() {
        let tmp = tempfile::tempdir().unwrap();
        let journal = create_synthetic_journal(tmp.path());
        let cli = Cli::try_parse_from([
            "ntfs-mode",
            "-j",
            journal.to_str().unwrap(),
            "--carve-unallocated",
        ])
        .unwrap();
        let result = run(cli);
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("--carve-unallocated can only be used with --image"));
    }

    #[test]
    fn test_run_invalid_journal_path() {
        let cli = Cli::try_parse_from([
            "ntfs-mode",
            "-j",
            "/nonexistent/path/$UsnJrnl",
            "--csv",
            "/tmp/out.csv",
        ])
        .unwrap();
        let result = run(cli);
        assert!(result.is_err());
    }

    // ─── --partition / --list-partitions ─────────────────────────────────

    #[test]
    fn test_cli_accepts_partition_flag() {
        let cli =
            Cli::try_parse_from(["ntfs-mode", "-i", "evidence.E01", "--partition", "1"]).unwrap();
        assert_eq!(cli.partition, Some(1));
        assert!(!cli.list_partitions);
    }

    #[test]
    fn test_cli_partition_defaults_to_auto() {
        let cli = Cli::try_parse_from(["ntfs-mode", "-i", "evidence.E01"]).unwrap();
        assert_eq!(cli.partition, None);
    }

    /// An image-only flag combined with `-j` must be refused, either by clap or by `run`.
    #[test]
    fn test_cli_carve_scope_defaults_to_free() {
        let cli = Cli::try_parse_from(["ntfs-mode", "--image", "x.E01"]).unwrap();
        assert_eq!(cli.carve_scope, CarveScope::Free);
    }

    #[test]
    fn test_cli_carve_scope_all_parses() {
        let cli = Cli::try_parse_from([
            "ntfs-mode",
            "--image",
            "x.E01",
            "--carve-unallocated",
            "--carve-scope",
            "all",
        ])
        .unwrap();
        assert_eq!(cli.carve_scope, CarveScope::All);
    }

    #[test]
    fn test_cli_carve_scope_rejects_unknown_value() {
        assert!(
            Cli::try_parse_from(["ntfs-mode", "--image", "x.E01", "--carve-scope", "some"])
                .is_err()
        );
    }

    #[test]
    fn test_cli_sds_conflicts_with_image() {
        assert_image_only_flag_rejected(
            &["ntfs-mode", "--image", "x.E01", "--sds", "sds.bin"],
            "--sds",
        );
    }

    #[test]
    fn test_carve_ranges_all_scope_is_whole_partition() {
        assert!(carve_ranges_for(CarveScope::All, None, None).is_none());
    }

    #[test]
    fn test_carve_ranges_free_scope_without_bitmap_falls_back() {
        assert!(carve_ranges_for(CarveScope::Free, None, None).is_none());
    }

    fn assert_image_only_flag_rejected(args: &[&str], needle: &str) {
        match Cli::try_parse_from(args) {
            Err(_) => {} // clap refused it
            Ok(cli) => {
                let err = run(cli).unwrap_err().to_string();
                assert!(err.contains(needle), "unexpected error: {err}");
            }
        }
    }

    #[test]
    fn test_cli_partition_requires_image() {
        assert_image_only_flag_rejected(
            &["ntfs-mode", "-j", "test.bin", "--partition", "1"],
            "--partition",
        );
    }

    #[test]
    fn test_cli_accepts_list_partitions_flag() {
        let cli =
            Cli::try_parse_from(["ntfs-mode", "-i", "evidence.E01", "--list-partitions"]).unwrap();
        assert!(cli.list_partitions);
    }

    #[test]
    fn test_cli_list_partitions_requires_image() {
        assert_image_only_flag_rejected(
            &["ntfs-mode", "-j", "test.bin", "--list-partitions"],
            "--list-partitions",
        );
    }

    #[cfg(feature = "image")]
    #[test]
    fn test_run_list_partitions_on_unrecognised_raw_image() {
        // A raw image with no partition table and no NTFS volume is listed (empty),
        // not rejected as a bad EWF container.
        let tmp = tempfile::tempdir().unwrap();
        let img = tmp.path().join("blank.raw");
        std::fs::write(&img, vec![0u8; 8192]).unwrap();
        let cli = Cli::try_parse_from([
            "ntfs-mode",
            "-i",
            img.to_str().unwrap(),
            "--list-partitions",
        ])
        .unwrap();
        run(cli).unwrap();
    }

    #[cfg(feature = "image")]
    #[test]
    fn test_run_raw_image_without_ntfs_reports_no_partition() {
        // Raw images now reach partition discovery instead of failing on an EWF signature.
        let tmp = tempfile::tempdir().unwrap();
        let img = tmp.path().join("blank.raw");
        std::fs::write(&img, vec![0u8; 8192]).unwrap();
        let cli = Cli::try_parse_from(["ntfs-mode", "-i", img.to_str().unwrap()]).unwrap();
        let err = format!("{:#}", run(cli).unwrap_err());
        assert!(
            err.contains("No NTFS partition found"),
            "unexpected error: {err}"
        );
        assert!(!err.to_lowercase().contains("ewf signature"), "{err}");
    }

    #[cfg(feature = "image")]
    #[test]
    fn test_run_logical_evidence_container_is_explained() {
        let tmp = tempfile::tempdir().unwrap();
        let img = tmp.path().join("files.L01");
        let mut bytes = vec![0x4c, 0x56, 0x46, 0x09, 0x0d, 0x0a, 0xff, 0x00];
        bytes.extend_from_slice(&[0u8; 64]);
        std::fs::write(&img, bytes).unwrap();
        let cli = Cli::try_parse_from(["ntfs-mode", "-i", img.to_str().unwrap()]).unwrap();
        let err = format!("{:#}", run(cli).unwrap_err());
        assert!(err.contains("logical"), "unexpected error: {err}");
    }

    #[cfg(not(feature = "image"))]
    #[test]
    fn test_run_list_partitions_without_image_feature() {
        let cli =
            Cli::try_parse_from(["ntfs-mode", "-i", "evidence.E01", "--list-partitions"]).unwrap();
        let err = run(cli).unwrap_err().to_string();
        assert!(err.contains("'image' feature"), "unexpected error: {err}");
    }

    // ─── --quiet / --json-status / --timing / --tree / presets ─────────────

    fn tree_string(paths: &[&str]) -> String {
        let mut out = Vec::new();
        write_tree(paths.iter().copied(), &mut out).unwrap();
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn test_cli_quiet_short_and_long() {
        let a = Cli::try_parse_from(["ntfs-mode", "-j", "j.bin", "-q", "--csv", "o.csv"]).unwrap();
        let b =
            Cli::try_parse_from(["ntfs-mode", "-j", "j.bin", "--quiet", "--csv", "o.csv"]).unwrap();
        assert!(a.quiet && b.quiet);
        let c = Cli::try_parse_from(["ntfs-mode", "-j", "j.bin"]).unwrap();
        assert!(!c.quiet && !c.json_status && !c.timing);
    }

    #[test]
    fn test_cli_json_status_timing_tree_parse() {
        let cli = Cli::try_parse_from([
            "ntfs-mode",
            "-j",
            "j.bin",
            "--json-status",
            "--timing",
            "--tree",
            "paths.txt",
        ])
        .unwrap();
        assert!(cli.json_status && cli.timing);
        assert_eq!(cli.tree, Some(PathBuf::from("paths.txt")));
    }

    #[test]
    fn test_cli_short_aliases() {
        let cli =
            Cli::try_parse_from(["ntfs-mode", "-i", "e.E01", "--carve", "--timestomp"]).unwrap();
        assert!(cli.carve_unallocated && cli.detect_timestomping);
        let cli = Cli::try_parse_from(["ntfs-mode", "-i", "e.E01", "--quick"]).unwrap();
        assert!(cli.quick_scan);
        let cli = Cli::try_parse_from(["ntfs-mode", "-i", "e.E01", "--deep"]).unwrap();
        assert!(cli.deep_scan);
    }

    #[test]
    fn test_cli_old_long_names_still_work() {
        let cli = Cli::try_parse_from([
            "ntfs-mode",
            "-i",
            "e.E01",
            "--carve-unallocated",
            "--detect-timestomping",
        ])
        .unwrap();
        assert!(cli.carve_unallocated && cli.detect_timestomping);
    }

    #[test]
    fn test_cli_include_implausible_defaults_off_and_parses() {
        let off = Cli::try_parse_from(["ntfs-mode", "-j", "j.bin"]).unwrap();
        assert!(!off.include_implausible);
        let on =
            Cli::try_parse_from(["ntfs-mode", "-j", "j.bin", "--include-implausible"]).unwrap();
        assert!(on.include_implausible);
    }

    #[test]
    fn test_cli_presets_require_image_and_exclude_each_other() {
        assert_image_only_flag_rejected(&["ntfs-mode", "-j", "j.bin", "--quick-scan"], "--image");
        assert_image_only_flag_rejected(&["ntfs-mode", "-j", "j.bin", "--deep-scan"], "--image");
        assert!(
            Cli::try_parse_from(["ntfs-mode", "-i", "e.E01", "--quick-scan", "--deep-scan"])
                .is_err()
        );
    }

    #[test]
    fn test_apply_presets_quick_sets_default_report() {
        let mut cli =
            Cli::try_parse_from(["ntfs-mode", "-i", "/cases/e.E01", "--quick-scan"]).unwrap();
        apply_presets(&mut cli);
        assert_eq!(cli.report, Some(PathBuf::from("e.E01.triage.html")));
        assert!(!cli.carve_unallocated && !cli.detect_timestomping);
    }

    #[test]
    fn test_apply_presets_keeps_explicit_report() {
        let mut cli = Cli::try_parse_from([
            "ntfs-mode",
            "-i",
            "e.E01",
            "--quick-scan",
            "--report",
            "mine.html",
        ])
        .unwrap();
        apply_presets(&mut cli);
        assert_eq!(cli.report, Some(PathBuf::from("mine.html")));
    }

    #[test]
    fn test_apply_presets_deep_enables_carving_and_timestomping() {
        let mut cli = Cli::try_parse_from(["ntfs-mode", "-i", "e.E01", "--deep-scan"]).unwrap();
        apply_presets(&mut cli);
        assert!(cli.carve_unallocated && cli.detect_timestomping);
        assert_eq!(cli.report, Some(PathBuf::from("e.E01.triage.html")));
    }

    #[test]
    fn test_apply_presets_without_preset_changes_nothing() {
        let mut cli = Cli::try_parse_from(["ntfs-mode", "-i", "e.E01"]).unwrap();
        apply_presets(&mut cli);
        assert!(cli.report.is_none() && !cli.carve_unallocated && !cli.detect_timestomping);
    }

    #[test]
    fn test_has_output_counts_tree() {
        let none = Cli::try_parse_from(["ntfs-mode", "-j", "j.bin"]).unwrap();
        assert!(!has_output(&none));
        let tree = Cli::try_parse_from(["ntfs-mode", "-j", "j.bin", "--tree", "t.txt"]).unwrap();
        assert!(has_output(&tree));
    }

    #[test]
    fn test_run_quiet_without_output_is_rejected() {
        let cli = Cli::try_parse_from(["ntfs-mode", "-j", "does-not-exist.bin", "-q"]).unwrap();
        let err = run(cli).unwrap_err().to_string();
        assert!(err.contains("--quiet"), "unexpected error: {err}");
        assert!(err.contains("--findings-text"), "list is incomplete: {err}");
        // The guard restores the thread's previous setting when the run ends.
        assert!(!QUIET.with(std::cell::Cell::get));
    }

    #[test]
    fn test_quiet_is_per_thread_and_restored() {
        let _g = QuietGuard::set(true);
        assert!(QUIET.with(std::cell::Cell::get));
        std::thread::spawn(|| assert!(!QUIET.with(std::cell::Cell::get)))
            .join()
            .unwrap();
        drop(_g);
        assert!(!QUIET.with(std::cell::Cell::get));
    }

    #[test]
    fn test_artefact_gap_reason_distinguishes_absent_from_unreadable() {
        assert_eq!(ArtefactGap::Absent.reason("not supplied"), "not supplied");
        assert_eq!(ArtefactGap::Loaded.reason("not supplied"), "not supplied");
        assert_eq!(
            ArtefactGap::Unreadable.reason("not supplied"),
            "present but could not be read or parsed"
        );
    }

    #[test]
    fn test_load_security_index_reports_the_gap() {
        assert_eq!(load_security_index(None).1, ArtefactGap::Absent);
        let missing = std::path::Path::new("definitely-not-here.sds");
        let (idx, gap) = load_security_index(Some(missing));
        assert!(idx.is_none());
        assert_eq!(gap, ArtefactGap::Unreadable);
    }

    #[test]
    fn test_load_cluster_bitmap_reports_the_gap() {
        assert_eq!(load_cluster_bitmap(None, None).1, ArtefactGap::Absent);
        let some_path = std::path::Path::new("definitely-not-here.bitmap");
        let (bm, gap) = load_cluster_bitmap(Some(some_path), None);
        assert!(bm.is_none());
        assert_eq!(gap, ArtefactGap::Unreadable);
    }

    #[test]
    fn test_detect_timestomping_without_mft_is_rejected() {
        let cli =
            Cli::try_parse_from(["ntfs-mode", "-j", "j.bin", "--detect-timestomping"]).unwrap();
        let err = run(cli).unwrap_err().to_string();
        assert!(err.contains("--detect-timestomping"), "unexpected: {err}");
    }

    #[test]
    fn test_presets_satisfy_report_options() {
        let mut cli = Cli::try_parse_from([
            "ntfs-mode",
            "-i",
            "e.E01",
            "--quick-scan",
            "--hash-sha256",
            "abc",
            "--case-notes",
            "x",
        ])
        .unwrap();
        apply_presets(&mut cli);
        assert!(check_report_options(&cli).is_ok());
    }

    #[test]
    fn test_unfinished_phase_reports_failed() {
        let (hooks, events, _) = recording_hooks(Arc::new(AtomicBool::new(false)));
        let _g = HooksGuard::install(hooks).unwrap();
        {
            let mut p = Phases::new(false, false);
            p.begin("parse_usn").unwrap();
        }
        let events = events.lock().unwrap();
        assert!(events
            .iter()
            .any(|e| e["phase"] == "parse_usn" && e["state"] == "failed"));
    }

    #[test]
    fn test_phases_record_and_ignore_unmatched_end() {
        let mut p = Phases::new(false, false);
        p.end(serde_json::json!({}));
        assert!(p.done.is_empty());
        p.begin("a").unwrap();
        p.begin("b").unwrap();
        p.end(serde_json::json!({}));
        let names: Vec<_> = p.done.iter().map(|(n, _)| *n).collect();
        assert_eq!(names, ["a", "b"]);
    }

    #[test]
    fn test_tree_nests_and_sorts() {
        let out = tree_string(&[
            r".\Windows\System32\b.dll",
            r".\Windows\System32\a.dll",
            r".\Users\x\doc.txt",
        ]);
        let expected = "\
.
├── Users
│   └── x
│       └── doc.txt
└── Windows
    └── System32
        ├── a.dll
        └── b.dll
";
        assert_eq!(out, expected);
    }

    #[test]
    fn test_tree_dedupes_and_accepts_both_separators() {
        let out = tree_string(&[r".\a\b", "./a/b", r"a\b"]);
        assert_eq!(out, ".\n└── a\n    └── b\n");
    }

    #[test]
    fn test_tree_keeps_unknown_components_and_is_order_independent() {
        let one = tree_string(&[r".\UNKNOWN\f.txt", r".\C\g.txt"]);
        let two = tree_string(&[r".\C\g.txt", r".\UNKNOWN\f.txt"]);
        assert_eq!(one, two);
        assert!(one.contains("UNKNOWN"));
    }

    #[test]
    fn test_tree_empty_input_is_just_root() {
        assert_eq!(tree_string(&[]), ".\n");
    }

    // ---- running inside another program (hooks) ----

    use std::sync::Mutex;

    type Seen = Arc<Mutex<Vec<serde_json::Value>>>;

    fn recording_hooks(cancel: Arc<AtomicBool>) -> (Hooks, Seen, Arc<Mutex<Vec<String>>>) {
        let events: Seen = Arc::new(Mutex::new(Vec::new()));
        let logs = Arc::new(Mutex::new(Vec::new()));
        let (e, l) = (Arc::clone(&events), Arc::clone(&logs));
        let hooks = Hooks {
            on_event: Box::new(move |v| e.lock().unwrap().push(v.clone())),
            on_log: Box::new(move |t| l.lock().unwrap().push(t.to_string())),
            cancel,
        };
        (hooks, events, logs)
    }

    fn journal_args(tmp: &std::path::Path, out: &std::path::Path) -> Vec<String> {
        let journal = create_synthetic_journal(tmp);
        vec![
            "-j".into(),
            journal.to_str().unwrap().into(),
            "--findings".into(),
            out.to_str().unwrap().into(),
        ]
    }

    #[test]
    fn test_hooks_receive_phase_events_and_logs() {
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("f.jsonl");
        let args = journal_args(tmp.path(), &out);
        let (hooks, events, logs) = recording_hooks(Arc::new(AtomicBool::new(false)));
        run_with_hooks(&args, hooks).unwrap();
        let events = events.lock().unwrap();
        let phase = |name: &str, state: &str| {
            events
                .iter()
                .any(|e| e["phase"] == name && e["state"] == state)
        };
        assert!(phase("parse_usn", "start"));
        assert!(phase("parse_usn", "done"));
        assert!(phase("output", "done"));
        assert!(!logs.lock().unwrap().is_empty());
        assert!(out.exists());
    }

    #[test]
    fn test_pre_cancelled_run_is_cancelled_and_writes_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("f.jsonl");
        let args = journal_args(tmp.path(), &out);
        let (hooks, events, _) = recording_hooks(Arc::new(AtomicBool::new(true)));
        let err = run_with_hooks(&args, hooks).unwrap_err();
        assert!(err.downcast_ref::<Cancelled>().is_some());
        assert_eq!(err.to_string(), "analysis cancelled");
        assert!(events.lock().unwrap().is_empty());
        assert!(!out.exists());
    }

    #[test]
    fn test_bad_arguments_are_an_error_not_an_exit() {
        let (hooks, _, _) = recording_hooks(Arc::new(AtomicBool::new(false)));
        assert!(run_with_hooks(&["--no-such-flag"], hooks).is_err());
    }

    #[test]
    fn test_hooks_are_removed_after_a_run() {
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("f.jsonl");
        let args = journal_args(tmp.path(), &out);
        let (hooks, _, _) = recording_hooks(Arc::new(AtomicBool::new(false)));
        run_with_hooks(&args, hooks).unwrap();
        assert!(current_hooks().is_none());
        // A second run on the same thread is allowed once the first has ended.
        let (hooks, _, _) = recording_hooks(Arc::new(AtomicBool::new(false)));
        run_with_hooks(&args, hooks).unwrap();
    }

    #[test]
    fn test_nested_run_on_one_thread_is_refused() {
        let (hooks, _, _) = recording_hooks(Arc::new(AtomicBool::new(false)));
        let _outer = HooksGuard::install(hooks).unwrap();
        let (hooks, _, _) = recording_hooks(Arc::new(AtomicBool::new(false)));
        assert!(HooksGuard::install(hooks).is_err());
    }
}
