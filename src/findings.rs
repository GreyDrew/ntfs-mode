// Copyright 2026 Midg.Inc Forensics. Licensed under the Apache License, Version 2.0.
//! The findings file: one record per notable item, drawn from all six artefacts.
//!
//! A finding keeps what was read from the image (`facts`) apart from the tool's
//! reading of it (`interpretation`, with its `limits`). The same list is rendered
//! two ways: JSON lines for programs and a GUI, and plain text for people.
//!
//! Output is deterministic: no wall-clock times, no random ids, and a fixed order
//! (category, then time, then MFT entry, then USN). The writer is hand-rolled so
//! key order is exactly as written here and the module needs nothing but `std`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;

// ─── Minimal ordered JSON ────────────────────────────────────────────────────

/// A JSON value whose objects keep insertion order.
#[derive(Debug, Clone, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Int(i64),
    UInt(u64),
    Float(f64),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    /// Shorthand for a string value.
    pub fn s(v: impl Into<String>) -> Self {
        Self::Str(v.into())
    }

    /// Shorthand for an optional value; `None` becomes `null`.
    pub fn opt(v: Option<Self>) -> Self {
        v.unwrap_or(Self::Null)
    }

    /// Array of strings.
    pub fn strs<I, S>(items: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self::Arr(items.into_iter().map(|s| Self::Str(s.into())).collect())
    }

    fn write(&self, out: &mut String) {
        match self {
            Self::Null => out.push_str("null"),
            Self::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Self::Int(n) => {
                let _ = write!(out, "{n}");
            }
            Self::UInt(n) => {
                let _ = write!(out, "{n}");
            }
            Self::Float(f) if f.is_finite() => {
                let _ = write!(out, "{f}");
            }
            Self::Float(_) => out.push_str("null"),
            Self::Str(s) => write_json_str(s, out),
            Self::Arr(items) => {
                out.push('[');
                for (i, v) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    v.write(out);
                }
                out.push(']');
            }
            Self::Obj(pairs) => {
                out.push('{');
                for (i, (k, v)) in pairs.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_json_str(k, out);
                    out.push(':');
                    v.write(out);
                }
                out.push('}');
            }
        }
    }

    /// Compact JSON text.
    #[must_use]
    pub fn to_json(&self) -> String {
        let mut s = String::new();
        self.write(&mut s);
        s
    }

    /// Human-oriented text for the text report: strings bare, lists comma-joined.
    #[must_use]
    pub fn to_plain(&self) -> String {
        match self {
            Self::Null => "-".to_string(),
            Self::Str(s) => s.clone(),
            Self::Arr(items) => items
                .iter()
                .map(Self::to_plain)
                .collect::<Vec<_>>()
                .join(", "),
            Self::Obj(pairs) => pairs
                .iter()
                .map(|(k, v)| format!("{k}={}", v.to_plain()))
                .collect::<Vec<_>>()
                .join(", "),
            other => other.to_json(),
        }
    }
}

fn write_json_str(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

// ─── Model ───────────────────────────────────────────────────────────────────

/// Categories in the order they appear in the output.
pub const CATEGORY_ORDER: &[&str] = &[
    "usnjrnl.window",
    "usnjrnl.rename_burst",
    "usnjrnl.delete_burst",
    "usnjrnl.overwrite_burst",
    "logfile.journal_clearing",
    "logfile.ghost_record",
    "logfile.set_aside",
    "logfile.replay_summary",
    "logfile.index_entry_removed",
    "mft.entry_reuse",
    "mft.timestamp_conflict",
    "mft.timestomp_summary",
    "mft.timestomp_indicator",
    "mft.timestomp_precision_summary",
    "mft.timestomp_precision",
    "mft.i30_slack_summary",
    "mft.i30_slack",
    "mftmirr.consistency",
    "secure.unusual_owner",
    "secure.malformed_header",
    "bitmap.deleted_file",
    "carve.result",
    "carve.usn_record",
    "carve.mft_entry",
];

fn category_rank(category: &str) -> usize {
    CATEGORY_ORDER
        .iter()
        .position(|c| *c == category)
        .unwrap_or(CATEGORY_ORDER.len())
}

/// One finding. Built with [`Finding::new`] and the `with_*` methods.
#[derive(Debug, Clone, PartialEq)]
pub struct Finding {
    pub id: String,
    pub category: &'static str,
    pub artefacts: Vec<&'static str>,
    pub title: String,
    pub summary: String,
    pub facts: Vec<(String, Json)>,
    pub statement: String,
    pub limits: Vec<String>,
    /// Ordering keys inside a category: UTC time as written in the facts (ISO text
    /// sorts correctly), MFT entry, USN.
    sort_time: String,
    sort_entry: u64,
    sort_usn: i64,
}

impl Finding {
    #[must_use]
    pub fn new(
        category: &'static str,
        artefacts: &[&'static str],
        title: impl Into<String>,
        summary: impl Into<String>,
    ) -> Self {
        Self {
            id: String::new(),
            category,
            artefacts: artefacts.to_vec(),
            title: title.into(),
            summary: summary.into(),
            facts: Vec::new(),
            statement: String::new(),
            limits: Vec::new(),
            sort_time: String::new(),
            sort_entry: 0,
            sort_usn: 0,
        }
    }

    #[must_use]
    pub fn fact(mut self, key: &str, value: Json) -> Self {
        self.facts.push((key.to_string(), value));
        self
    }

    #[must_use]
    pub fn interpretation(mut self, statement: impl Into<String>, limits: &[&str]) -> Self {
        self.statement = statement.into();
        self.limits = limits.iter().map(|s| (*s).to_string()).collect();
        self
    }

    #[must_use]
    pub fn ordered_by(mut self, time: &str, entry: u64, usn: i64) -> Self {
        self.sort_time = time.to_string();
        self.sort_entry = entry;
        self.sort_usn = usn;
        self
    }

    #[cfg(test)]
    fn to_json_text(&self) -> String {
        self.to_json().to_json()
    }

    fn to_json(&self) -> Json {
        Json::Obj(vec![
            ("record".into(), Json::s("finding")),
            ("id".into(), Json::s(&self.id)),
            ("category".into(), Json::s(self.category)),
            (
                "artefacts".into(),
                Json::strs(self.artefacts.iter().copied()),
            ),
            ("title".into(), Json::s(&self.title)),
            ("summary".into(), Json::s(&self.summary)),
            ("facts".into(), Json::Obj(self.facts.clone())),
            (
                "interpretation".into(),
                Json::Obj(vec![
                    ("statement".into(), Json::s(&self.statement)),
                    ("limits".into(), Json::strs(self.limits.iter().cloned())),
                ]),
            ),
        ])
    }
}

/// Whether an artefact was read, and the numbers that describe it.
#[derive(Debug, Clone, PartialEq)]
pub struct ArtefactStatus {
    pub name: &'static str,
    pub read: bool,
    /// Why it was not read; `None` when it was.
    pub reason: Option<String>,
    pub detail: Vec<(String, Json)>,
}

impl ArtefactStatus {
    #[must_use]
    pub fn read(name: &'static str, detail: Vec<(String, Json)>) -> Self {
        Self {
            name,
            read: true,
            reason: None,
            detail,
        }
    }

    #[must_use]
    pub fn missing(name: &'static str, reason: impl Into<String>) -> Self {
        Self {
            name,
            read: false,
            reason: Some(reason.into()),
            detail: Vec::new(),
        }
    }

    fn to_json(&self) -> Json {
        let mut pairs = vec![("read".to_string(), Json::Bool(self.read))];
        if let Some(r) = &self.reason {
            pairs.push(("reason".into(), Json::s(r)));
        }
        pairs.extend(self.detail.iter().cloned());
        Json::Obj(pairs)
    }
}

/// What the run looked at.
#[derive(Debug, Clone, PartialEq)]
pub struct RunInfo {
    pub tool: String,
    pub tool_version: String,
    /// Image path as given on the command line; `None` for direct artefact input.
    pub image: Option<String>,
    pub container: Option<String>,
    /// NTFS partition used: byte offset and size in MB.
    pub partition: Option<(u64, f64)>,
    pub artefacts: Vec<ArtefactStatus>,
}

/// A finished, ordered report.
#[derive(Debug, Clone, PartialEq)]
pub struct Report {
    pub run: RunInfo,
    pub findings: Vec<Finding>,
}

impl Report {
    /// Order the findings and give them ids (`F000001`, ...).
    #[must_use]
    pub fn new(run: RunInfo, mut findings: Vec<Finding>) -> Self {
        findings.sort_by(|a, b| {
            (
                category_rank(a.category),
                &a.sort_time,
                a.sort_entry,
                a.sort_usn,
                &a.title,
                &a.summary,
            )
                .cmp(&(
                    category_rank(b.category),
                    &b.sort_time,
                    b.sort_entry,
                    b.sort_usn,
                    &b.title,
                    &b.summary,
                ))
        });
        for (i, f) in findings.iter_mut().enumerate() {
            f.id = format!("F{:06}", i + 1);
        }
        Self { run, findings }
    }

    /// Findings per category, in output order.
    #[must_use]
    pub fn counts(&self) -> Vec<(&'static str, usize)> {
        let mut map: BTreeMap<usize, (&'static str, usize)> = BTreeMap::new();
        for f in &self.findings {
            map.entry(category_rank(f.category))
                .or_insert((f.category, 0))
                .1 += 1;
        }
        map.into_values().collect()
    }

    fn header_json(&self) -> Json {
        let r = &self.run;
        let mut pairs = vec![
            ("record".to_string(), Json::s("run")),
            ("schema".into(), Json::s("findings/1")),
            ("tool".into(), Json::s(&r.tool)),
            ("tool_version".into(), Json::s(&r.tool_version)),
            ("image".into(), Json::opt(r.image.as_ref().map(Json::s))),
            (
                "container".into(),
                Json::opt(r.container.as_ref().map(Json::s)),
            ),
        ];
        pairs.push((
            "partition".into(),
            match r.partition {
                Some((offset, size_mb)) => Json::Obj(vec![
                    ("offset_bytes".into(), Json::UInt(offset)),
                    ("size_mb".into(), Json::Float(size_mb)),
                ]),
                None => Json::Null,
            },
        ));
        pairs.push((
            "artefacts".into(),
            Json::Obj(
                r.artefacts
                    .iter()
                    .map(|a| (a.name.to_string(), a.to_json()))
                    .collect(),
            ),
        ));
        Json::Obj(pairs)
    }

    fn summary_json(&self) -> Json {
        Json::Obj(vec![
            ("record".into(), Json::s("summary")),
            ("findings".into(), Json::UInt(self.findings.len() as u64)),
            (
                "by_category".into(),
                Json::Obj(
                    self.counts()
                        .into_iter()
                        .map(|(c, n)| (c.to_string(), Json::UInt(n as u64)))
                        .collect(),
                ),
            ),
        ])
    }

    /// JSON lines: a run header, every finding, then a summary.
    #[must_use]
    pub fn to_jsonl(&self) -> String {
        let mut out = String::new();
        out.push_str(&self.header_json().to_json());
        out.push('\n');
        for f in &self.findings {
            out.push_str(&f.to_json().to_json());
            out.push('\n');
        }
        out.push_str(&self.summary_json().to_json());
        out.push('\n');
        out
    }

    /// The same content as readable text.
    #[must_use]
    pub fn to_text(&self) -> String {
        let r = &self.run;
        let mut out = String::new();
        let _ = writeln!(out, "FINDINGS  {} {}", r.tool, r.tool_version);
        if let Some(image) = &r.image {
            let container = r.container.as_deref().unwrap_or("unknown container");
            let _ = writeln!(out, "Image:      {image} ({container})");
        }
        if let Some((offset, size_mb)) = r.partition {
            let _ = writeln!(out, "Partition:  offset {offset}, {size_mb:.1} MB");
        }
        out.push_str("Artefacts:\n");
        for a in &r.artefacts {
            if a.read {
                let detail: Vec<String> = a
                    .detail
                    .iter()
                    .map(|(k, v)| format!("{k} {}", v.to_plain()))
                    .collect();
                let _ = writeln!(out, "  {:<10} read   {}", a.name, detail.join(", "));
            } else {
                let _ = writeln!(
                    out,
                    "  {:<10} NOT READ: {}",
                    a.name,
                    a.reason.as_deref().unwrap_or("no reason given")
                );
            }
        }
        out.push('\n');
        let counts = self.counts();
        out.push_str("Counts:\n");
        if counts.is_empty() {
            out.push_str("  no findings\n");
        }
        for (c, n) in &counts {
            let _ = writeln!(out, "  {c:<28} {n}");
        }
        for f in &self.findings {
            let _ = writeln!(
                out,
                "\n[{}] {}  ({})",
                f.id,
                f.category,
                f.artefacts.join(", ")
            );
            let _ = writeln!(out, "  {}", f.title);
            let _ = writeln!(out, "  {}", f.summary);
            if !f.facts.is_empty() {
                out.push_str("  Facts:\n");
                for (k, v) in &f.facts {
                    let _ = writeln!(out, "    {k}: {}", v.to_plain());
                }
            }
            if !f.statement.is_empty() {
                let _ = writeln!(out, "  Reading: {}", f.statement);
            }
            for l in &f.limits {
                let _ = writeln!(out, "  Limit:   {l}");
            }
        }
        let _ = writeln!(out, "\nTotal: {} findings", self.findings.len());
        out
    }
}

// ─── Builders ────────────────────────────────────────────────────────────────

/// The span and size of the parsed `$UsnJrnl`.
#[derive(Debug, Clone, PartialEq)]
pub struct JournalWindow {
    pub records: u64,
    pub first_usn: i64,
    pub last_usn: i64,
    /// RFC 3339 text.
    pub first_time: String,
    pub last_time: String,
    pub size_bytes: u64,
}

#[must_use]
pub fn journal_window(w: &JournalWindow) -> Finding {
    Finding::new(
        "usnjrnl.window",
        &["$UsnJrnl"],
        format!("Journal covers {} to {}", w.first_time, w.last_time),
        format!(
            "{} records, USN {} to {}.",
            w.records, w.first_usn, w.last_usn
        ),
    )
    .fact("records", Json::UInt(w.records))
    .fact("first_usn", Json::Int(w.first_usn))
    .fact("last_usn", Json::Int(w.last_usn))
    .fact("first_time", Json::s(&w.first_time))
    .fact("last_time", Json::s(&w.last_time))
    .fact("journal_size_bytes", Json::UInt(w.size_bytes))
    .interpretation(
        "This is the span the journal can speak for. Activity outside it is not recorded here.",
        &["A journal that wrapped or was cleared would look the same; compare with $LogFile."],
    )
    .ordered_by(&w.first_time, 0, w.first_usn)
}

/// A USN record found in `$LogFile` that the journal lacks.
#[derive(Debug, Clone, PartialEq)]
pub struct Ghost {
    pub usn: i64,
    pub time: String,
    pub mft_entry: u64,
    pub mft_sequence: u16,
    pub parent_entry: u64,
    pub parent_sequence: u16,
    pub filename: String,
    pub reasons: Vec<String>,
    pub lsn: u64,
}

#[must_use]
pub fn ghost_record(g: &Ghost, window: Option<&JournalWindow>) -> Finding {
    let beyond = match window {
        Some(w) if g.usn > w.last_usn => {
            format!(", beyond the last parsed journal USN ({})", w.last_usn)
        }
        _ => String::new(),
    };
    let mut f = Finding::new(
        "logfile.ghost_record",
        &["$LogFile", "$UsnJrnl"],
        format!("USN record in $LogFile but not in $UsnJrnl: {}", g.filename),
        format!(
            "{} at {}, USN {}{beyond}.",
            g.reasons.join("|"),
            g.time,
            g.usn
        ),
    )
    .fact("usn", Json::Int(g.usn))
    .fact("time", Json::s(&g.time))
    .fact("mft_entry", Json::UInt(g.mft_entry))
    .fact("mft_sequence", Json::UInt(u64::from(g.mft_sequence)))
    .fact("parent_entry", Json::UInt(g.parent_entry))
    .fact("parent_sequence", Json::UInt(u64::from(g.parent_sequence)))
    .fact("filename", Json::s(&g.filename))
    .fact("reasons", Json::strs(g.reasons.iter().cloned()))
    .fact("lsn", Json::UInt(g.lsn));
    if let Some(w) = window {
        f = f
            .fact("last_parsed_journal_usn", Json::Int(w.last_usn))
            .fact("journal_size_bytes", Json::UInt(w.size_bytes));
    }
    f.interpretation(
        "The log holds an event the parsed journal does not.",
        &[
            "Absence from the journal can follow wrapping or deliberate clearing; this finding alone does not tell which.",
            "A record that carried no LSN of its own is shown with its log page's last LSN, which is an upper bound.",
        ],
    )
    .ordered_by(&g.time, g.mft_entry, g.usn)
}

/// `$LogFile` holds records older than anything in the journal.
#[must_use]
pub fn journal_clearing(logfile_earliest: &str, journal_earliest: &str) -> Finding {
    Finding::new(
        "logfile.journal_clearing",
        &["$LogFile", "$UsnJrnl"],
        "$LogFile reaches back before the first journal record",
        format!("Earliest $LogFile USN record {logfile_earliest}; earliest journal record {journal_earliest}."),
    )
    .fact("logfile_earliest", Json::s(logfile_earliest))
    .fact("journal_earliest", Json::s(journal_earliest))
    .interpretation(
        "Consistent with the journal wrapping or being cleared.",
        &["This comparison alone does not separate normal wrapping from deliberate clearing."],
    )
    .ordered_by(logfile_earliest, 0, 0)
}

/// Records set aside from `$LogFile` as implausible.
#[must_use]
pub fn set_aside(
    count: usize,
    by_reason: &[(String, usize)],
    recovered_total: usize,
) -> Option<Finding> {
    if count == 0 {
        return None;
    }
    let reasons = Json::Obj(
        by_reason
            .iter()
            .map(|(r, n)| (r.clone(), Json::UInt(*n as u64)))
            .collect(),
    );
    let detail = by_reason
        .iter()
        .map(|(r, n)| format!("{n} with {r}"))
        .collect::<Vec<_>>()
        .join(", ");
    Some(
        Finding::new(
            "logfile.set_aside",
            &["$LogFile"],
            format!("{count} $LogFile records set aside as implausible"),
            format!(
                "{detail}. They are excluded from correlation; --include-implausible keeps them."
            ),
        )
        .fact("set_aside", Json::UInt(count as u64))
        .fact("by_reason", reasons)
        .fact("recovered_total", Json::UInt(recovered_total as u64))
        .interpretation(
            "These are most likely fragments that only look like USN records.",
            &["A genuine record with a damaged field would also be set aside."],
        ),
    )
}

#[derive(Debug, Clone, PartialEq)]
pub struct Reuse {
    pub mft_entry: u64,
    pub old_sequence: u16,
    pub new_sequence: u16,
    pub old_filename: String,
    pub new_filename: String,
    pub time: String,
}

#[must_use]
pub fn entry_reuse(r: &Reuse) -> Finding {
    Finding::new(
        "mft.entry_reuse",
        &["$MFT", "$UsnJrnl"],
        format!(
            "MFT entry {} reused: {}, then {}",
            r.mft_entry, r.old_filename, r.new_filename
        ),
        format!(
            "Sequence {} ({}) was followed by sequence {} ({}) at {}.",
            r.old_sequence, r.old_filename, r.new_sequence, r.new_filename, r.time
        ),
    )
    .fact("mft_entry", Json::UInt(r.mft_entry))
    .fact("old_sequence", Json::UInt(u64::from(r.old_sequence)))
    .fact("old_filename", Json::s(&r.old_filename))
    .fact("new_sequence", Json::UInt(u64::from(r.new_sequence)))
    .fact("new_filename", Json::s(&r.new_filename))
    .fact("reuse_observed_at", Json::s(&r.time))
    .interpretation(
        "The slot was freed and given to a different file. The old name survives only in the journal.",
        &["Reuse is normal on a busy volume."],
    )
    .ordered_by(&r.time, r.mft_entry, 0)
}

#[derive(Debug, Clone, PartialEq)]
pub struct TimestampConflict {
    pub mft_entry: u64,
    pub filename: String,
    pub si_created: String,
    pub usn_file_create: String,
}

#[must_use]
pub fn timestamp_conflict(c: &TimestampConflict) -> Finding {
    Finding::new(
        "mft.timestamp_conflict",
        &["$MFT", "$UsnJrnl"],
        format!(
            "Created time in $STANDARD_INFORMATION predates the journal's FILE_CREATE: {}",
            c.filename
        ),
        format!(
            "$STANDARD_INFORMATION says created {}; the journal recorded FILE_CREATE at {}.",
            c.si_created, c.usn_file_create
        ),
    )
    .fact("mft_entry", Json::UInt(c.mft_entry))
    .fact("filename", Json::s(&c.filename))
    .fact("si_created", Json::s(&c.si_created))
    .fact("usn_file_create", Json::s(&c.usn_file_create))
    .interpretation(
        "The file claims to be older than the journal saw it appear.",
        &[
            "Copying or extracting a file keeps its original created time and produces the same pattern.",
            "Not proof of tampering.",
        ],
    )
    .ordered_by(&c.usn_file_create, c.mft_entry, 0)
}

#[derive(Debug, Clone, PartialEq)]
pub struct Timestomp {
    pub mft_entry: u64,
    pub filename: String,
    pub path: String,
    pub si_created: Option<String>,
    pub si_modified: Option<String>,
    pub fn_created: Option<String>,
}

#[must_use]
pub fn timestomp_indicator(t: &Timestomp) -> Finding {
    let show = |v: &Option<String>| v.clone().unwrap_or_else(|| "unknown".to_string());
    Finding::new(
        "mft.timestomp_indicator",
        &["$MFT"],
        format!(
            "$STANDARD_INFORMATION time earlier than $FILE_NAME created time: {}",
            t.filename
        ),
        format!(
            "SI created {}, SI modified {}, FN created {}.",
            show(&t.si_created),
            show(&t.si_modified),
            show(&t.fn_created)
        ),
    )
    .fact("mft_entry", Json::UInt(t.mft_entry))
    .fact("filename", Json::s(&t.filename))
    .fact("path", Json::s(&t.path))
    .fact("si_created", Json::opt(t.si_created.as_ref().map(Json::s)))
    .fact(
        "si_modified",
        Json::opt(t.si_modified.as_ref().map(Json::s)),
    )
    .fact("fn_created", Json::opt(t.fn_created.as_ref().map(Json::s)))
    .interpretation(
        "A known sign of altered timestamps.",
        &["Moves and copies can produce the same pattern."],
    )
    .ordered_by(&show(&t.fn_created), t.mft_entry, 0)
}

/// How many example entries the timestomp summary carries.
pub const TIMESTOMP_EXAMPLES: usize = 5;

/// One finding for the whole volume: how many MFT entries show the
/// `$STANDARD_INFORMATION` / `$FILE_NAME` pattern, with a few examples.
/// `listed` says whether each entry also got a finding of its own.
#[must_use]
pub fn timestomp_summary(all: &[Timestomp], listed: bool) -> Finding {
    let examples: Vec<Json> = all
        .iter()
        .take(TIMESTOMP_EXAMPLES)
        .map(|t| {
            Json::Obj(vec![
                ("mft_entry".into(), Json::UInt(t.mft_entry)),
                ("filename".into(), Json::s(&t.filename)),
                (
                    "si_created".into(),
                    Json::opt(t.si_created.as_ref().map(Json::s)),
                ),
                (
                    "si_modified".into(),
                    Json::opt(t.si_modified.as_ref().map(Json::s)),
                ),
                (
                    "fn_created".into(),
                    Json::opt(t.fn_created.as_ref().map(Json::s)),
                ),
            ])
        })
        .collect();
    let mut limits = vec![
        "Moves, copies and extracted archives produce the same pattern, so a large count is common on an ordinary volume.".to_string(),
        "The count alone is not evidence of tampering.".to_string(),
    ];
    if !listed {
        limits.push(
            "Run with --detect-timestomping to list every matching entry as its own finding."
                .to_string(),
        );
    }
    let mut f = Finding::new(
        "mft.timestomp_summary",
        &["$MFT"],
        format!(
            "{} MFT entries have a $STANDARD_INFORMATION time earlier than the $FILE_NAME created time",
            all.len()
        ),
        format!(
            "{} entries match; {} shown as examples.",
            all.len(),
            examples.len()
        ),
    )
    .fact("entries_matching", Json::UInt(all.len() as u64))
    .fact("examples", Json::Arr(examples))
    .fact("each_entry_listed", Json::Bool(listed));
    f.statement = "This pattern is one of the indicators used to spot altered timestamps.".into();
    f.limits = limits;
    f.ordered_by("", 0, 0)
}

/// `$MFTMirr` comparison. `differing` lists (entry, name, bytes that differ).
#[must_use]
pub fn mftmirr(consistent: bool, differing: &[(usize, String, usize)]) -> Finding {
    if consistent {
        return Finding::new(
            "mftmirr.consistency",
            &["$MFTMirr", "$MFT"],
            "$MFTMirr matches $MFT",
            "The mirror copy agrees with the first entries of $MFT.",
        )
        .fact("consistent", Json::Bool(true))
        .interpretation(
            "No sign of damage or edits to the first $MFT records.",
            &["Covers only the entries the mirror holds."],
        );
    }
    let list = differing
        .iter()
        .map(|(i, name, n)| format!("entry {i} ({name}): {n} bytes differ"))
        .collect::<Vec<_>>()
        .join("; ");
    Finding::new(
        "mftmirr.consistency",
        &["$MFTMirr", "$MFT"],
        "$MFTMirr does not match $MFT",
        format!("{list}."),
    )
    .fact("consistent", Json::Bool(false))
    .fact(
        "differing_entries",
        Json::Arr(
            differing
                .iter()
                .map(|(i, name, n)| {
                    Json::Obj(vec![
                        ("entry".into(), Json::UInt(*i as u64)),
                        ("name".into(), Json::s(name)),
                        ("bytes_differ".into(), Json::UInt(*n as u64)),
                    ])
                })
                .collect(),
        ),
    )
    .interpretation(
        "The first $MFT records and their mirror disagree.",
        &["A mismatch can follow damage, a crash during a write, or editing; this finding does not say which."],
    )
}

/// SIDs treated as ordinary owners of system files.
const BUILTIN_OWNER_SIDS: &[&str] = &[
    "S-1-5-18",
    "S-1-5-19",
    "S-1-5-20",
    "S-1-5-32-544",
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
];

/// True for SYSTEM, LOCAL SERVICE, NETWORK SERVICE, Administrators and TrustedInstaller.
#[must_use]
pub fn is_builtin_owner(sid: &str) -> bool {
    BUILTIN_OWNER_SIDS.contains(&sid)
}

#[derive(Debug, Clone, PartialEq)]
pub struct UnusualOwner {
    pub mft_entry: u64,
    pub mft_sequence: u16,
    pub name: Option<String>,
    pub path: Option<String>,
    pub in_use: bool,
    pub is_directory: bool,
    pub security_id: u32,
    pub owner: String,
    pub dacl: String,
}

#[must_use]
pub fn unusual_owner(u: &UnusualOwner) -> Finding {
    let kind = if u.is_directory { "Directory" } else { "File" };
    let what = u
        .path
        .clone()
        .or_else(|| u.name.clone())
        .unwrap_or_else(|| format!("MFT entry {}", u.mft_entry));
    Finding::new(
        "secure.unusual_owner",
        &["$Secure", "$MFT"],
        format!("{kind} owned by a non-built-in account: {what}"),
        format!(
            "Owner {} (security id {}), {}.",
            u.owner,
            u.security_id,
            if u.in_use { "in use" } else { "deleted" }
        ),
    )
    .fact("mft_entry", Json::UInt(u.mft_entry))
    .fact("mft_sequence", Json::UInt(u64::from(u.mft_sequence)))
    .fact("filename", Json::opt(u.name.as_ref().map(Json::s)))
    .fact("path", Json::opt(u.path.as_ref().map(Json::s)))
    .fact("in_use", Json::Bool(u.in_use))
    .fact("is_directory", Json::Bool(u.is_directory))
    .fact("security_id", Json::UInt(u64::from(u.security_id)))
    .fact("owner", Json::s(&u.owner))
    .fact("dacl", Json::s(&u.dacl))
    .interpretation(
        "The owner is not SYSTEM, Administrators, TrustedInstaller, LOCAL SERVICE or NETWORK SERVICE.",
        &[
            "The tool has not checked what the SID maps to on this system.",
            "This is the descriptor stored now, not necessarily the one in force at any past event.",
        ],
    )
    .ordered_by("", u.mft_entry, 0)
}

/// `$SDS` stream health.
#[must_use]
pub fn malformed_header(
    descriptors: usize,
    malformed: usize,
    duplicate_ids: usize,
    unresolved_ids: usize,
) -> Option<Finding> {
    if malformed == 0 && duplicate_ids == 0 && unresolved_ids == 0 {
        return None;
    }
    Some(
        Finding::new(
            "secure.malformed_header",
            &["$Secure"],
            "$SDS stream has entries that could not be read or matched",
            format!(
                "{descriptors} descriptors read; {malformed} malformed headers, {duplicate_ids} duplicate ids, {unresolved_ids} security ids used by $MFT but absent from $SDS."
            ),
        )
        .fact("descriptors", Json::UInt(descriptors as u64))
        .fact("malformed_headers", Json::UInt(malformed as u64))
        .fact("duplicate_ids", Json::UInt(duplicate_ids as u64))
        .fact("unresolved_ids_in_mft", Json::UInt(unresolved_ids as u64))
        .interpretation(
            "A malformed header at the end of a stream is usually unused space.",
            &["Without examining the entry the tool cannot say whether it is padding or damage."],
        ),
    )
}

/// What `$Bitmap` and the record say about a deleted file's data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataStatus {
    /// Non-resident, every cluster currently free.
    AllFree,
    /// Non-resident, some clusters reused.
    PartlyAllocated,
    /// Non-resident, every cluster now allocated to something.
    AllAllocated,
    /// Data kept inside the MFT record.
    Resident,
    /// No `$DATA`, or only sparse runs.
    NoData,
    /// Run list incomplete or outside the bitmap.
    Unknown,
    /// No usable `$Bitmap` was read.
    NotAssessed,
}

impl DataStatus {
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::AllFree => "all-clusters-free",
            Self::PartlyAllocated => "clusters-partly-allocated",
            Self::AllAllocated => "all-clusters-allocated",
            Self::Resident => "resident-in-record",
            Self::NoData => "no-data",
            Self::Unknown => "unknown",
            Self::NotAssessed => "not-assessed",
        }
    }

    fn reading(self) -> (&'static str, &'static str) {
        match self {
            Self::AllFree => (
                "Every cluster the file used is currently unallocated.",
                "Nothing has claimed these clusters since the delete, so content may still be present.",
            ),
            Self::PartlyAllocated => (
                "Some clusters the file used now belong to another file.",
                "At most part of the content can survive.",
            ),
            Self::AllAllocated => (
                "Every cluster the file used now belongs to another file.",
                "The original content is unlikely to be intact.",
            ),
            Self::Resident => (
                "The content is small enough to live inside the MFT record.",
                "It may be readable from the record itself if the record has not been reused.",
            ),
            Self::NoData => (
                "The record has no data clusters.",
                "There is no content to recover for this record.",
            ),
            Self::Unknown => (
                "The cluster list is incomplete or lies outside the bitmap.",
                "The tool cannot say whether the content survives.",
            ),
            Self::NotAssessed => (
                "No $Bitmap was available to check the file's clusters.",
                "The tool makes no statement about the content.",
            ),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct DeletedFile {
    pub mft_entry: u64,
    pub mft_sequence: u16,
    pub name: Option<String>,
    pub path: Option<String>,
    pub is_directory: bool,
    pub size: Option<u64>,
    pub security_id: Option<u32>,
    pub owner: Option<String>,
    pub status: DataStatus,
}

#[must_use]
pub fn deleted_file(d: &DeletedFile) -> Finding {
    let what = d
        .path
        .clone()
        .or_else(|| d.name.clone())
        .unwrap_or_else(|| format!("MFT entry {}", d.mft_entry));
    let (summary, statement) = d.status.reading();
    let owner = d
        .owner
        .as_deref()
        .map_or(String::new(), |o| format!(" Owner {o}."));
    Finding::new(
        "bitmap.deleted_file",
        &["$MFT", "$Bitmap", "$Secure"],
        format!("Deleted {}: {what} (entry {})", if d.is_directory { "directory" } else { "file" }, d.mft_entry),
        format!("{summary}{owner}"),
    )
    .fact("mft_entry", Json::UInt(d.mft_entry))
    .fact("mft_sequence", Json::UInt(u64::from(d.mft_sequence)))
    .fact("filename", Json::opt(d.name.as_ref().map(Json::s)))
    .fact("path", Json::opt(d.path.as_ref().map(Json::s)))
    .fact("is_directory", Json::Bool(d.is_directory))
    .fact("size", Json::opt(d.size.map(Json::UInt)))
    .fact("security_id", Json::opt(d.security_id.map(|v| Json::UInt(u64::from(v)))))
    .fact("owner", Json::opt(d.owner.as_ref().map(Json::s)))
    .fact("data_status", Json::s(d.status.label()))
    .interpretation(
        statement,
        &[
            "Free is not proof of content: the data may have been overwritten before the volume was imaged, or trimmed.",
            "A deleted record's run list may itself have changed after deletion.",
        ],
    )
    .ordered_by("", d.mft_entry, i64::from(d.mft_sequence))
}

#[derive(Debug, Clone, PartialEq)]
pub struct CarveResult {
    /// `free` or `all`.
    pub scope: String,
    pub ranges: Option<usize>,
    pub scanned_mb: f64,
    pub partition_mb: f64,
    pub usn_carved: usize,
    pub mft_carved: usize,
    pub duplicates_removed: usize,
}

#[must_use]
pub fn carve_result(c: &CarveResult) -> Finding {
    let scope_text = match (c.scope.as_str(), c.ranges) {
        ("free", Some(n)) => format!("{n} free ranges"),
        ("free", None) => "free space".to_string(),
        _ => "the whole partition".to_string(),
    };
    let title = if c.usn_carved + c.mft_carved == 0 {
        "Carving found no extra records".to_string()
    } else {
        format!(
            "Carving found {} USN records and {} MFT entries not in the allocated artefacts",
            c.usn_carved, c.mft_carved
        )
    };
    Finding::new(
        "carve.result",
        &["$Bitmap", "$UsnJrnl", "$MFT"],
        title,
        format!(
            "Scanned {scope_text} ({:.1} MB read of a {:.1} MB partition); {} USN records and {} MFT entries carved.",
            c.scanned_mb, c.partition_mb, c.usn_carved, c.mft_carved
        ),
    )
    .fact("scope", Json::s(&c.scope))
    .fact("free_ranges", Json::opt(c.ranges.map(|n| Json::UInt(n as u64))))
    .fact("megabytes_read", Json::Float(c.scanned_mb))
    .fact("partition_mb", Json::Float(c.partition_mb))
    .fact("usn_carved", Json::UInt(c.usn_carved as u64))
    .fact("mft_carved", Json::UInt(c.mft_carved as u64))
    .fact("duplicates_removed", Json::UInt(c.duplicates_removed as u64))
    .interpretation(
        "What the carver matched in the areas it scanned.",
        &[
            "With scope free, fragments in allocated clusters were not scanned; use --carve-scope all.",
            "Carving matches structure only; a fragment with a damaged header would be missed.",
            "Megabytes read counts the overlap between chunks, so it can exceed the size of the scanned area.",
        ],
    )
}

#[must_use]
pub fn carved_usn(g: &Ghost, offset: usize) -> Finding {
    Finding::new(
        "carve.usn_record",
        &["$UsnJrnl"],
        format!("USN record carved from unallocated space: {}", g.filename),
        format!("{} at {}, USN {}.", g.reasons.join("|"), g.time, g.usn),
    )
    .fact("offset_in_scan", Json::UInt(offset as u64))
    .fact("usn", Json::Int(g.usn))
    .fact("time", Json::s(&g.time))
    .fact("mft_entry", Json::UInt(g.mft_entry))
    .fact("mft_sequence", Json::UInt(u64::from(g.mft_sequence)))
    .fact("parent_entry", Json::UInt(g.parent_entry))
    .fact("filename", Json::s(&g.filename))
    .fact("reasons", Json::strs(g.reasons.iter().cloned()))
    .interpretation(
        "A journal record survived outside the allocated journal.",
        &["It passed the carver's structure and date checks; that does not prove it is genuine."],
    )
    .ordered_by(&g.time, g.mft_entry, g.usn)
}

#[derive(Debug, Clone, PartialEq)]
pub struct CarvedMft {
    pub offset: usize,
    pub mft_entry: u64,
    pub mft_sequence: u16,
    pub filename: String,
    pub parent_entry: u64,
    pub is_directory: bool,
}

#[must_use]
pub fn carved_mft(c: &CarvedMft) -> Finding {
    Finding::new(
        "carve.mft_entry",
        &["$MFT"],
        format!("MFT entry carved from unallocated space: {}", c.filename),
        format!(
            "Entry {} sequence {}, parent entry {}.",
            c.mft_entry, c.mft_sequence, c.parent_entry
        ),
    )
    .fact("offset_in_scan", Json::UInt(c.offset as u64))
    .fact("mft_entry", Json::UInt(c.mft_entry))
    .fact("mft_sequence", Json::UInt(u64::from(c.mft_sequence)))
    .fact("filename", Json::s(&c.filename))
    .fact("parent_entry", Json::UInt(c.parent_entry))
    .fact("is_directory", Json::Bool(c.is_directory))
    .interpretation(
        "A file record survived outside the allocated $MFT.",
        &["It passed the carver's structure checks; that does not prove it is genuine."],
    )
    .ordered_by("", c.mft_entry, i64::from(c.mft_sequence))
}

// ─── Time text ───────────────────────────────────────────────────────────────

/// RFC 3339 text with nine fractional digits and a `Z`, from Unix seconds and
/// nanoseconds: the form the other outputs use. Dates before 1970 work.
#[must_use]
pub fn rfc3339_from_unix(secs: i64, nanos: u32) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (hour, minute, second) = (rem / 3600, rem % 3600 / 60, rem % 60);
    // Civil date from a day count (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{nanos:09}Z")
}

/// RFC 3339 text for a FILETIME: 100 ns ticks since 1601-01-01 UTC.
#[must_use]
pub fn filetime_rfc3339(ticks: u64) -> String {
    const SECS_1601_TO_1970: i64 = 11_644_473_600;
    let secs = i64::try_from(ticks / 10_000_000).unwrap_or(i64::MAX) - SECS_1601_TO_1970;
    let nanos = u32::try_from((ticks % 10_000_000) * 100).unwrap_or(0);
    rfc3339_from_unix(secs, nanos)
}

fn rfc3339_from_unix_ms(ms: i64) -> String {
    let nanos = u32::try_from(ms.rem_euclid(1000) * 1_000_000).unwrap_or(0);
    rfc3339_from_unix(ms.div_euclid(1000), nanos)
}

// ─── Whole-second timestamps ─────────────────────────────────────────────────

/// An MFT entry whose `$STANDARD_INFORMATION` created and modified times both fall
/// on a whole second. The file system records a fraction of a second, so times that
/// have none are one sign of times written by a tool.
#[derive(Debug, Clone, PartialEq)]
pub struct PrecisionHit {
    pub mft_entry: u64,
    pub mft_sequence: u16,
    pub filename: Option<String>,
    pub path: Option<String>,
    pub in_use: bool,
    pub is_directory: bool,
    pub si_created: String,
    pub si_modified: String,
    pub fn_created: Option<String>,
    /// Whether the `$FILE_NAME` created time has a fraction of a second; `None`
    /// when the record has no `$FILE_NAME`.
    pub fn_created_has_subsecond: Option<bool>,
}

/// How many example entries the whole-second summary carries.
pub const PRECISION_EXAMPLES: usize = 5;

#[must_use]
pub fn timestomp_precision(h: &PrecisionHit) -> Finding {
    let what = h
        .path
        .clone()
        .or_else(|| h.filename.clone())
        .unwrap_or_else(|| format!("MFT entry {}", h.mft_entry));
    let fn_created = h.fn_created.as_deref().unwrap_or("unknown");
    Finding::new(
        "mft.timestomp_precision",
        &["$MFT"],
        format!("$STANDARD_INFORMATION created and modified times are whole seconds: {what}"),
        format!(
            "SI created {}, SI modified {}, FN created {fn_created}.",
            h.si_created, h.si_modified
        ),
    )
    .fact("mft_entry", Json::UInt(h.mft_entry))
    .fact("mft_sequence", Json::UInt(u64::from(h.mft_sequence)))
    .fact("filename", Json::opt(h.filename.as_ref().map(Json::s)))
    .fact("path", Json::opt(h.path.as_ref().map(Json::s)))
    .fact("in_use", Json::Bool(h.in_use))
    .fact("is_directory", Json::Bool(h.is_directory))
    .fact("si_created", Json::s(&h.si_created))
    .fact("si_modified", Json::s(&h.si_modified))
    .fact("fn_created", Json::opt(h.fn_created.as_ref().map(Json::s)))
    .fact(
        "fn_created_has_fraction",
        Json::opt(h.fn_created_has_subsecond.map(Json::Bool)),
    )
    .interpretation(
        "The file system normally records a fraction of a second. Created and modified \
         times that both fall on a whole second are one sign of times written by a tool.",
        &[
            "Software that copies, extracts or converts files can also write whole-second times, so this is an indicator, not proof.",
            "The $FILE_NAME created time is shown for comparison. The usual file-time-setting calls change $STANDARD_INFORMATION and leave $FILE_NAME alone, so a fraction of a second there next to a whole-second $STANDARD_INFORMATION time is the stronger form of this pattern.",
        ],
    )
    .ordered_by(&h.si_created, h.mft_entry, 0)
}

/// Collects [`PrecisionHit`]s while an `$MFT` is scanned, without keeping more than
/// it needs: every hit when `keep_all` is set, otherwise a count and the first few
/// as examples.
#[derive(Debug, Default)]
pub struct PrecisionTally {
    total: usize,
    with_fn_fraction: usize,
    keep_all: bool,
    hits: Vec<PrecisionHit>,
}

impl PrecisionTally {
    #[must_use]
    pub fn new(keep_all: bool) -> Self {
        Self {
            keep_all,
            ..Self::default()
        }
    }

    pub fn add(&mut self, hit: PrecisionHit) {
        self.total += 1;
        if hit.fn_created_has_subsecond == Some(true) {
            self.with_fn_fraction += 1;
        }
        if self.keep_all || self.hits.len() < PRECISION_EXAMPLES {
            self.hits.push(hit);
        }
    }

    /// Entries seen so far.
    #[must_use]
    pub fn total(&self) -> usize {
        self.total
    }

    /// One summary, which states a zero count too, then one finding per entry when
    /// every entry was kept.
    #[must_use]
    pub fn into_findings(self) -> Vec<Finding> {
        let examples: Vec<Json> = self
            .hits
            .iter()
            .take(PRECISION_EXAMPLES)
            .map(|h| {
                Json::Obj(vec![
                    ("mft_entry".into(), Json::UInt(h.mft_entry)),
                    (
                        "filename".into(),
                        Json::opt(h.filename.as_ref().map(Json::s)),
                    ),
                    ("si_created".into(), Json::s(&h.si_created)),
                    ("si_modified".into(), Json::s(&h.si_modified)),
                    (
                        "fn_created".into(),
                        Json::opt(h.fn_created.as_ref().map(Json::s)),
                    ),
                ])
            })
            .collect();
        let mut limits = vec![
            "Software that copies, extracts or converts files can also write whole-second times, so a count alone is not evidence of tampering.".to_string(),
            "Only entries whose created and modified times are both whole seconds are counted.".to_string(),
        ];
        if !self.keep_all {
            limits.push(
                "Run with --detect-timestomping to list every matching entry as its own finding."
                    .to_string(),
            );
        }
        let mut summary = Finding::new(
            "mft.timestomp_precision_summary",
            &["$MFT"],
            format!(
                "{} MFT entries have whole-second $STANDARD_INFORMATION created and modified times",
                self.total
            ),
            format!(
                "{} entries match; {} of them have a $FILE_NAME created time with a fraction of a second; {} shown as examples.",
                self.total,
                self.with_fn_fraction,
                examples.len()
            ),
        )
        .fact("entries_matching", Json::UInt(self.total as u64))
        .fact(
            "entries_with_fn_fraction",
            Json::UInt(self.with_fn_fraction as u64),
        )
        .fact("examples", Json::Arr(examples))
        .fact("each_entry_listed", Json::Bool(self.keep_all));
        summary.statement =
            "Created and modified times on a whole second are one of the indicators used to spot altered timestamps."
                .into();
        summary.limits = limits;
        let mut out = vec![summary.ordered_by("", 0, 0)];
        if self.keep_all {
            out.extend(self.hits.iter().map(timestomp_precision));
        }
        out
    }
}

// ─── Bursts of activity in the journal ───────────────────────────────────────
//
// One mechanism: a sliding window over the journal's records, per kind of event.
// A burst is a window holding at least a fixed number of DISTINCT files; windows
// that overlap or touch are merged into one. The rules are plain counts and carry
// no judgment about intent: each finding states the rule that fired and what else
// produces the same pattern.

/// Length of the sliding window, in milliseconds.
pub const BURST_WINDOW_MS: i64 = 60_000;
/// Distinct files renamed to one extension inside one window.
pub const RENAME_BURST_FILES: usize = 100;
/// Distinct files deleted inside one window.
pub const DELETE_BURST_FILES: usize = 200;
/// Distinct files whose data was overwritten inside one window.
pub const OVERWRITE_BURST_FILES: usize = 500;
/// How many example files a burst finding lists.
pub const BURST_EXAMPLES: usize = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BurstKind {
    Rename,
    Delete,
    Overwrite,
}

impl BurstKind {
    fn min_files(self) -> usize {
        match self {
            Self::Rename => RENAME_BURST_FILES,
            Self::Delete => DELETE_BURST_FILES,
            Self::Overwrite => OVERWRITE_BURST_FILES,
        }
    }

    fn category(self) -> &'static str {
        match self {
            Self::Rename => "usnjrnl.rename_burst",
            Self::Delete => "usnjrnl.delete_burst",
            Self::Overwrite => "usnjrnl.overwrite_burst",
        }
    }
}

/// The journal reasons the burst rules look at.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct ReasonFlags {
    rename_new: bool,
    delete: bool,
    overwrite: bool,
}

impl ReasonFlags {
    /// From reason text such as `FILE_DELETE|CLOSE`. Names match ignoring case and
    /// underscores, and `|` or `,` separate them, so `FileDelete, Close` reads the
    /// same. A name that is not recognised is ignored: the rules then find nothing,
    /// never something wrong.
    fn parse(reason: &str) -> Self {
        let mut flags = Self::default();
        for token in reason.split(&['|', ','][..]) {
            if same_flag(token, "renamenewname") {
                flags.rename_new = true;
            } else if same_flag(token, "filedelete") {
                flags.delete = true;
            } else if same_flag(token, "dataoverwrite") {
                flags.overwrite = true;
            }
        }
        flags
    }
}

/// `token` equals `name` (lower case, no underscores) ignoring case, underscores and
/// whitespace.
fn same_flag(token: &str, name: &str) -> bool {
    token
        .chars()
        .filter(|c| *c != '_' && !c.is_whitespace())
        .map(|c| c.to_ascii_lowercase())
        .eq(name.chars())
}

/// The lower-case extension of a file name: letters and digits only, at most 16, and
/// not a name that merely starts with a dot.
fn extension_of(name: &str) -> Option<String> {
    let (stem, ext) = name.rsplit_once('.')?;
    if stem.is_empty() || ext.is_empty() || ext.len() > 16 {
        return None;
    }
    ext.chars()
        .all(|c| c.is_ascii_alphanumeric())
        .then(|| ext.to_ascii_lowercase())
}

#[derive(Debug, Clone, Copy)]
struct BurstEvent {
    time_ms: i64,
    entry: u64,
    sequence: u16,
    /// Position of the record in the caller's list, to look its name up later.
    index: u32,
}

/// Journal events gathered for the burst rules. Push every record, then call
/// [`BurstEvents::into_findings`]. Only the few fields the rules need are kept.
#[derive(Debug, Default)]
pub struct BurstEvents {
    renames: BTreeMap<String, Vec<BurstEvent>>,
    deletes: Vec<BurstEvent>,
    overwrites: Vec<BurstEvent>,
}

impl BurstEvents {
    /// Add one record. `index` is its position in the caller's list, `time_ms` its
    /// time in Unix milliseconds, `filename` its name at that moment and `reason` its
    /// reason text. A record without a reason the rules use is ignored.
    pub fn push(
        &mut self,
        index: usize,
        time_ms: i64,
        entry: u64,
        sequence: u16,
        filename: &str,
        reason: &str,
    ) {
        let flags = ReasonFlags::parse(reason);
        if !(flags.rename_new || flags.delete || flags.overwrite) {
            return;
        }
        let Ok(index) = u32::try_from(index) else {
            return;
        };
        let event = BurstEvent {
            time_ms,
            entry,
            sequence,
            index,
        };
        if flags.rename_new {
            if let Some(ext) = extension_of(filename) {
                self.renames.entry(ext).or_default().push(event);
            }
        }
        if flags.delete {
            self.deletes.push(event);
        }
        if flags.overwrite {
            self.overwrites.push(event);
        }
    }

    /// The bursts found. `describe(index)` returns the `(file name, path)` of the
    /// record at that position, for the examples.
    #[must_use]
    pub fn into_findings(self, describe: impl Fn(usize) -> (String, String)) -> Vec<Finding> {
        let mut out = Vec::new();
        for (ext, events) in self.renames {
            burst_findings(BurstKind::Rename, Some(&ext), events, &describe, &mut out);
        }
        burst_findings(BurstKind::Delete, None, self.deletes, &describe, &mut out);
        burst_findings(
            BurstKind::Overwrite,
            None,
            self.overwrites,
            &describe,
            &mut out,
        );
        out
    }
}

/// Index ranges `(first, last)` of the bursts in `events`, which must be sorted by
/// time. A window ends at each event and reaches back `window_ms`; it counts when it
/// holds `min_files` distinct files. Counting windows that overlap, or start within
/// `window_ms` of where the previous burst ended, are one burst.
fn burst_spans(events: &[BurstEvent], min_files: usize, window_ms: i64) -> Vec<(usize, usize)> {
    let mut in_window: HashMap<(u64, u16), u32> = HashMap::new();
    let mut spans: Vec<(usize, usize)> = Vec::new();
    let mut left = 0usize;
    for (right, event) in events.iter().enumerate() {
        *in_window.entry((event.entry, event.sequence)).or_insert(0) += 1;
        while event.time_ms - events[left].time_ms > window_ms {
            let key = (events[left].entry, events[left].sequence);
            if let Some(n) = in_window.get_mut(&key) {
                *n -= 1;
                if *n == 0 {
                    in_window.remove(&key);
                }
            }
            left += 1;
        }
        if in_window.len() >= min_files {
            match spans.last_mut() {
                Some(last) if events[left].time_ms - events[last.1].time_ms <= window_ms => {
                    last.1 = right;
                }
                _ => spans.push((left, right)),
            }
        }
    }
    spans
}

struct BurstSummary {
    start_ms: i64,
    end_ms: i64,
    files: usize,
    events: usize,
    /// `(file name, path)`.
    examples: Vec<(String, String)>,
}

fn burst_findings(
    kind: BurstKind,
    ext: Option<&str>,
    mut events: Vec<BurstEvent>,
    describe: &impl Fn(usize) -> (String, String),
    out: &mut Vec<Finding>,
) {
    if events.len() < kind.min_files() {
        return;
    }
    events.sort_by_key(|e| (e.time_ms, e.entry, e.sequence, e.index));
    for (first, last) in burst_spans(&events, kind.min_files(), BURST_WINDOW_MS) {
        let span = &events[first..=last];
        let mut seen: HashSet<(u64, u16)> = HashSet::new();
        let mut examples = Vec::new();
        for e in span {
            if seen.insert((e.entry, e.sequence)) && examples.len() < BURST_EXAMPLES {
                examples.push(describe(e.index as usize));
            }
        }
        out.push(burst_finding(
            kind,
            ext,
            &BurstSummary {
                start_ms: span[0].time_ms,
                end_ms: span[span.len() - 1].time_ms,
                files: seen.len(),
                events: span.len(),
                examples,
            },
        ));
    }
}

fn format_span_ms(ms: i64) -> String {
    let secs = ms as f64 / 1000.0;
    if secs < 120.0 {
        format!("{secs:.1} s")
    } else if secs < 7200.0 {
        format!("{:.1} min", secs / 60.0)
    } else {
        format!("{:.1} h", secs / 3600.0)
    }
}

fn burst_finding(kind: BurstKind, ext: Option<&str>, b: &BurstSummary) -> Finding {
    let start = rfc3339_from_unix_ms(b.start_ms);
    let end = rfc3339_from_unix_ms(b.end_ms);
    let span = format_span_ms(b.end_ms - b.start_ms);
    let (title, statement, first_limit) = match kind {
        BurstKind::Rename => (
            format!(
                "{} files renamed to .{} within {span}",
                b.files,
                ext.unwrap_or("")
            ),
            "Many files were renamed to one extension in a short time. A pattern to look at, not a verdict.",
            "Installers, updaters, sync clients and archive tools also rename many files to one extension at once.",
        ),
        BurstKind::Delete => (
            format!("{} files deleted within {span}", b.files),
            "Many files were deleted in a short time. A pattern to look at, not a verdict.",
            "Uninstalls, temporary-file cleanup and cache clearing also delete many files at once.",
        ),
        BurstKind::Overwrite => (
            format!("{} files had their data overwritten within {span}", b.files),
            "Many files had their data overwritten in a short time. A pattern to look at, not a verdict.",
            "Updates, restores from backup and some applications also rewrite many files at once.",
        ),
    };
    let mut f = Finding::new(
        kind.category(),
        &["$UsnJrnl"],
        title,
        format!(
            "{start} to {end}: {} files, {} journal events. Rule: at least {} files within {} s.",
            b.files,
            b.events,
            kind.min_files(),
            BURST_WINDOW_MS / 1000
        ),
    );
    if let Some(ext) = ext {
        f = f.fact("extension", Json::s(ext));
    }
    f.fact("window_start", Json::s(&start))
        .fact("window_end", Json::s(&end))
        .fact(
            "span_seconds",
            Json::Float((b.end_ms - b.start_ms) as f64 / 1000.0),
        )
        .fact("files", Json::UInt(b.files as u64))
        .fact("events", Json::UInt(b.events as u64))
        .fact("rule_min_files", Json::UInt(kind.min_files() as u64))
        .fact(
            "rule_window_seconds",
            Json::UInt((BURST_WINDOW_MS / 1000) as u64),
        )
        .fact(
            "examples",
            Json::Arr(
                b.examples
                    .iter()
                    .map(|(name, path)| {
                        Json::Obj(vec![
                            ("name".into(), Json::s(name)),
                            ("path".into(), Json::s(path)),
                        ])
                    })
                    .collect(),
            ),
        )
        .interpretation(
            statement,
            &[
                first_limit,
                "The journal shows that the event happened, not which program or person caused it.",
                "The rule is a fixed count; smaller bursts are not reported.",
            ],
        )
        .ordered_by(&start, 0, 0)
}

// ─── Directory index entries ($I30 slack and $LogFile) ───────────────────────

/// How many per-entry findings each of the two index sources may produce.
pub const INDEX_ENTRY_CAP: usize = 2000;

/// A directory index entry recovered from `$I30` slack space or a `$LogFile` record.
#[derive(Debug, Clone, PartialEq)]
pub struct IndexEntryHit {
    pub mft_entry: u64,
    pub sequence: u16,
    pub parent_entry: u64,
    pub parent_sequence: u16,
    pub name: String,
    pub created: u64,
    pub modified: u64,
    pub mft_modified: u64,
    pub accessed: u64,
    pub real_size: u64,
    /// Byte offset in the `$I30` stream, or the record's LSN for a `$LogFile` entry.
    pub location: u64,
    /// `$LogFile` only: the transaction the operation belongs to.
    pub transaction: Option<u32>,
    /// `$LogFile` only: true when the index is a `$INDEX_ROOT`.
    pub in_root: bool,
}

fn index_entry_facts(f: Finding, h: &IndexEntryHit) -> Finding {
    f.fact("mft_entry", Json::UInt(h.mft_entry))
        .fact("sequence", Json::UInt(u64::from(h.sequence)))
        .fact("parent_entry", Json::UInt(h.parent_entry))
        .fact("parent_sequence", Json::UInt(u64::from(h.parent_sequence)))
        .fact("name", Json::s(&h.name))
        .fact("created", Json::s(filetime_rfc3339(h.created)))
        .fact("modified", Json::s(filetime_rfc3339(h.modified)))
        .fact("mft_modified", Json::s(filetime_rfc3339(h.mft_modified)))
        .fact("accessed", Json::s(filetime_rfc3339(h.accessed)))
        .fact("real_size", Json::UInt(h.real_size))
}

/// Findings for a `$I30` stream given with `--i30`: one summary (always), then one per
/// entry found in slack space, up to [`INDEX_ENTRY_CAP`].
#[must_use]
pub fn i30_slack_findings(slack: &[IndexEntryHit], pages: u64, live_entries: u64) -> Vec<Finding> {
    let shown = slack.len().min(INDEX_ENTRY_CAP);
    let mut out =
        vec![Finding::new(
        "mft.i30_slack_summary",
        &["$I30"],
        format!("{} directory index entries found in slack space", slack.len()),
        format!(
            "{pages} index pages read, {live_entries} live entries, {} entries in unused space{}.",
            slack.len(),
            if shown < slack.len() {
                format!(" ({shown} listed)")
            } else {
                String::new()
            }
        ),
    )
    .fact("pages", Json::UInt(pages))
    .fact("live_entries", Json::UInt(live_entries))
    .fact("slack_entries", Json::UInt(slack.len() as u64))
    .fact("listed", Json::UInt(shown as u64))
    .interpretation(
        "Slack entries are names that were once in this directory's index.",
        &[
            "Slack bytes are remnants: they do not show when or why the entry was removed.",
            "Entries are recovered only when still complete; partly overwritten ones are missed.",
            "The page size is assumed to be 4096 bytes.",
        ],
    )];
    for h in slack.iter().take(shown) {
        out.push(
            index_entry_facts(
                Finding::new(
                    "mft.i30_slack",
                    &["$I30"],
                    format!("Name in directory index slack: {}", h.name),
                    format!(
                        "MFT entry {} (sequence {}) named {} under directory entry {}.",
                        h.mft_entry, h.sequence, h.name, h.parent_entry
                    ),
                ),
                h,
            )
            .fact("stream_offset", Json::UInt(h.location))
            .interpretation(
                "This name was in the directory's index and is no longer listed.",
                &["A remnant does not show when or why the entry was removed."],
            )
            .ordered_by(&filetime_rfc3339(h.mft_modified), h.mft_entry, 0),
        );
    }
    out
}

/// What the `$LogFile` operation scan counted.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReplayCounts {
    pub pages: u64,
    pub records: u64,
    pub records_skipped: u64,
    pub file_records_initialized: u64,
    pub file_records_deallocated: u64,
    pub index_entries_added: u64,
    pub index_entries_removed: u64,
    pub index_ops_undecoded: u64,
    pub transactions_committed: u64,
}

/// Findings from reading `$LogFile` operations: one summary, then one per index entry
/// removal, up to [`INDEX_ENTRY_CAP`].
#[must_use]
pub fn logfile_replay_findings(c: &ReplayCounts, removed: &[IndexEntryHit]) -> Vec<Finding> {
    let shown = removed.len().min(INDEX_ENTRY_CAP);
    let mut out = vec![Finding::new(
        "logfile.replay_summary",
        &["$LogFile"],
        format!(
            "$LogFile operations: {} index entries removed, {} added",
            c.index_entries_removed, c.index_entries_added
        ),
        format!(
            "{} records on {} pages: {} file records initialized, {} deallocated, {} transactions committed; {} records could not be read.",
            c.records,
            c.pages,
            c.file_records_initialized,
            c.file_records_deallocated,
            c.transactions_committed,
            c.records_skipped
        ),
    )
    .fact("pages", Json::UInt(c.pages))
    .fact("records", Json::UInt(c.records))
    .fact("records_skipped", Json::UInt(c.records_skipped))
    .fact("file_records_initialized", Json::UInt(c.file_records_initialized))
    .fact("file_records_deallocated", Json::UInt(c.file_records_deallocated))
    .fact("index_entries_added", Json::UInt(c.index_entries_added))
    .fact("index_entries_removed", Json::UInt(c.index_entries_removed))
    .fact("index_ops_undecoded", Json::UInt(c.index_ops_undecoded))
    .fact("transactions_committed", Json::UInt(c.transactions_committed))
    .fact("listed", Json::UInt(shown as u64))
    .interpretation(
        "Counts of what the log records of this period describe.",
        &[
            "The log is circular: only the most recent activity is present.",
            "Records that continue onto another page are skipped, not joined.",
            "The record layout has not been checked here against real data.",
        ],
    )];
    for h in removed.iter().take(shown) {
        out.push(
            index_entry_facts(
                Finding::new(
                    "logfile.index_entry_removed",
                    &["$LogFile"],
                    format!("Directory index entry removed: {}", h.name),
                    format!(
                        "MFT entry {} (sequence {}) named {} left directory entry {}'s index (LSN {}).",
                        h.mft_entry, h.sequence, h.name, h.parent_entry, h.location
                    ),
                ),
                h,
            )
            .fact("lsn", Json::UInt(h.location))
            .fact("transaction", Json::opt(h.transaction.map(|t| Json::UInt(u64::from(t)))))
            .fact("index", Json::s(if h.in_root { "root" } else { "allocation" }))
            .interpretation(
                "This name was taken out of a directory index.",
                &[
                    "A removal is a delete, a rename away from this name, or a move; the log alone does not say which.",
                ],
            )
            .ordered_by(&filetime_rfc3339(h.mft_modified), h.mft_entry, h.location as i64),
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run() -> RunInfo {
        RunInfo {
            tool: "ntfs-mode".into(),
            tool_version: "0.0.0".into(),
            image: Some("x.E01".into()),
            container: Some("EWF v1".into()),
            partition: Some((4096, 10.5)),
            artefacts: vec![
                ArtefactStatus::read("$MFT", vec![("records".into(), Json::UInt(3))]),
                ArtefactStatus::missing("$Bitmap", "not extracted"),
            ],
        }
    }

    fn ghost(usn: i64, time: &str) -> Ghost {
        Ghost {
            usn,
            time: time.into(),
            mft_entry: 7,
            mft_sequence: 1,
            parent_entry: 5,
            parent_sequence: 5,
            filename: "a\"b\\c.txt".into(),
            reasons: vec!["DATA_OVERWRITE".into(), "CLOSE".into()],
            lsn: 99,
        }
    }

    fn window() -> JournalWindow {
        JournalWindow {
            records: 10,
            first_usn: 0,
            last_usn: 500,
            first_time: "2020-01-01T00:00:00Z".into(),
            last_time: "2020-01-02T00:00:00Z".into(),
            size_bytes: 1000,
        }
    }

    #[test]
    fn json_escapes_and_orders() {
        let v = Json::Obj(vec![
            ("b".into(), Json::s("q\"\\\n\t\u{1}é")),
            (
                "a".into(),
                Json::Arr(vec![Json::Int(-1), Json::Null, Json::Bool(true)]),
            ),
        ]);
        assert_eq!(
            v.to_json(),
            "{\"b\":\"q\\\"\\\\\\n\\t\\u0001é\",\"a\":[-1,null,true]}"
        );
    }

    #[test]
    fn non_finite_floats_become_null() {
        assert_eq!(Json::Float(f64::NAN).to_json(), "null");
        assert_eq!(Json::Float(f64::INFINITY).to_json(), "null");
        assert_eq!(Json::Float(1818.9).to_json(), "1818.9");
    }

    #[test]
    fn plain_rendering() {
        assert_eq!(Json::Null.to_plain(), "-");
        assert_eq!(Json::strs(["a", "b"]).to_plain(), "a, b");
        assert_eq!(Json::UInt(5).to_plain(), "5");
        assert_eq!(
            Json::Obj(vec![("k".into(), Json::s("v"))]).to_plain(),
            "k=v"
        );
    }

    #[test]
    fn jsonl_has_header_findings_and_summary() {
        let f = vec![ghost_record(
            &ghost(900, "2020-01-02T01:00:00Z"),
            Some(&window()),
        )];
        let rep = Report::new(run(), f);
        let out = rep.to_jsonl();
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 3);
        assert!(lines[0].starts_with("{\"record\":\"run\",\"schema\":\"findings/1\""));
        assert!(lines[0].contains("\"$Bitmap\":{\"read\":false,\"reason\":\"not extracted\"}"));
        assert!(lines[1].starts_with("{\"record\":\"finding\",\"id\":\"F000001\""));
        assert!(lines[1].contains("a\\\"b\\\\c.txt"));
        assert!(lines[2].contains("\"findings\":1"));
        assert!(lines[2].contains("\"logfile.ghost_record\":1"));
        assert!(out.ends_with('\n'));
    }

    #[test]
    fn every_line_is_one_line() {
        let rep = Report::new(run(), vec![journal_window(&window())]);
        for l in rep.to_jsonl().lines() {
            assert!(!l.contains('\n'));
        }
    }

    #[test]
    fn output_is_independent_of_input_order() {
        let a = ghost_record(&ghost(900, "2020-01-02T01:00:00Z"), None);
        let b = ghost_record(&ghost(100, "2020-01-02T00:00:00Z"), None);
        let w = journal_window(&window());
        let one = Report::new(run(), vec![a.clone(), b.clone(), w.clone()]).to_jsonl();
        let two = Report::new(run(), vec![w, b, a]).to_jsonl();
        assert_eq!(one, two);
    }

    #[test]
    fn category_then_time_then_entry_order() {
        let late = ghost_record(&ghost(900, "2020-01-03T00:00:00Z"), None);
        let early = ghost_record(&ghost(100, "2020-01-01T00:00:00Z"), None);
        let win = journal_window(&window());
        let rep = Report::new(run(), vec![late, early, win]);
        let cats: Vec<&str> = rep.findings.iter().map(|f| f.category).collect();
        assert_eq!(
            cats,
            [
                "usnjrnl.window",
                "logfile.ghost_record",
                "logfile.ghost_record"
            ]
        );
        assert_eq!(rep.findings[1].sort_usn, 100);
        let ids: Vec<&str> = rep.findings.iter().map(|f| f.id.as_str()).collect();
        assert_eq!(ids, ["F000001", "F000002", "F000003"]);
    }

    #[test]
    fn unknown_category_sorts_last() {
        let odd = Finding::new("zzz.other", &["$MFT"], "t", "s");
        let win = journal_window(&window());
        let rep = Report::new(run(), vec![odd, win]);
        assert_eq!(rep.findings[1].category, "zzz.other");
    }

    #[test]
    fn empty_report_is_valid() {
        let rep = Report::new(run(), vec![]);
        let out = rep.to_jsonl();
        assert_eq!(out.lines().count(), 2);
        assert!(out.contains("\"findings\":0,\"by_category\":{}"));
        assert!(rep.to_text().contains("no findings"));
    }

    #[test]
    fn ghost_mentions_position_only_when_beyond_journal() {
        let beyond = ghost_record(&ghost(900, "t"), Some(&window()));
        assert!(beyond
            .summary
            .contains("beyond the last parsed journal USN (500)"));
        let inside = ghost_record(&ghost(100, "t"), Some(&window()));
        assert!(!inside.summary.contains("beyond"));
        let none = ghost_record(&ghost(900, "t"), None);
        assert!(!none.summary.contains("beyond"));
        assert!(none
            .facts
            .iter()
            .all(|(k, _)| k != "last_parsed_journal_usn"));
    }

    #[test]
    fn set_aside_only_when_something_was_set_aside() {
        assert!(set_aside(0, &[], 10).is_none());
        let f = set_aside(219, &[("timestamp outside 2000-2100".into(), 219)], 3356).unwrap();
        assert!(f.title.starts_with("219 "));
        assert!(f.summary.contains("219 with timestamp outside 2000-2100"));
    }

    fn stomp(entry: u64) -> Timestomp {
        Timestomp {
            mft_entry: entry,
            filename: format!("f{entry}.txt"),
            path: format!(".\\f{entry}.txt"),
            si_created: Some("2020-01-01T00:00:00Z".into()),
            si_modified: None,
            fn_created: Some("2021-01-01T00:00:00Z".into()),
        }
    }

    #[test]
    fn timestomp_summary_counts_all_and_shows_five_examples() {
        let all: Vec<Timestomp> = (1..=8).map(stomp).collect();
        let f = timestomp_summary(&all, false);
        assert_eq!(f.category, "mft.timestomp_summary");
        assert!(f.title.starts_with("8 MFT entries"));
        let json = f.to_json().to_json();
        assert!(json.contains("\"entries_matching\":8"));
        assert!(json.contains("\"each_entry_listed\":false"));
        assert!(json.contains("f5.txt") && !json.contains("f6.txt"));
        assert!(f.limits.iter().any(|l| l.contains("--detect-timestomping")));
    }

    #[test]
    fn timestomp_summary_when_listed_omits_the_hint_and_zero_is_stated() {
        let f = timestomp_summary(&[stomp(1)], true);
        assert!(f.to_json().to_json().contains("\"each_entry_listed\":true"));
        assert!(!f.limits.iter().any(|l| l.contains("--detect-timestomping")));
        let none = timestomp_summary(&[], false);
        assert!(none.title.starts_with("0 MFT entries"));
    }

    #[test]
    fn timestomp_summary_sorts_before_the_entries() {
        let report = Report::new(
            RunInfo {
                tool: "t".into(),
                tool_version: "0".into(),
                image: None,
                container: None,
                partition: None,
                artefacts: vec![],
            },
            vec![
                timestomp_indicator(&stomp(1)),
                timestomp_summary(&[stomp(1)], true),
            ],
        );
        assert_eq!(report.findings[0].category, "mft.timestomp_summary");
        assert_eq!(report.findings[1].category, "mft.timestomp_indicator");
    }

    #[test]
    fn mirror_finding_both_ways() {
        let ok = mftmirr(true, &[]);
        assert_eq!(ok.facts[0], ("consistent".to_string(), Json::Bool(true)));
        let bad = mftmirr(false, &[(2, "$LogFile".into(), 12)]);
        assert!(bad.summary.contains("entry 2 ($LogFile): 12 bytes differ"));
        assert_eq!(bad.facts[0].1, Json::Bool(false));
    }

    #[test]
    fn builtin_owner_rule() {
        for sid in [
            "S-1-5-18",
            "S-1-5-19",
            "S-1-5-20",
            "S-1-5-32-544",
            "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
        ] {
            assert!(is_builtin_owner(sid), "{sid}");
        }
        assert!(!is_builtin_owner("S-1-5-21-1-2-3-512"));
        assert!(!is_builtin_owner("S-1-5-32-545"));
        assert!(!is_builtin_owner(""));
    }

    #[test]
    fn malformed_header_only_when_there_is_something_to_say() {
        assert!(malformed_header(505, 0, 0, 0).is_none());
        assert!(malformed_header(505, 1, 0, 0).is_some());
        assert!(malformed_header(505, 0, 0, 3).is_some());
    }

    #[test]
    fn deleted_file_statuses_have_distinct_labels_and_wording() {
        let all = [
            DataStatus::AllFree,
            DataStatus::PartlyAllocated,
            DataStatus::AllAllocated,
            DataStatus::Resident,
            DataStatus::NoData,
            DataStatus::Unknown,
            DataStatus::NotAssessed,
        ];
        let labels: std::collections::BTreeSet<_> = all.iter().map(|s| s.label()).collect();
        assert_eq!(labels.len(), all.len());
        let words: std::collections::BTreeSet<_> = all.iter().map(|s| s.reading().0).collect();
        assert_eq!(words.len(), all.len());
    }

    #[test]
    fn deleted_file_falls_back_when_name_unknown() {
        let d = DeletedFile {
            mft_entry: 87061,
            mft_sequence: 6,
            name: None,
            path: None,
            is_directory: false,
            size: None,
            security_id: Some(685),
            owner: Some("Administrators (S-1-5-32-544)".into()),
            status: DataStatus::AllFree,
        };
        let f = deleted_file(&d);
        assert!(f.title.contains("MFT entry 87061"));
        assert!(f.summary.contains("Owner Administrators"));
        assert_eq!(
            f.facts.iter().find(|(k, _)| k == "filename").unwrap().1,
            Json::Null
        );
    }

    #[test]
    fn carve_result_wording() {
        let mut c = CarveResult {
            scope: "free".into(),
            ranges: Some(106),
            scanned_mb: 1847.5,
            partition_mb: 11168.0,
            usn_carved: 0,
            mft_carved: 0,
            duplicates_removed: 0,
        };
        assert_eq!(carve_result(&c).title, "Carving found no extra records");
        assert!(carve_result(&c).summary.contains("106 free ranges"));
        c.scope = "all".into();
        c.usn_carved = 2;
        assert!(carve_result(&c)
            .title
            .contains("2 USN records and 0 MFT entries"));
        assert!(carve_result(&c).summary.contains("the whole partition"));
    }

    #[test]
    fn text_report_names_unread_artefacts_and_lists_findings() {
        let rep = Report::new(run(), vec![journal_window(&window())]);
        let t = rep.to_text();
        assert!(t.contains("FINDINGS  ntfs-mode 0.0.0"));
        assert!(t.contains("Partition:  offset 4096, 10.5 MB"));
        assert!(t.contains("$Bitmap    NOT READ: not extracted"));
        assert!(t.contains("[F000001] usnjrnl.window  ($UsnJrnl)"));
        assert!(t.contains("    records: 10"));
        assert!(t.contains("  Reading: This is the span"));
        assert!(t.contains("Total: 1 findings"));
    }

    #[test]
    fn counts_follow_category_order() {
        let rep = Report::new(
            run(),
            vec![
                carve_result(&CarveResult {
                    scope: "all".into(),
                    ranges: None,
                    scanned_mb: 1.0,
                    partition_mb: 1.0,
                    usn_carved: 0,
                    mft_carved: 0,
                    duplicates_removed: 0,
                }),
                journal_window(&window()),
            ],
        );
        let c: Vec<&str> = rep.counts().iter().map(|(c, _)| *c).collect();
        assert_eq!(c, ["usnjrnl.window", "carve.result"]);
    }

    // ─── time text ───────────────────────────────────────────────────────────

    #[test]
    fn rfc3339_matches_known_dates() {
        for (secs, text) in [
            (0, "1970-01-01T00:00:00"),
            (1_600_000_000, "2020-09-13T12:26:40"),
            (-1, "1969-12-31T23:59:59"),
            (951_782_400, "2000-02-29T00:00:00"),
            (1_709_164_800, "2024-02-29T00:00:00"),
            (4_102_444_800, "2100-01-01T00:00:00"),
            (253_402_300_799, "9999-12-31T23:59:59"),
        ] {
            assert_eq!(rfc3339_from_unix(secs, 0), format!("{text}.000000000Z"));
        }
        assert_eq!(
            rfc3339_from_unix(1_600_000_000, 123_456_789),
            "2020-09-13T12:26:40.123456789Z"
        );
    }

    #[test]
    fn filetime_text_keeps_100_ns_precision() {
        assert_eq!(filetime_rfc3339(0), "1601-01-01T00:00:00.000000000Z");
        assert_eq!(
            filetime_rfc3339(116_444_736_000_000_000),
            "1970-01-01T00:00:00.000000000Z"
        );
        assert_eq!(
            filetime_rfc3339(116_444_736_000_000_001),
            "1970-01-01T00:00:00.000000100Z"
        );
        assert_eq!(
            filetime_rfc3339(132_000_000_000_000_000 + 1_234_567),
            "2019-04-17T18:40:00.123456700Z"
        );
        let _ = filetime_rfc3339(u64::MAX); // out of any real range, but must not panic
    }

    // ─── whole-second timestamps ─────────────────────────────────────────────

    fn hit(entry: u64, fn_fraction: Option<bool>) -> PrecisionHit {
        PrecisionHit {
            mft_entry: entry,
            mft_sequence: 2,
            filename: Some(format!("f{entry}.txt")),
            path: Some(format!(".\\f{entry}.txt")),
            in_use: true,
            is_directory: false,
            si_created: "2020-01-01T00:00:00.000000000Z".into(),
            si_modified: "2020-01-02T00:00:00.000000000Z".into(),
            fn_created: fn_fraction.map(|_| "2020-06-01T10:00:00.123456700Z".into()),
            fn_created_has_subsecond: fn_fraction,
        }
    }

    #[test]
    fn precision_tally_counts_all_but_keeps_only_examples_unless_asked() {
        let mut t = PrecisionTally::new(false);
        for i in 0..8 {
            t.add(hit(i, if i % 2 == 0 { Some(true) } else { None }));
        }
        assert_eq!(t.total(), 8);
        let found = t.into_findings();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].category, "mft.timestomp_precision_summary");
        let json = found[0].to_json().to_json();
        assert!(json.contains("\"entries_matching\":8"));
        assert!(json.contains("\"entries_with_fn_fraction\":4"));
        assert!(json.contains("\"each_entry_listed\":false"));
        assert!(json.contains("f4.txt") && !json.contains("f5.txt"));
        assert!(found[0]
            .limits
            .iter()
            .any(|l| l.contains("--detect-timestomping")));
    }

    #[test]
    fn precision_tally_lists_every_entry_when_asked() {
        let mut t = PrecisionTally::new(true);
        for i in 0..8 {
            t.add(hit(i, Some(false)));
        }
        let found = t.into_findings();
        assert_eq!(found.len(), 9);
        let json = found[0].to_json().to_json();
        assert!(json.contains("\"each_entry_listed\":true"));
        assert!(json.contains("\"entries_with_fn_fraction\":0"));
        assert!(!found[0]
            .limits
            .iter()
            .any(|l| l.contains("--detect-timestomping")));
        let rep = Report::new(run(), found);
        assert_eq!(rep.findings[0].category, "mft.timestomp_precision_summary");
        assert!(rep.findings[1..]
            .iter()
            .all(|f| f.category == "mft.timestomp_precision"));
    }

    #[test]
    fn precision_summary_states_a_zero_count() {
        let found = PrecisionTally::new(false).into_findings();
        assert_eq!(found.len(), 1);
        assert!(found[0].title.starts_with("0 MFT entries"));
    }

    #[test]
    fn precision_finding_wording_and_fallbacks() {
        let mut h = hit(7, None);
        h.path = None;
        h.filename = None;
        let f = timestomp_precision(&h);
        assert!(f.title.ends_with("MFT entry 7"), "{}", f.title);
        assert!(f.summary.contains("FN created unknown."));
        let json = f.to_json().to_json();
        assert!(json.contains("\"fn_created_has_fraction\":null"));
        assert!(json.contains("\"path\":null"));
        let with_fn = timestomp_precision(&hit(3, Some(true)));
        assert!(with_fn
            .to_json()
            .to_json()
            .contains("\"fn_created_has_fraction\":true"));
        assert!(with_fn.title.ends_with(".\\f3.txt"));
        assert!(with_fn.limits.iter().any(|l| l.contains("indicator")));
    }

    #[test]
    fn new_categories_are_in_the_output_order() {
        for c in [
            "usnjrnl.rename_burst",
            "usnjrnl.delete_burst",
            "usnjrnl.overwrite_burst",
            "mft.timestomp_precision_summary",
            "mft.timestomp_precision",
        ] {
            assert!(CATEGORY_ORDER.contains(&c), "{c}");
        }
        assert_eq!(
            timestomp_precision(&hit(1, None)).category,
            "mft.timestomp_precision"
        );
    }

    // ─── bursts ──────────────────────────────────────────────────────────────

    /// 2020-09-13T12:26:40Z in Unix milliseconds.
    const T0: i64 = 1_600_000_000_000;

    fn describe(i: usize) -> (String, String) {
        (format!("name{i}"), format!(".\\dir\\name{i}"))
    }

    /// `files` distinct files renamed to `.ext`, `step_ms` apart from `start_ms`.
    fn push_renames(
        ev: &mut BurstEvents,
        files: u64,
        start_ms: i64,
        step_ms: i64,
        ext: &str,
        entry_base: u64,
    ) {
        for i in 0..files {
            ev.push(
                (entry_base + i) as usize,
                start_ms + i as i64 * step_ms,
                entry_base + i,
                1,
                &format!("f{i}.{ext}"),
                "RENAME_NEW_NAME|CLOSE",
            );
        }
    }

    #[test]
    fn reason_flags_read_the_names_the_rules_use() {
        let none = ReasonFlags::default();
        assert_eq!(
            ReasonFlags::parse("FILE_DELETE|CLOSE"),
            ReasonFlags {
                delete: true,
                ..none
            }
        );
        let both = ReasonFlags::parse("DATA_OVERWRITE|RENAME_NEW_NAME");
        assert!(both.overwrite && both.rename_new && !both.delete);
        assert!(ReasonFlags::parse("FileDelete, Close").delete);
        assert!(ReasonFlags::parse("file_delete | close").delete);
        assert_eq!(ReasonFlags::parse("RENAME_OLD_NAME"), none);
        assert_eq!(ReasonFlags::parse("FILE_DELETED_LATER"), none);
        assert_eq!(ReasonFlags::parse(""), none);
    }

    #[test]
    fn extension_rules() {
        assert_eq!(extension_of("a.LOCKED").as_deref(), Some("locked"));
        assert_eq!(extension_of("a.tar.gz").as_deref(), Some("gz"));
        assert_eq!(extension_of(".gitignore"), None);
        assert_eq!(extension_of("noext"), None);
        assert_eq!(extension_of("trailing."), None);
        assert_eq!(extension_of("a.b c"), None);
        assert_eq!(extension_of("a.ünï"), None);
        assert_eq!(extension_of("a.12345678901234567"), None);
        assert!(extension_of("a.1234567890123456").is_some());
    }

    #[test]
    fn rename_burst_at_the_threshold_is_one_finding() {
        let mut ev = BurstEvents::default();
        push_renames(&mut ev, 100, T0, 500, "locked", 1000);
        let found = ev.into_findings(describe);
        assert_eq!(found.len(), 1);
        let f = &found[0];
        assert_eq!(f.category, "usnjrnl.rename_burst");
        assert!(
            f.title
                .starts_with("100 files renamed to .locked within 49.5 s"),
            "{}",
            f.title
        );
        let json = f.to_json().to_json();
        assert!(json.contains("\"extension\":\"locked\""));
        assert!(json.contains("\"files\":100,\"events\":100"));
        assert!(json.contains("\"rule_min_files\":100,\"rule_window_seconds\":60"));
        assert!(json.contains("\"name\":\"name1000\"") && json.contains("\"name\":\"name1004\""));
        assert!(
            !json.contains("\"name\":\"name1005\""),
            "five examples at most"
        );
        assert!(f
            .facts
            .iter()
            .any(|(k, v)| k == "window_start" && *v == Json::s("2020-09-13T12:26:40.000000000Z")));
        assert!(f.limits.iter().any(|l| l.contains("not which program")));
    }

    #[test]
    fn one_file_short_of_the_threshold_finds_nothing() {
        let mut ev = BurstEvents::default();
        push_renames(&mut ev, 99, T0, 500, "locked", 1000);
        assert!(ev.into_findings(describe).is_empty());
    }

    #[test]
    fn the_same_file_renamed_many_times_counts_once() {
        let mut ev = BurstEvents::default();
        for i in 0..300 {
            ev.push(
                i,
                T0 + i as i64 * 10,
                77,
                1,
                "same.locked",
                "RENAME_NEW_NAME",
            );
        }
        assert!(ev.into_findings(describe).is_empty());
    }

    #[test]
    fn renames_to_different_extensions_are_counted_apart() {
        let mut mixed = BurstEvents::default();
        push_renames(&mut mixed, 60, T0, 400, "aaa", 1000);
        push_renames(&mut mixed, 60, T0 + 200, 400, "bbb", 5000);
        assert!(mixed.into_findings(describe).is_empty());

        let mut each = BurstEvents::default();
        push_renames(&mut each, 100, T0, 400, "aaa", 1000);
        push_renames(&mut each, 100, T0 + 200, 400, "bbb", 5000);
        let found = each.into_findings(describe);
        assert_eq!(found.len(), 2);
        assert!(found[0].title.contains(".aaa") && found[1].title.contains(".bbb"));
    }

    #[test]
    fn spread_out_activity_is_not_a_burst() {
        let mut ev = BurstEvents::default();
        // 300 files, one every 2 s: never more than 31 inside any 60 s window.
        push_renames(&mut ev, 300, T0, 2_000, "slow", 1000);
        assert!(ev.into_findings(describe).is_empty());
    }

    #[test]
    fn distant_bursts_are_separate_and_close_ones_merge() {
        let mut far = BurstEvents::default();
        push_renames(&mut far, 100, T0, 100, "x", 1000);
        push_renames(&mut far, 100, T0 + 600_000, 100, "x", 5000);
        assert_eq!(far.into_findings(describe).len(), 2);

        let mut near = BurstEvents::default();
        push_renames(&mut near, 100, T0, 100, "x", 1000);
        push_renames(&mut near, 100, T0 + 40_000, 100, "x", 5000);
        let found = near.into_findings(describe);
        assert_eq!(found.len(), 1);
        assert!(found[0]
            .to_json()
            .to_json()
            .contains("\"files\":200,\"events\":200"));
    }

    #[test]
    fn a_long_steady_burst_is_one_finding() {
        // Ten minutes at two distinct files a second: every 60 s window holds 120.
        let mut ev = BurstEvents::default();
        push_renames(&mut ev, 1200, T0, 500, "steady", 1000);
        let found = ev.into_findings(describe);
        assert_eq!(found.len(), 1);
        assert!(found[0].title.contains("1200 files"));
        assert!(
            found[0].title.contains("within 10.0 min"),
            "{}",
            found[0].title
        );
    }

    #[test]
    fn delete_and_overwrite_rules_have_their_own_thresholds() {
        let run_rule = |n: u64, reason: &str| {
            let mut ev = BurstEvents::default();
            for i in 0..n {
                ev.push(
                    i as usize,
                    T0 + i as i64 * 10,
                    9000 + i,
                    1,
                    &format!("d{i}.txt"),
                    reason,
                );
            }
            ev.into_findings(describe)
        };
        assert!(run_rule(199, "FILE_DELETE|CLOSE").is_empty());
        let del = run_rule(200, "FILE_DELETE|CLOSE");
        assert_eq!(del.len(), 1);
        assert_eq!(del[0].category, "usnjrnl.delete_burst");
        assert!(del[0].title.starts_with("200 files deleted within"));
        assert!(del[0].facts.iter().all(|(k, _)| k != "extension"));

        assert!(run_rule(499, "DATA_OVERWRITE|CLOSE").is_empty());
        let over = run_rule(500, "DATA_OVERWRITE|CLOSE");
        assert_eq!(over.len(), 1);
        assert_eq!(over[0].category, "usnjrnl.overwrite_burst");
        assert!(over[0].title.contains("had their data overwritten"));
    }

    #[test]
    fn a_record_with_two_reasons_counts_for_each_rule() {
        let both = |n: u64| {
            let mut ev = BurstEvents::default();
            for i in 0..n {
                ev.push(
                    i as usize,
                    T0 + i as i64 * 10,
                    9000 + i,
                    1,
                    &format!("d{i}.txt"),
                    "DATA_OVERWRITE|FILE_DELETE",
                );
            }
            ev.into_findings(describe)
        };
        let some = both(200);
        assert_eq!(some.len(), 1);
        assert_eq!(some[0].category, "usnjrnl.delete_burst");
        let cats: Vec<&str> = both(500).iter().map(|f| f.category).collect();
        assert_eq!(cats, ["usnjrnl.delete_burst", "usnjrnl.overwrite_burst"]);
    }

    #[test]
    fn records_without_a_rule_reason_are_ignored() {
        let mut ev = BurstEvents::default();
        for i in 0..1000 {
            ev.push(i, T0 + i as i64, i as u64, 1, "a.txt", "FILE_CREATE|CLOSE");
        }
        ev.push(0, T0, 1, 1, "a.txt", "");
        assert!(ev.deletes.is_empty() && ev.overwrites.is_empty() && ev.renames.is_empty());
        assert!(ev.into_findings(describe).is_empty());
    }

    #[test]
    fn burst_output_does_not_depend_on_push_order() {
        let build = |reverse: bool| {
            let mut ev = BurstEvents::default();
            let mut records: Vec<(usize, i64)> =
                (0..120).map(|i| (i, T0 + i as i64 * 300)).collect();
            if reverse {
                records.reverse();
            }
            for (i, t) in records {
                ev.push(
                    i,
                    t,
                    500 + i as u64,
                    1,
                    &format!("f{i}.zzz"),
                    "RENAME_NEW_NAME",
                );
            }
            Report::new(run(), ev.into_findings(describe)).to_jsonl()
        };
        assert_eq!(build(false), build(true));
    }
}

#[cfg(test)]
mod index_tests {
    use super::*;

    fn hit(entry: u64, name: &str) -> IndexEntryHit {
        IndexEntryHit {
            mft_entry: entry,
            sequence: 2,
            parent_entry: 5,
            parent_sequence: 5,
            name: name.into(),
            created: 132_000_000_000_000_000,
            modified: 132_000_000_000_000_000,
            mft_modified: 132_000_000_000_000_000,
            accessed: 132_000_000_000_000_000,
            real_size: 10,
            location: 4096,
            transaction: Some(7),
            in_root: false,
        }
    }

    #[test]
    fn i30_findings_have_a_summary_and_one_per_entry() {
        let f = i30_slack_findings(&[hit(9, "a"), hit(8, "b")], 3, 12);
        assert_eq!(f.len(), 3);
        assert_eq!(f[0].category, "mft.i30_slack_summary");
        assert!(f[0].to_json_text().contains("\"slack_entries\":2"));
        assert_eq!(f[1].category, "mft.i30_slack");
        assert!(f[1].limits.iter().any(|l| l.contains("remnant")));
        let none = i30_slack_findings(&[], 1, 0);
        assert_eq!(none.len(), 1);
        assert!(none[0].to_json_text().contains("\"slack_entries\":0"));
    }

    #[test]
    fn i30_listing_is_capped_and_says_so() {
        let many: Vec<_> = (0..INDEX_ENTRY_CAP as u64 + 5)
            .map(|i| hit(i + 1, "x"))
            .collect();
        let f = i30_slack_findings(&many, 1, 0);
        assert_eq!(f.len(), INDEX_ENTRY_CAP + 1);
        assert!(f[0].summary.contains("listed"));
    }

    #[test]
    fn replay_findings_list_removed_names() {
        let c = ReplayCounts {
            index_entries_removed: 1,
            records: 5,
            ..ReplayCounts::default()
        };
        let f = logfile_replay_findings(&c, &[hit(9, "gone.txt")]);
        assert_eq!(f.len(), 2);
        assert_eq!(f[0].category, "logfile.replay_summary");
        assert_eq!(f[1].category, "logfile.index_entry_removed");
        let j = f[1].to_json_text();
        assert!(j.contains("\"transaction\":7"), "{j}");
        assert!(j.contains("\"index\":\"allocation\""), "{j}");
        assert!(f[1].limits.iter().any(|l| l.contains("rename")));
        assert_eq!(logfile_replay_findings(&c, &[]).len(), 1);
    }

    #[test]
    fn new_index_categories_are_ordered() {
        for c in [
            "mft.i30_slack_summary",
            "mft.i30_slack",
            "logfile.replay_summary",
            "logfile.index_entry_removed",
        ] {
            assert!(CATEGORY_ORDER.contains(&c), "{c}");
        }
    }
}
