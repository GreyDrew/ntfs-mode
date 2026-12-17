// Copyright 2026 Midg.Inc Forensics. Licensed under the Apache License, Version 2.0.
//! The HTML triage report: case details, a summary, image integrity, claims
//! grouped by confidence, and an evidence appendix.
//!
//! It is built from the findings (see `crate::findings`), so the report and the
//! findings file always say the same thing. Everything that comes from an image
//! is HTML-escaped. The output is deterministic: the generation time is passed in.
//!
//! **Confidence** here is corroboration, not probability. A claim that rests on
//! three or more artefacts is HIGH, two is MEDIUM, one is LOW. It says how many
//! independent sources the claim draws on, not how likely it is to be right.

use crate::findings::{Finding, Json, Report};
use std::fmt::Write as _;

/// Case details typed in by the examiner. Any field may be empty.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CaseInfo {
    pub evidence_number: String,
    pub examiner: String,
    pub email: String,
    pub notes: String,
}

impl CaseInfo {
    fn is_empty(&self) -> bool {
        [
            &self.evidence_number,
            &self.examiner,
            &self.email,
            &self.notes,
        ]
        .iter()
        .all(|s| s.trim().is_empty())
    }
}

/// Hashes of the image file, as supplied by the caller. ntfs-mode does not
/// compute or verify them; the report says so.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImageHashes {
    pub md5: Option<String>,
    pub sha1: Option<String>,
    pub sha256: Option<String>,
}

/// Corroboration band of a claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Band {
    High,
    Medium,
    Low,
}

impl Band {
    fn label(self) -> &'static str {
        match self {
            Self::High => "HIGH",
            Self::Medium => "MEDIUM",
            Self::Low => "LOW",
        }
    }
    fn class(self) -> &'static str {
        match self {
            Self::High => "score-high",
            Self::Medium => "score-medium",
            Self::Low => "score-low",
        }
    }
    fn title(self) -> &'static str {
        match self {
            Self::High => "High confidence",
            Self::Medium => "Medium confidence",
            Self::Low => "Low confidence",
        }
    }
}

/// The band for a finding: how many distinct artefacts it draws on.
#[must_use]
pub fn band(f: &Finding) -> Band {
    let mut names: Vec<&str> = f.artefacts.to_vec();
    names.sort_unstable();
    names.dedup();
    match names.len() {
        0 | 1 => Band::Low,
        2 => Band::Medium,
        _ => Band::High,
    }
}

/// Escape text for HTML element content and quoted attributes.
#[must_use]
pub fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

fn e(s: &str) -> String {
    escape_html(s)
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

fn is_time_key(key: &str) -> bool {
    key == "time"
        || key.ends_with("_time")
        || key.ends_with("_created")
        || key.ends_with("_modified")
        || key.ends_with("_observed_at")
        || key.ends_with("_earliest")
}

fn fact<'a>(f: &'a Finding, key: &str) -> Option<&'a Json> {
    f.facts.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

/// Render the report. `generated` is an RFC 3339 UTC time supplied by the caller.
#[must_use]
pub fn render(report: &Report, case: &CaseInfo, hashes: &ImageHashes, generated: &str) -> String {
    let mut h = String::with_capacity(64 * 1024);
    let _ = write!(
        h,
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"UTF-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <title>ntfs-mode: Triage Report</title>\n<style>\n{CSS}</style>\n</head>\n<body>\n\
         <div class=\"container\">\n"
    );

    let version = e(&report.run.tool_version);
    let when = e(generated);
    let _ = write!(
        h,
        "<div class=\"report-header\">\n<h1>NTFS Artefact Triage Report</h1>\n\
         <div class=\"subtitle\">Proposed reconstruction · ntfs-mode {version} · Generated {when}</div>\n</div>\n"
    );

    case_block(&mut h, case);
    summary_block(&mut h, report);
    integrity_block(&mut h, report, hashes);
    claims_block(&mut h, report);
    appendix_block(&mut h, report);

    let _ = write!(
        h,
        "<div class=\"report-footer\">\n<strong>Proposed reconstruction.</strong> Every claim is an \
         interpretation of the cited artefacts and is subject to examiner validation.<br>\n\
         Confidence counts how many of the six artefacts a claim rests on. It is not a probability.<br>\n\
         ntfs-mode {version} · Generated {when}<br>\n\
         ntfs-mode by Midg.Inc Forensics, based on usnjrnl-forensic by Security Ronin. Licensed under Apache 2.0.\n\
         </div>\n</div>\n</body>\n</html>\n"
    );
    h
}

fn row(h: &mut String, class: &str, k: &str, v: &str) {
    let _ = writeln!(
        h,
        "<div class=\"{class}\"><span class=\"k\">{}</span><span class=\"v\">{}</span></div>",
        e(k),
        e(v)
    );
}

fn case_block(h: &mut String, case: &CaseInfo) {
    h.push_str("<h2>Case Details</h2>\n");
    if case.is_empty() {
        h.push_str("<div class=\"case-meta\"><div class=\"row\"><span class=\"k\">Case details</span><span class=\"v\">None were provided for this run.</span></div></div>\n");
        return;
    }
    h.push_str("<div class=\"case-meta\">\n");
    for (k, v) in [
        ("Evidence number", &case.evidence_number),
        ("Examiner", &case.examiner),
        ("Email", &case.email),
        ("Notes", &case.notes),
    ] {
        if !v.trim().is_empty() {
            row(h, "row", k, v.trim());
        }
    }
    h.push_str("</div>\n");
}

fn counts(report: &Report) -> (usize, usize, usize) {
    let (mut hi, mut me, mut lo) = (0, 0, 0);
    for f in &report.findings {
        match band(f) {
            Band::High => hi += 1,
            Band::Medium => me += 1,
            Band::Low => lo += 1,
        }
    }
    (hi, me, lo)
}

fn summary_block(h: &mut String, report: &Report) {
    let (hi, me, lo) = counts(report);
    let total = report.findings.len();
    let read = report.run.artefacts.iter().filter(|a| a.read).count();
    let unread: Vec<&str> = report
        .run
        .artefacts
        .iter()
        .filter(|a| !a.read)
        .map(|a| a.name)
        .collect();
    h.push_str("<h2>Executive Summary</h2>\n<div class=\"exec-summary\">");
    let _ = write!(
        h,
        "ntfs-mode produced <span class=\"confidence-inline\">{total}</span> {} from the {read} of 6 NTFS artefacts it could read: \
         <span class=\"confidence-inline\">{hi} HIGH</span>, <span class=\"confidence-inline\">{me} MEDIUM</span>, \
         <span class=\"confidence-inline\">{lo} LOW</span>.",
        if total == 1 { "claim" } else { "claims" },
    );
    if !unread.is_empty() {
        let _ = write!(
            h,
            " <strong>Not read:</strong> {}. A missing artefact is not a clean result: claims that need it could not be made.",
            e(&unread.join(", "))
        );
    }
    h.push_str(" All claims are proposed reconstructions subject to examiner validation.</div>\n");
}

fn integrity_block(h: &mut String, report: &Report, hashes: &ImageHashes) {
    h.push_str("<h2>Image Integrity</h2>\n<div class=\"integrity\">\n");
    let run = &report.run;
    row(
        h,
        "row",
        "Image",
        run.image
            .as_deref()
            .unwrap_or("not given (artefacts were supplied directly)"),
    );
    row(
        h,
        "row",
        "Container",
        run.container.as_deref().unwrap_or("not applicable"),
    );
    let part = run.partition.map_or_else(
        || "not applicable".to_string(),
        |(offset, mb)| format!("offset {offset} bytes, {mb:.1} MB"),
    );
    row(h, "row", "Partition", &part);
    for (k, v) in [
        ("MD5", &hashes.md5),
        ("SHA-1", &hashes.sha1),
        ("SHA-256", &hashes.sha256),
    ] {
        row(h, "row", k, v.as_deref().unwrap_or("not recorded"));
    }
    if hashes.md5.is_some() || hashes.sha1.is_some() || hashes.sha256.is_some() {
        row(h, "row", "Hash note", "Supplied with the run. ntfs-mode does not compute or verify them. Compare with your acquisition record.");
    }
    let read: Vec<&str> = run
        .artefacts
        .iter()
        .filter(|a| a.read)
        .map(|a| a.name)
        .collect();
    row(
        h,
        "row",
        "Artefacts read",
        &if read.is_empty() {
            "none".to_string()
        } else {
            read.join(" · ")
        },
    );
    for a in run.artefacts.iter().filter(|a| !a.read) {
        row(
            h,
            "row",
            &format!("{} not read", a.name),
            a.reason.as_deref().unwrap_or("no reason given"),
        );
    }
    h.push_str("</div>\n");
}

fn claims_block(h: &mut String, report: &Report) {
    h.push_str("<h2>Claims</h2>\n");
    if report.findings.is_empty() {
        h.push_str("<div class=\"exec-summary\">No claims were produced from the artefacts that were read.</div>\n");
        return;
    }
    for b in [Band::High, Band::Medium, Band::Low] {
        let group: Vec<&Finding> = report.findings.iter().filter(|f| band(f) == b).collect();
        if group.is_empty() {
            continue;
        }
        let _ = write!(
            h,
            "<div class=\"confidence-group\">\n<div class=\"confidence-group-header\">\
             <span class=\"score-badge {}\">{}</span><span class=\"group-title\">{}</span>\
             <span class=\"group-count\">{}</span></div>\n",
            b.class(),
            b.label(),
            b.title(),
            plural(group.len(), "claim", "claims")
        );
        for f in group {
            claim(h, f, b);
        }
        h.push_str("</div>\n");
    }
}

fn claim(h: &mut String, f: &Finding, b: Band) {
    let _ = write!(
        h,
        "<div class=\"claim\" id=\"{id}\">\n<div class=\"claim-header\"><span class=\"id\">{id}</span>\
         <span class=\"title\">{title}</span></div>\n<div class=\"claim-body\">\n",
        id = e(&f.id),
        title = e(&f.title)
    );
    if !f.summary.is_empty() {
        let _ = writeln!(
            h,
            "<div class=\"claim-section\"><div class=\"claim-interpretation\">{}</div></div>",
            e(&f.summary)
        );
    }
    h.push_str("<div class=\"claim-section\"><div class=\"claim-label\">Evidence: what the artefacts contain</div>\n<table class=\"evidence-table\">\n<thead><tr><th>Fact</th><th>Value</th></tr></thead>\n<tbody>\n");
    let _ = writeln!(
        h,
        "<tr><td>artefacts</td><td>{}</td></tr>",
        e(&f.artefacts.join(" · "))
    );
    for (k, v) in &f.facts {
        let _ = writeln!(
            h,
            "<tr><td>{}</td><td>{}</td></tr>",
            e(&k.replace('_', " ")),
            e(&v.to_plain())
        );
    }
    h.push_str("</tbody>\n</table></div>\n");
    let _ = writeln!(
        h,
        "<div class=\"claim-section\"><div class=\"claim-label\">Interpretation: the tool's reading</div>\
         <div class=\"claim-interpretation\">{}</div></div>",
        e(&f.statement)
    );
    if !f.limits.is_empty() {
        h.push_str("<div class=\"claim-section\"><div class=\"claim-label\">Limits: what this cannot tell you</div>\n");
        for l in &f.limits {
            let _ = writeln!(h, "<div class=\"claim-limits\">{}</div>", e(l));
        }
        h.push_str("</div>\n");
    }
    let n = {
        let mut names: Vec<&str> = f.artefacts.to_vec();
        names.sort_unstable();
        names.dedup();
        names.len()
    };
    let detail = format!(
        "Rests on {}: {}.",
        plural(n, "artefact", "artefacts"),
        f.artefacts.join(", ")
    );
    let _ = write!(
        h,
        "</div>\n<div class=\"claim-confidence\"><span class=\"label\">Confidence</span>\
         <span class=\"score-badge {}\">{}</span><span class=\"score-detail\">{}</span></div>\n</div>\n",
        b.class(),
        b.label(),
        e(&detail)
    );
}

fn appendix_block(h: &mut String, report: &Report) {
    h.push_str("<h2>Evidence Appendix</h2>\n");
    if report.findings.is_empty() {
        h.push_str("<div class=\"exec-summary\">Nothing to list.</div>\n");
        return;
    }
    h.push_str("<table class=\"appendix-table\">\n<thead><tr><th>Claim</th><th>Category</th><th>MFT entry</th><th>Path or file name</th><th>Times (UTC)</th></tr></thead>\n<tbody>\n");
    for f in &report.findings {
        let entry = fact(f, "mft_entry").map_or_else(|| "—".to_string(), Json::to_plain);
        let name = ["path", "filename", "old_filename"]
            .iter()
            .find_map(|k| match fact(f, k) {
                Some(Json::Str(s)) if !s.is_empty() => Some(s.clone()),
                _ => None,
            })
            .unwrap_or_else(|| "—".to_string());
        let times: Vec<String> = f
            .facts
            .iter()
            .filter(|(k, _)| is_time_key(k))
            .filter_map(|(k, v)| match v {
                Json::Str(s) if !s.is_empty() => Some(format!("{}: {s}", k.replace('_', " "))),
                _ => None,
            })
            .collect();
        let times = if times.is_empty() {
            "—".to_string()
        } else {
            times.join("; ")
        };
        let _ = writeln!(
            h,
            "<tr><td class=\"claim-ref\"><a href=\"#{id}\">{id}</a></td><td>{}</td><td>{}</td><td class=\"path\">{}</td><td>{}</td></tr>",
            e(f.category),
            e(&entry),
            e(&name),
            e(&times),
            id = e(&f.id)
        );
    }
    h.push_str("</tbody>\n</table>\n");
}

const CSS: &str = r##"  :root {
    --primary:#3d5a4c;
    --primary-lt:#4f7060;
    --primary-dk:#2e4539;
    --beige:#e8e2d5;
    --beige-lt:#f2ede2;
    --beige-dk:#d4ccba;
    --bg:#f7f4ed;
    --surface:#fbf9f4;
    --border:#d8d2c4;
    --border-str:#bfb8a8;
    --text:#2a2a26;
    --text-muted:#6e6a60;
    --text-dim:#94908a;
    --success:#4a7c59;
    --warning:#b58a2e;
    --error:#a44242;
    --mono:"SF Mono","Consolas","Ubuntu Mono",monospace;
    --serif:Georgia,"Times New Roman",serif;
    --ui:-apple-system,"Segoe UI","Ubuntu","Noto Sans",sans-serif;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    font-family: var(--ui);
    font-size: 14px;
    background: var(--bg);
    color: var(--text);
    line-height: 1.6;
  }
  .container {
    max-width: 960px;
    margin: 0 auto;
    padding: 48px 56px 80px;
    background: var(--surface);
    min-height: 100vh;
  }

  .report-header {
    border-bottom: 3px solid var(--primary);
    padding-bottom: 20px;
    margin-bottom: 28px;
  }
  .report-header h1 {
    font-size: 26px;
    color: var(--primary-dk);
    letter-spacing: -0.02em;
    margin-bottom: 6px;
    font-weight: 700;
  }
  .report-header .subtitle {
    font-family: var(--mono);
    font-size: 11.5px;
    color: var(--text-muted);
    letter-spacing: 0.04em;
  }

  .case-meta {
    background: var(--beige-lt);
    border: 1px solid var(--border);
    border-radius: 4px;
    padding: 14px 18px;
    margin-bottom: 28px;
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 8px 32px;
  }
  .case-meta .row { display: flex; gap: 12px; align-items: baseline; }
  .case-meta .k {
    font-size: 10.5px;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: var(--text-muted);
    min-width: 120px;
  }
  .case-meta .v {
    font-family: var(--mono);
    font-size: 12px;
    color: var(--text);
    word-break: break-all;
  }

  h2 {
    font-size: 13px;
    text-transform: uppercase;
    letter-spacing: 0.08em;
    color: var(--primary);
    border-bottom: 1px solid var(--border);
    padding-bottom: 8px;
    margin-top: 36px;
    margin-bottom: 16px;
    font-weight: 700;
  }
  h2:first-of-type { margin-top: 0; }

  .exec-summary {
    font-size: 13.5px;
    line-height: 1.65;
    color: var(--text);
    padding: 14px 18px;
    background: var(--beige-lt);
    border-left: 3px solid var(--primary);
    border-radius: 0 4px 4px 0;
    font-family: var(--serif);
  }
  .exec-summary .confidence-inline {
    display: inline-block;
    background: var(--primary);
    color: var(--beige-lt);
    padding: 1px 7px;
    border-radius: 3px;
    font-family: var(--mono);
    font-size: 11.5px;
    font-weight: 600;
    margin: 0 1px;
  }

  .integrity {
    background: var(--beige-lt);
    border: 1px solid var(--border);
    border-radius: 4px;
    padding: 12px 16px;
    font-size: 12px;
  }
  .integrity .row {
    display: grid;
    grid-template-columns: 140px 1fr;
    gap: 8px;
    padding: 2px 0;
  }
  .integrity .k {
    font-size: 10.5px;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--text-muted);
  }
  .integrity .v {
    font-family: var(--mono);
    font-size: 11px;
    color: var(--text);
    word-break: break-all;
  }

  .confidence-group {
    margin-top: 28px;
  }
  .confidence-group-header {
    display: flex;
    align-items: center;
    gap: 12px;
    margin-bottom: 14px;
    padding-bottom: 8px;
    border-bottom: 2px solid var(--border);
  }
  .confidence-group-header .score-badge {
    font-family: var(--mono);
    font-size: 11px;
    font-weight: 700;
    padding: 3px 10px;
    border-radius: 3px;
    letter-spacing: 0.06em;
  }
  .confidence-group-header .group-title {
    font-size: 12px;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: var(--text-muted);
  }
  .confidence-group-header .group-count {
    margin-left: auto;
    font-family: var(--mono);
    font-size: 11px;
    color: var(--text-dim);
  }

  .score-high { background: var(--success); color: #fff; }
  .score-medium { background: var(--warning); color: #fff; }
  .score-low { background: var(--text-dim); color: #fff; }

  .claim {
    border: 1px solid var(--border);
    border-radius: 4px;
    margin-bottom: 16px;
    overflow: hidden;
    background: var(--surface);
  }
  .claim-header {
    background: var(--primary-dk);
    color: var(--beige-lt);
    padding: 9px 16px;
    display: flex;
    align-items: baseline;
    gap: 14px;
  }
  .claim-header .id {
    font-family: var(--mono);
    font-size: 10.5px;
    opacity: 0.75;
    letter-spacing: 0.06em;
    flex-shrink: 0;
  }
  .claim-header .title {
    font-size: 12.5px;
    font-weight: 600;
    flex: 1;
    line-height: 1.4;
  }
  .claim-body { padding: 14px 18px; }
  .claim-section {
    padding: 10px 0;
    border-bottom: 1px dotted var(--border);
  }
  .claim-section:last-child { border-bottom: 0; padding-bottom: 0; }
  .claim-section:first-child { padding-top: 0; }
  .claim-label {
    font-size: 10px;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.08em;
    color: var(--text-muted);
    margin-bottom: 8px;
  }

  .evidence-table {
    width: 100%;
    border-collapse: collapse;
    font-family: var(--mono);
    font-size: 11px;
    background: var(--bg);
    border-radius: 3px;
    overflow: hidden;
  }
  .evidence-table th {
    text-align: left;
    padding: 6px 10px;
    background: var(--beige-lt);
    color: var(--primary-dk);
    font-size: 10px;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    border-bottom: 1px solid var(--border);
  }
  .evidence-table td {
    padding: 5px 10px;
    border-bottom: 1px solid var(--border);
    color: var(--text);
    vertical-align: top;
    word-break: break-word;
  }
  .evidence-table tr:last-child td { border-bottom: 0; }
  .evidence-table .warn { color: var(--warning); }
  .evidence-table .ok { color: var(--success); }
  .evidence-table .err { color: var(--error); }

  .claim-interpretation {
    font-size: 13px;
    line-height: 1.6;
    color: var(--text);
  }
  .claim-limits {
    font-size: 12px;
    line-height: 1.55;
    color: var(--text-muted);
    font-style: italic;
    padding-left: 10px;
    border-left: 2px solid var(--warning);
  }

  .claim-confidence {
    display: flex;
    align-items: center;
    gap: 14px;
    padding: 10px 18px;
    background: var(--beige-lt);
    border-top: 1px solid var(--border);
    font-size: 11.5px;
  }
  .claim-confidence .label {
    font-size: 10.5px;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: var(--text-muted);
  }
  .claim-confidence .score-detail {
    font-family: var(--mono);
    font-size: 11px;
    color: var(--text-muted);
    flex: 1;
  }

  .appendix-table {
    width: 100%;
    border-collapse: collapse;
    font-family: var(--mono);
    font-size: 11px;
    margin-top: 10px;
  }
  .appendix-table th {
    text-align: left;
    background: var(--beige-lt);
    color: var(--primary-dk);
    padding: 7px 10px;
    border-bottom: 2px solid var(--primary);
    font-size: 10.5px;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.05em;
  }
  .appendix-table td {
    padding: 6px 10px;
    border-bottom: 1px solid var(--border);
    color: var(--text);
    vertical-align: top;
  }
  .appendix-table tr:hover td { background: var(--beige-lt); }
  .appendix-table .claim-ref {
    color: var(--primary);
    font-weight: 600;
  }
  .appendix-table .path { word-break: break-all; }

  .report-footer {
    margin-top: 48px;
    padding-top: 16px;
    border-top: 1px solid var(--border);
    font-size: 10.5px;
    color: var(--text-dim);
    font-family: var(--mono);
    text-align: center;
    line-height: 1.8;
  }
  .report-footer strong { color: var(--text-muted); }

  @media print {
    body { background: #fff; }
    .container { max-width: none; padding: 20px; }
    .claim { break-inside: avoid; }
    .confidence-group { break-before: auto; }
  }
"##;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::findings::{ArtefactStatus, RunInfo};

    fn run(artefacts: Vec<ArtefactStatus>) -> RunInfo {
        RunInfo {
            tool: "ntfs-mode".into(),
            tool_version: "0.1.0".into(),
            image: Some("C:\\ev\\<img>.E01".into()),
            container: Some("E01".into()),
            partition: Some((1_048_576, 100.5)),
            artefacts,
        }
    }

    fn all_read() -> Vec<ArtefactStatus> {
        [
            "$MFT", "$MFTMirr", "$LogFile", "$UsnJrnl", "$Secure", "$Bitmap",
        ]
        .into_iter()
        .map(|n| ArtefactStatus::read(n, vec![]))
        .collect()
    }

    fn finding(artefacts: &[&'static str], title: &str) -> Finding {
        Finding::new("mft.entry_reuse", artefacts, title, "a summary")
            .fact("mft_entry", Json::UInt(42))
            .fact("filename", Json::s("evil<b>.exe"))
            .fact("si_created", Json::s("2026-01-02T03:04:05Z"))
            .interpretation(
                "It looks reused.",
                &["Not proof of anything.", "Second limit."],
            )
    }

    fn render_with(findings: Vec<Finding>, arts: Vec<ArtefactStatus>) -> String {
        let report = Report::new(run(arts), findings);
        render(
            &report,
            &CaseInfo::default(),
            &ImageHashes::default(),
            "2026-11-10T00:00:00Z",
        )
    }

    #[test]
    fn bands_follow_the_number_of_distinct_artefacts() {
        assert_eq!(band(&finding(&["$MFT"], "a")), Band::Low);
        assert_eq!(band(&finding(&["$MFT", "$MFT"], "a")), Band::Low);
        assert_eq!(band(&finding(&["$MFT", "$UsnJrnl"], "a")), Band::Medium);
        assert_eq!(
            band(&finding(&["$MFT", "$UsnJrnl", "$Secure"], "a")),
            Band::High
        );
        assert_eq!(band(&finding(&[], "a")), Band::Low);
    }

    #[test]
    fn evidence_text_is_escaped_everywhere() {
        let f = finding(&["$MFT"], "<script>alert(1)</script>");
        let html = render_with(vec![f], all_read());
        assert!(!html.contains("<script>"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(html.contains("evil&lt;b&gt;.exe"));
        assert!(html.contains("C:\\ev\\&lt;img&gt;.E01"));
        assert!(!html.contains("evil<b>"));
    }

    #[test]
    fn case_details_are_escaped_and_blank_fields_skipped() {
        let report = Report::new(run(all_read()), vec![]);
        let case = CaseInfo {
            evidence_number: "EXH-1".into(),
            examiner: "<i>G</i>".into(),
            email: "  ".into(),
            notes: String::new(),
        };
        let html = render(&report, &case, &ImageHashes::default(), "t");
        assert!(html.contains("EXH-1") && html.contains("&lt;i&gt;G&lt;/i&gt;"));
        assert!(!html.contains(">Email<") && !html.contains(">Notes<"));
        let none = render(&report, &CaseInfo::default(), &ImageHashes::default(), "t");
        assert!(none.contains("None were provided for this run."));
    }

    #[test]
    fn unread_artefacts_are_named_with_their_reason() {
        let mut arts = all_read();
        arts[2] = ArtefactStatus::missing("$LogFile", "not <supplied>");
        let html = render_with(vec![finding(&["$MFT"], "t")], arts);
        assert!(html.contains("<strong>Not read:</strong> $LogFile"));
        assert!(html.contains("$LogFile not read"));
        assert!(html.contains("not &lt;supplied&gt;"));
        assert!(html.contains("5 of 6 NTFS artefacts"));
    }

    #[test]
    fn claims_are_grouped_and_counted() {
        let fs = vec![
            finding(&["$MFT", "$UsnJrnl", "$Secure"], "high one"),
            finding(&["$MFT", "$UsnJrnl"], "medium one"),
            finding(&["$MFT"], "low one"),
            finding(&["$Bitmap"], "low two"),
        ];
        let html = render_with(fs, all_read());
        assert!(html.contains("1 claim</span>"));
        assert!(html.contains("2 claims</span>"));
        assert!(html.contains("1 HIGH") && html.contains("1 MEDIUM") && html.contains("2 LOW"));
        let hi = html.find("high one").unwrap();
        let me = html.find("medium one").unwrap();
        let lo = html.find("low one").unwrap();
        assert!(hi < me && me < lo);
        assert!(html.contains("Rests on 3 artefacts: $MFT, $UsnJrnl, $Secure."));
        assert!(html.contains("Rests on 1 artefact: $MFT."));
    }

    #[test]
    fn limits_interpretation_and_appendix_are_present() {
        let html = render_with(vec![finding(&["$MFT"], "t")], all_read());
        assert!(html.contains("Not proof of anything.") && html.contains("Second limit."));
        assert!(html.contains("It looks reused."));
        assert!(html.contains("<td>42</td>"));
        assert!(html.contains("si created: 2026-01-02T03:04:05Z"));
        assert!(html.contains("href=\"#F000001\""));
    }

    #[test]
    fn hashes_are_labelled_as_supplied() {
        let report = Report::new(run(all_read()), vec![]);
        let hashes = ImageHashes {
            md5: Some("ab<".into()),
            sha1: None,
            sha256: Some("cd".into()),
        };
        let html = render(&report, &CaseInfo::default(), &hashes, "t");
        assert!(html.contains("ab&lt;") && html.contains("does not compute or verify"));
        assert!(html.contains("not recorded"));
        let plain = render(&report, &CaseInfo::default(), &ImageHashes::default(), "t");
        assert!(!plain.contains("does not compute or verify"));
    }

    #[test]
    fn no_findings_and_determinism() {
        let a = render_with(vec![], all_read());
        assert!(a.contains("No claims were produced"));
        assert!(a.contains("<!DOCTYPE html>"));
        assert_eq!(a, render_with(vec![], all_read()));
    }
}
