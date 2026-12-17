// Copyright 2026 Midg.Inc Forensics. Licensed under the Apache License, Version 2.0.
//! `$I30` directory index parsing, including slack-space remnants.
//!
//! A directory's `$INDEX_ALLOCATION:$I30` stream is a series of fixed-size `INDX` pages.
//! Each page holds a sorted list of `$FILE_NAME` entries (the live ones) followed by
//! unused space. When an entry is removed the live list is compacted, but the bytes of
//! the entries that were shifted out can remain in that unused space. This module reads
//! both: the live entries, and entries that still look intact in the unused tail.
//!
//! Limits, stated plainly:
//! - Slack entries are remnants. Their presence does not say when, or why, the entry
//!   was removed, and the surviving bytes may be partly overwritten.
//! - Only entries that begin on an 8-byte boundary and still carry a complete, plausible
//!   header and name are reported. Truncated remnants are not.
//! - Deleted entries that were overwritten by a later shift inside the live area are not
//!   recoverable here.
//! - The page size is taken from the caller (4096 unless the volume says otherwise).
//! - This module works on bytes only; reading the stream out of an image is the caller's job.

const INDEX_HEADER: usize = 0x18;
const ENTRY_HEADER: usize = 0x10;
const FILE_NAME_FIXED: usize = 0x42;
/// Smallest entry that can hold a one-character name, rounded to 8.
const MIN_ENTRY: usize = 0x58;
const FLAG_LAST: u32 = 0x2;

/// 1995-01-01 and 2100-01-01 as FILETIME ticks. Slack candidates must fall inside.
const PLAUSIBLE_MIN: u64 = 129_164_448_000_000_000;
const PLAUSIBLE_MAX: u64 = 157_766_400_000_000_000;

pub const DEFAULT_PAGE_SIZE: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexEntry {
    /// Byte offset of the entry within the stream.
    pub stream_offset: u64,
    /// MFT entry number of the file this entry names.
    pub entry: u64,
    pub sequence: u16,
    /// MFT entry number and sequence of the parent directory, as recorded in the entry.
    pub parent_entry: u64,
    pub parent_sequence: u16,
    pub name: String,
    pub namespace: u8,
    pub created: u64,
    pub modified: u64,
    pub mft_modified: u64,
    pub accessed: u64,
    pub allocated_size: u64,
    pub real_size: u64,
    pub flags: u32,
    /// True when found in unused space rather than in the live list.
    pub slack: bool,
}

#[derive(Debug, Default)]
pub struct IndexScan {
    pub entries: Vec<IndexEntry>,
    pub pages: u64,
    /// Pages that did not start with `INDX` (e.g. zeroed or unused).
    pub pages_skipped: u64,
    /// Pages whose update sequence array did not match, so they were not read.
    pub pages_torn: u64,
}

impl IndexScan {
    pub fn live(&self) -> impl Iterator<Item = &IndexEntry> {
        self.entries.iter().filter(|e| !e.slack)
    }
    pub fn slack(&self) -> impl Iterator<Item = &IndexEntry> {
        self.entries.iter().filter(|e| e.slack)
    }
}

fn u16_at(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(o..o + 2)?.try_into().ok()?))
}
fn u32_at(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?))
}
fn u64_at(b: &[u8], o: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(o..o + 8)?.try_into().ok()?))
}

/// Undo the update-sequence fixups on a copy of one page. `None` when the array is
/// malformed or a sector tail does not carry the expected sequence number.
fn fixed_page(page: &[u8]) -> Option<Vec<u8>> {
    let usa_off = usize::from(u16_at(page, 4)?);
    let usa_count = usize::from(u16_at(page, 6)?);
    if usa_count < 2 || usa_off < 8 || usa_off + usa_count * 2 > page.len() {
        return None;
    }
    let sectors = usa_count - 1;
    if sectors * 512 != page.len() {
        return None;
    }
    let seq = u16_at(page, usa_off)?;
    let mut out = page.to_vec();
    for i in 0..sectors {
        let tail = (i + 1) * 512 - 2;
        if u16_at(&out, tail)? != seq {
            return None;
        }
        let orig = u16_at(page, usa_off + 2 * (i + 1))?;
        out[tail..tail + 2].copy_from_slice(&orig.to_le_bytes());
    }
    Some(out)
}

fn utf16_name(b: &[u8]) -> Option<String> {
    let units: Vec<u16> = b
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let s = String::from_utf16(&units).ok()?;
    if s.is_empty() || s.chars().any(|c| c.is_control()) {
        return None;
    }
    Some(s)
}

/// Parse one entry at `off`. `strict` applies the plausibility checks used for slack.
fn parse_entry(page: &[u8], off: usize, base: u64, slack: bool) -> Option<(IndexEntry, usize)> {
    let reference = u64_at(page, off)?;
    let entry_len = usize::from(u16_at(page, off + 8)?);
    let content_len = usize::from(u16_at(page, off + 10)?);
    let flags = u32_at(page, off + 12)?;
    if entry_len < MIN_ENTRY.min(ENTRY_HEADER) || off + entry_len > page.len() {
        return None;
    }
    if flags & FLAG_LAST != 0 && content_len == 0 {
        return None; // the terminator carries no name
    }
    let fname = off + ENTRY_HEADER;
    let name_len = usize::from(*page.get(fname + 0x40)?);
    let namespace = *page.get(fname + 0x41)?;
    if name_len == 0 || namespace > 3 {
        return None;
    }
    let needed = FILE_NAME_FIXED + name_len * 2;
    if content_len < needed || ENTRY_HEADER + content_len > entry_len {
        return None;
    }
    let name = utf16_name(page.get(fname + FILE_NAME_FIXED..fname + needed)?)?;
    let parent = u64_at(page, fname)?;
    let times = [
        u64_at(page, fname + 8)?,
        u64_at(page, fname + 16)?,
        u64_at(page, fname + 24)?,
        u64_at(page, fname + 32)?,
    ];
    let e = IndexEntry {
        stream_offset: base + off as u64,
        entry: reference & 0x0000_FFFF_FFFF_FFFF,
        sequence: (reference >> 48) as u16,
        parent_entry: parent & 0x0000_FFFF_FFFF_FFFF,
        parent_sequence: (parent >> 48) as u16,
        name,
        namespace,
        created: times[0],
        modified: times[1],
        mft_modified: times[2],
        accessed: times[3],
        allocated_size: u64_at(page, fname + 40)?,
        real_size: u64_at(page, fname + 48)?,
        flags: u32_at(page, fname + 56)?,
        slack,
    };
    Some((e, entry_len))
}

fn plausible(e: &IndexEntry, entry_len: usize) -> bool {
    entry_len & 7 == 0
        && e.entry != 0
        && e.parent_entry != 0
        && [e.created, e.modified, e.mft_modified, e.accessed]
            .iter()
            .all(|t| (PLAUSIBLE_MIN..PLAUSIBLE_MAX).contains(t))
        && e.real_size <= e.allocated_size.saturating_add(4096)
}

/// One entry read from a standalone buffer (for example the redo or undo data of a
/// `$LogFile` index operation). `None` unless it parses and passes the same
/// plausibility checks as slack entries.
#[must_use]
pub fn entry_from_data(data: &[u8]) -> Option<IndexEntry> {
    let (e, len) = parse_entry(data, 0, 0, false)?;
    plausible(&e, len).then_some(e)
}

fn scan_page(raw: &[u8], base: u64, out: &mut IndexScan) {
    out.pages += 1;
    if raw.get(0..4) != Some(b"INDX") {
        out.pages_skipped += 1;
        return;
    }
    let Some(page) = fixed_page(raw) else {
        out.pages_torn += 1;
        return;
    };
    let (Some(first), Some(used), Some(alloc)) = (
        u32_at(&page, INDEX_HEADER),
        u32_at(&page, INDEX_HEADER + 4),
        u32_at(&page, INDEX_HEADER + 8),
    ) else {
        out.pages_torn += 1;
        return;
    };
    let live_start = INDEX_HEADER + first as usize;
    let live_end = (INDEX_HEADER + used as usize).min(page.len());
    let slack_end = (INDEX_HEADER + alloc as usize).min(page.len());
    if live_start > live_end || live_end > slack_end {
        out.pages_torn += 1;
        return;
    }

    // Live entries: follow the chain until the terminator.
    let mut off = live_start;
    while off + ENTRY_HEADER <= live_end {
        let Some(len) = u16_at(&page, off + 8).map(usize::from) else {
            break;
        };
        let flags = u32_at(&page, off + 12).unwrap_or(FLAG_LAST);
        if len < ENTRY_HEADER || off + len > live_end {
            break;
        }
        if flags & FLAG_LAST != 0 {
            break;
        }
        if let Some((e, _)) = parse_entry(&page, off, base, false) {
            out.entries.push(e);
        }
        off += len;
    }

    // Slack: look for complete, plausible entries on 8-byte boundaries.
    let mut off = (live_end + 7) & !7;
    while off + MIN_ENTRY <= slack_end {
        if let Some((e, len)) = parse_entry(&page[..slack_end], off, base, true) {
            if plausible(&e, len) {
                out.entries.push(e);
                off += len;
                continue;
            }
        }
        off += 8;
    }
}

/// Scan a raw `$INDEX_ALLOCATION:$I30` stream made of `page_size` pages.
/// `page_size` must be a non-zero multiple of 512; anything else yields an empty scan.
#[must_use]
pub fn scan_index_allocation(data: &[u8], page_size: usize) -> IndexScan {
    let mut out = IndexScan::default();
    if page_size == 0 || page_size & 511 != 0 {
        return out;
    }
    for (i, page) in data.chunks_exact(page_size).enumerate() {
        scan_page(page, (i * page_size) as u64, &mut out);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: u64 = 132_000_000_000_000_000;

    fn entry_bytes(file: u64, seq: u16, parent: u64, name: &str, time: u64) -> Vec<u8> {
        let units: Vec<u16> = name.encode_utf16().collect();
        let content = FILE_NAME_FIXED + units.len() * 2;
        let len = (ENTRY_HEADER + content + 7) & !7;
        let mut e = vec![0u8; len];
        e[0..8].copy_from_slice(&(file | u64::from(seq) << 48).to_le_bytes());
        e[8..10].copy_from_slice(&(len as u16).to_le_bytes());
        e[10..12].copy_from_slice(&(content as u16).to_le_bytes());
        let f = ENTRY_HEADER;
        e[f..f + 8].copy_from_slice(&(parent | 5u64 << 48).to_le_bytes());
        for i in 0..4 {
            e[f + 8 + i * 8..f + 16 + i * 8].copy_from_slice(&time.to_le_bytes());
        }
        e[f + 40..f + 48].copy_from_slice(&4096u64.to_le_bytes());
        e[f + 48..f + 56].copy_from_slice(&100u64.to_le_bytes());
        e[f + 0x40] = units.len() as u8;
        e[f + 0x41] = 1;
        for (i, u) in units.iter().enumerate() {
            e[f + 0x42 + i * 2..f + 0x44 + i * 2].copy_from_slice(&u.to_le_bytes());
        }
        e
    }

    fn terminator() -> Vec<u8> {
        let mut e = vec![0u8; 16];
        e[8..10].copy_from_slice(&16u16.to_le_bytes());
        e[12..16].copy_from_slice(&FLAG_LAST.to_le_bytes());
        e
    }

    /// A 4096-byte page with `live` entries, then `slack` bytes placed after the terminator.
    fn page(live: &[Vec<u8>], slack: &[Vec<u8>]) -> Vec<u8> {
        let mut p = vec![0u8; DEFAULT_PAGE_SIZE];
        p[0..4].copy_from_slice(b"INDX");
        p[4..6].copy_from_slice(&0x28u16.to_le_bytes());
        p[6..8].copy_from_slice(&9u16.to_le_bytes());
        let first = 0x28usize; // from INDEX_HEADER: entries begin at 0x40 in the page
        p[INDEX_HEADER..INDEX_HEADER + 4].copy_from_slice(&(first as u32).to_le_bytes());
        let mut off = INDEX_HEADER + first;
        for e in live.iter().chain(std::iter::once(&terminator())) {
            p[off..off + e.len()].copy_from_slice(e);
            off += e.len();
        }
        let used = off - INDEX_HEADER;
        p[INDEX_HEADER + 4..INDEX_HEADER + 8].copy_from_slice(&(used as u32).to_le_bytes());
        let alloc = DEFAULT_PAGE_SIZE - INDEX_HEADER;
        p[INDEX_HEADER + 8..INDEX_HEADER + 12].copy_from_slice(&(alloc as u32).to_le_bytes());
        let mut s = (off + 7) & !7;
        for e in slack {
            p[s..s + e.len()].copy_from_slice(e);
            s += e.len();
        }
        // update sequence array: sequence 0x0042, one saved value per sector
        p[0x28..0x2A].copy_from_slice(&0x0042u16.to_le_bytes());
        for i in 1..=8usize {
            let tail = i * 512 - 2;
            let orig = [p[tail], p[tail + 1]];
            p[0x28 + 2 * i..0x2A + 2 * i].copy_from_slice(&orig);
            p[tail..tail + 2].copy_from_slice(&0x0042u16.to_le_bytes());
        }
        p
    }

    #[test]
    fn live_and_slack_entries_are_separated() {
        let live = vec![entry_bytes(40, 2, 5, "keep.txt", T)];
        let gone = vec![
            entry_bytes(77, 3, 5, "secret plan.docx", T + 10_000_000),
            entry_bytes(78, 1, 5, "old.log", T),
        ];
        let scan = scan_index_allocation(&page(&live, &gone), DEFAULT_PAGE_SIZE);
        assert_eq!(scan.pages, 1);
        let l: Vec<_> = scan.live().map(|e| e.name.as_str()).collect();
        assert_eq!(l, ["keep.txt"]);
        let s: Vec<_> = scan.slack().collect();
        assert_eq!(s.len(), 2);
        assert_eq!(
            (s[0].name.as_str(), s[0].entry, s[0].sequence),
            ("secret plan.docx", 77, 3)
        );
        assert_eq!((s[0].parent_entry, s[0].parent_sequence), (5, 5));
        assert_eq!(s[1].name, "old.log");
        assert!(s[0].slack && !scan.live().next().unwrap().slack);
    }

    #[test]
    fn implausible_slack_is_not_reported() {
        let junk = vec![entry_bytes(77, 3, 5, "zero-time.txt", 0)];
        assert_eq!(
            scan_index_allocation(&page(&[], &junk), DEFAULT_PAGE_SIZE)
                .slack()
                .count(),
            0
        );
    }

    #[test]
    fn unused_torn_and_bad_pages_are_counted_not_read() {
        let mut data = vec![0u8; DEFAULT_PAGE_SIZE];
        data.extend(page(&[], &[]));
        let mut torn = page(&[entry_bytes(40, 2, 5, "a", T)], &[]);
        torn[510] ^= 0xFF;
        data.extend(torn);
        let scan = scan_index_allocation(&data, DEFAULT_PAGE_SIZE);
        assert_eq!((scan.pages, scan.pages_skipped, scan.pages_torn), (3, 1, 1));
        assert!(scan_index_allocation(&data, 1000).entries.is_empty());
        assert!(scan_index_allocation(&data, 0).entries.is_empty());
    }

    #[test]
    fn stream_offsets_point_at_the_entry() {
        let mut data = page(&[], &[]);
        data.extend(page(&[], &[entry_bytes(9, 1, 5, "x", T)]));
        let scan = scan_index_allocation(&data, DEFAULT_PAGE_SIZE);
        let e = scan.slack().next().unwrap();
        let off = e.stream_offset as usize;
        assert!(off > DEFAULT_PAGE_SIZE);
        // the second page, after a terminator at 0x40..0x50
        assert_eq!(off, DEFAULT_PAGE_SIZE + 0x50);
    }

    #[test]
    fn nonsense_never_panics() {
        let mut seed = 0x1234_5678u32;
        for len in [0usize, 1, 511, 512, 4096, 8192] {
            let mut d = vec![0u8; len];
            for b in &mut d {
                seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                *b = (seed >> 24) as u8;
            }
            if d.len() >= 4096 {
                d[0..4].copy_from_slice(b"INDX");
            }
            let _ = scan_index_allocation(&d, 4096);
            let _ = scan_index_allocation(&d, 512);
        }
    }
}
