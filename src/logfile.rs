// Copyright 2026 Midg.Inc Forensics. Licensed under the Apache License, Version 2.0.
//! Everything the engine does to a raw `$LogFile`, in the order it does it:
//!
//! 1. Highest LSN read straight from the RCRD pages ([`highest_rcrd_lsn`]).
//! 2. Update-sequence fixups ([`apply_page_fixups`], [`corrected_lsn`]).
//! 3. Operation replay scan for directory-index changes ([`scan_log_records`]).
//! 4. Plausibility screening of recovered USN records ([`screen_logfile_records`]).

use std::collections::BTreeMap;

use ntfs_core::logfile::usn_extractor::LogFileUsnRecord;

use crate::i30::{entry_from_data, IndexEntry};

// ─── Highest LSN ───────────────────────────────────────────────────────────
//
// Highest LSN read straight from the raw `$LogFile`.
//
// `ntfs_core::logfile::parse_logfile` derives `highest_lsn` partly from the 8
// bytes at offset 0x18 of every RCRD page. In an RCRD page header those bytes
// are the 16-bit "next record offset" followed by six reserved bytes, not an
// LSN. On a real image they read `E0 0F FF FF FF FF FF FF`, which the summary
// then reports as the "highest LSN" 18446744073709490144. The same crate's own
// RCRD reader takes the page's `last_lsn` from offset 0x08.
//
// This module reads offset 0x08 only. It is used for display; nothing here
// feeds correlation.

const LOG_PAGE_SIZE: usize = 4096;
const RCRD_SIGNATURE: &[u8; 4] = b"RCRD";

/// The largest `last_lsn` (RCRD header offset 0x08) over all record pages.
///
/// `None` when the log has no RCRD page.
#[must_use]
pub fn highest_rcrd_lsn(data: &[u8]) -> Option<u64> {
    let mut best: Option<u64> = None;
    for page in data.chunks_exact(LOG_PAGE_SIZE) {
        if &page[0..4] != RCRD_SIGNATURE {
            continue;
        }
        let mut raw = [0u8; 8];
        raw.copy_from_slice(&page[8..16]);
        let lsn = u64::from_le_bytes(raw);
        best = Some(best.map_or(lsn, |b| b.max(lsn)));
    }
    best
}

// ─── Update-sequence fixups ────────────────────────────────────────────────
//
// Update-sequence fixups for `$LogFile` record pages.
//
// NTFS protects each 4096-byte RCRD page against torn writes: the last two bytes
// of every 512-byte sector are replaced on disk by an "update sequence number",
// and the original bytes are kept in an array in the page header. Anything that
// reads the raw page without putting the original bytes back sees two wrong
// bytes at every sector boundary (offsets 510, 1022, ...).
//
// `ntfs_core::logfile::usn_extractor::extract_usn_from_logfile` reads the raw
// page. A USN record that crosses a sector boundary therefore comes back with
// two corrupted bytes: a USN whose top bytes are the sequence number, a
// timestamp in the wrong year, or a file name with one wrong character. This
// module returns a copy of the log with the fixups applied, to be handed to the
// extractor instead.
//
// It also corrects the LSN the extractor reports when a log record carries no LSN
// of its own: it falls back to the 8 bytes at page offset 0x18, which hold the
// next-record offset (see the highest-LSN section above), not an LSN.

const PAGE: usize = 4096;
const SECTOR: usize = 512;

/// What [`apply_page_fixups`] did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FixupStats {
    /// RCRD pages seen.
    pub pages: u64,
    /// Pages whose fixups were applied.
    pub fixed: u64,
    /// Pages left as read: bad update-sequence header, or a sector tail that does
    /// not match the update sequence number (torn or tampered write).
    pub skipped: u64,
}

fn le_u16(d: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([d[off], d[off + 1]])
}

/// Apply the fixup to one page in place. Returns false, leaving `page` untouched,
/// when the update-sequence header is unusable or a sector tail does not match.
fn fix_page(page: &mut [u8]) -> bool {
    if page.len() != PAGE {
        return false;
    }
    let usa_offset = usize::from(le_u16(page, 0x04));
    let usa_count = usize::from(le_u16(page, 0x06));
    // One sequence number plus one original value per sector.
    if usa_count != PAGE / SECTOR + 1 || usa_offset < 0x08 || usa_offset + usa_count * 2 > PAGE {
        return false;
    }
    let usn = [page[usa_offset], page[usa_offset + 1]];
    for i in 0..usa_count - 1 {
        let tail = (i + 1) * SECTOR - 2;
        if page[tail..tail + 2] != usn {
            return false;
        }
    }
    for i in 0..usa_count - 1 {
        let tail = (i + 1) * SECTOR - 2;
        let src = usa_offset + 2 + i * 2;
        let (a, b) = (page[src], page[src + 1]);
        page[tail] = a;
        page[tail + 1] = b;
    }
    true
}

/// Copy of `data` with the fixup applied to every RCRD page that passes its check.
#[must_use]
pub fn apply_page_fixups(data: &[u8]) -> (Vec<u8>, FixupStats) {
    let mut out = data.to_vec();
    let mut stats = FixupStats::default();
    for page in out.chunks_exact_mut(PAGE) {
        if &page[0..4] != b"RCRD" {
            continue;
        }
        stats.pages += 1;
        if fix_page(page) {
            stats.fixed += 1;
        } else {
            stats.skipped += 1;
        }
    }
    (out, stats)
}

/// The LSN to show for a record the extractor labelled `lsn`, found at
/// `page_offset` in `data`.
///
/// A record whose LSN equals the 8 bytes at offset 0x18 of its own page got the
/// extractor's fallback. That page value is the next-record offset plus reserved
/// bytes, far below any real LSN in a log that has been written to for a while, so
/// a coincidence with a true record LSN is not a practical concern. In that case
/// the page's `last_lsn` (offset 0x08) is returned: an upper bound for the record,
/// not the record's own LSN. `None` means keep `lsn` as it is.
///
/// `data` must be the bytes the extractor read.
#[must_use]
pub fn corrected_lsn(data: &[u8], page_offset: usize, lsn: u64) -> Option<u64> {
    let start = page_offset / PAGE * PAGE;
    let page = data.get(start..start.checked_add(PAGE)?)?;
    let mut b = [0u8; 8];
    b.copy_from_slice(&page[0x18..0x20]);
    if lsn != u64::from_le_bytes(b) {
        return None;
    }
    b.copy_from_slice(&page[0x08..0x10]);
    Some(u64::from_le_bytes(b))
}

// ─── Operation replay scan ─────────────────────────────────────────────────
//
// Reading `$LogFile` log records for what they say about directory indexes.
//
// Every change NTFS makes is logged with a redo and an undo operation. Two of those
// operation families carry a complete directory index entry, name and times included:
// adding an entry (redo data) and removing one (undo data). This module walks the log
// record pages, counts every operation, and decodes those index entries.
//
// Input must already have its update-sequence fixups applied (see the update-sequence fixups section above).
//
// Limits, stated plainly:
// - Layouts follow the published NTFS log format (record header 0x30 bytes; client
//   data starting with redo/undo operation codes and offsets). They have not been
//   checked here against a real `$LogFile`; check results against known activity.
// - Record pages are read as 4096 bytes. A record that continues onto the next page
//   is counted as skipped, not stitched together.
// - A removed index entry means a name left a directory index. That is a delete, a
//   rename from this name, or a move; the log alone does not say which.
// - The log is circular: only the most recent activity is present.

pub const PAGE_SIZE: usize = 4096;
const PAGE_HEADER: usize = 0x40;
const RECORD_HEADER: usize = 0x30;
const OP_HEADER: usize = 0x0C;

pub const OP_INITIALIZE_FILE_RECORD: u16 = 2;
pub const OP_DEALLOCATE_FILE_RECORD: u16 = 3;
pub const OP_ADD_INDEX_ROOT: u16 = 12;
pub const OP_DELETE_INDEX_ROOT: u16 = 13;
pub const OP_ADD_INDEX_ALLOCATION: u16 = 14;
pub const OP_DELETE_INDEX_ALLOCATION: u16 = 15;
pub const OP_COMMIT_TRANSACTION: u16 = 26;
/// Operation codes at or above this are counted together as "other".
pub const OP_COUNT: usize = 35;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IndexChange {
    Added,
    Removed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexOp {
    pub lsn: u64,
    pub transaction_id: u32,
    pub change: IndexChange,
    /// True for an index held in the directory's `$INDEX_ROOT`, false for `$INDEX_ALLOCATION`.
    pub in_root: bool,
    pub entry: IndexEntry,
}

#[derive(Debug)]
pub struct ReplayScan {
    pub pages: u64,
    pub records: u64,
    /// Records not read: header did not validate, or the record runs past its page.
    pub records_skipped: u64,
    /// Redo-operation counts, indexed by operation code (the last slot is "other").
    pub redo_counts: [u64; OP_COUNT + 1],
    pub index_ops: Vec<IndexOp>,
    /// Index operations whose data did not decode into a plausible entry.
    pub index_ops_undecoded: u64,
}

impl Default for ReplayScan {
    fn default() -> Self {
        Self {
            pages: 0,
            records: 0,
            records_skipped: 0,
            redo_counts: [0; OP_COUNT + 1],
            index_ops: Vec::new(),
            index_ops_undecoded: 0,
        }
    }
}

impl ReplayScan {
    #[must_use]
    pub fn count(&self, op: u16) -> u64 {
        self.redo_counts[usize::from(op).min(OP_COUNT)]
    }
    pub fn removed(&self) -> impl Iterator<Item = &IndexOp> {
        self.index_ops
            .iter()
            .filter(|o| o.change == IndexChange::Removed)
    }
    #[must_use]
    pub fn added_count(&self) -> u64 {
        self.index_ops
            .iter()
            .filter(|o| o.change == IndexChange::Added)
            .count() as u64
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

/// Slice `[offset, offset + len)` of the client data, or `None` when it does not fit.
fn part(data: &[u8], offset: u16, len: u16) -> Option<&[u8]> {
    let (o, l) = (usize::from(offset), usize::from(len));
    data.get(o..o.checked_add(l)?)
}

fn read_client_data(lsn: u64, transaction_id: u32, data: &[u8], out: &mut ReplayScan) {
    let (
        Some(redo_op),
        Some(undo_op),
        Some(redo_off),
        Some(redo_len),
        Some(undo_off),
        Some(undo_len),
    ) = (
        u16_at(data, 0),
        u16_at(data, 2),
        u16_at(data, 4),
        u16_at(data, 6),
        u16_at(data, 8),
        u16_at(data, 10),
    )
    else {
        return;
    };
    out.redo_counts[usize::from(redo_op).min(OP_COUNT)] += 1;
    let (change, in_root, source) = match redo_op {
        OP_ADD_INDEX_ROOT => (IndexChange::Added, true, part(data, redo_off, redo_len)),
        OP_ADD_INDEX_ALLOCATION => (IndexChange::Added, false, part(data, redo_off, redo_len)),
        OP_DELETE_INDEX_ROOT => (IndexChange::Removed, true, part(data, undo_off, undo_len)),
        OP_DELETE_INDEX_ALLOCATION => (IndexChange::Removed, false, part(data, undo_off, undo_len)),
        _ => {
            let _ = undo_op;
            return;
        }
    };
    match source.and_then(entry_from_data) {
        Some(entry) => out.index_ops.push(IndexOp {
            lsn,
            transaction_id,
            change,
            in_root,
            entry,
        }),
        None => out.index_ops_undecoded += 1,
    }
}

fn scan_page(page: &[u8], out: &mut ReplayScan) {
    out.pages += 1;
    let end = match u16_at(page, 0x18).map(usize::from) {
        Some(n) if (PAGE_HEADER..=page.len()).contains(&n) => n,
        _ => page.len(),
    };
    let mut off = PAGE_HEADER;
    while off + RECORD_HEADER <= end {
        let lsn = u64_at(page, off).unwrap_or(0);
        let data_len = u32_at(page, off + 24).unwrap_or(u32::MAX) as usize;
        let record_type = u32_at(page, off + 32).unwrap_or(0);
        let transaction = u32_at(page, off + 36).unwrap_or(0);
        let valid = lsn != 0
            && matches!(record_type, 1 | 2)
            && data_len <= page.len() - off - RECORD_HEADER;
        if !valid {
            out.records_skipped += 1;
            return;
        }
        out.records += 1;
        if record_type == 1 && data_len >= OP_HEADER {
            let data = &page[off + RECORD_HEADER..off + RECORD_HEADER + data_len];
            read_client_data(lsn, transaction, data, out);
        }
        off += (RECORD_HEADER + data_len + 7) & !7;
    }
}

/// Walk every `RCRD` page of a fixed-up `$LogFile`.
#[must_use]
pub fn scan_log_records(log: &[u8]) -> ReplayScan {
    let mut out = ReplayScan::default();
    for page in log.chunks_exact(PAGE_SIZE) {
        if page.starts_with(b"RCRD") {
            scan_page(page, &mut out);
        }
    }
    out
}

// ─── Plausibility screening ────────────────────────────────────────────────
//
// Plausibility screening for USN records recovered from `$LogFile`.
//
// The `$LogFile` extractor accepts any 8-byte-aligned bytes that look like a
// USN_RECORD_V2 header (sane length, major version 2). On real images that
// lets through junk: 1970 or year-20000 timestamps, empty file names and empty
// reason masks. Left in, those records become "ghost records" and drag the
// `$LogFile` coverage start back to 1970, which triggers a false
// "older than the journal, wrapping or clearing" warning.
//
// Nothing is discarded silently: [`screen_logfile_records`] returns the
// rejected records with the first failed check, so callers can report counts
// and keep the records available for inspection.
//
// The date window is a fixed constant (not "now"), so the same input always
// gives the same output.

/// 2000-01-01T00:00:00Z. The USN journal first shipped with Windows 2000.
pub const MIN_UNIX_SECS: i64 = 946_684_800;
/// 2100-01-01T00:00:00Z. Far beyond any real image, still excludes year-20000 junk.
pub const MAX_UNIX_SECS: i64 = 4_102_444_800;

/// The first check a record failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RejectReason {
    /// Timestamp outside 2000-01-01 .. 2100-01-01.
    TimestampOutOfRange,
    /// A real USN record always has a file name.
    EmptyFilename,
    /// A real USN record always has at least one reason bit set.
    NoReasonFlags,
}

impl RejectReason {
    /// Short, stable label for logs and reports.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::TimestampOutOfRange => "timestamp outside 2000-2100",
            Self::EmptyFilename => "empty file name",
            Self::NoReasonFlags => "no reason flags",
        }
    }
}

/// Check the plausibility of a record described by primitive fields.
///
/// Checks run in a fixed order (timestamp, file name, reason mask) and the
/// first failure is reported.
///
/// # Errors
///
/// The [`RejectReason`] of the first failed check.
pub fn check(unix_secs: i64, filename: &str, reason_bits: u32) -> Result<(), RejectReason> {
    if !(MIN_UNIX_SECS..MAX_UNIX_SECS).contains(&unix_secs) {
        return Err(RejectReason::TimestampOutOfRange);
    }
    if filename.is_empty() {
        return Err(RejectReason::EmptyFilename);
    }
    if reason_bits == 0 {
        return Err(RejectReason::NoReasonFlags);
    }
    Ok(())
}

/// A `$LogFile` record that failed screening, with the reason.
#[derive(Debug, Clone)]
pub struct RejectedRecord {
    pub record: LogFileUsnRecord,
    pub reason: RejectReason,
}

/// Split `records` into plausible ones (input order kept) and rejected ones.
#[must_use]
pub fn screen_logfile_records(
    records: Vec<LogFileUsnRecord>,
) -> (Vec<LogFileUsnRecord>, Vec<RejectedRecord>) {
    let mut kept = Vec::with_capacity(records.len());
    let mut rejected = Vec::new();
    for lr in records {
        let verdict = check(
            lr.record.timestamp.timestamp(),
            &lr.record.filename,
            lr.record.reason.bits(),
        );
        match verdict {
            Ok(()) => kept.push(lr),
            Err(reason) => rejected.push(RejectedRecord { record: lr, reason }),
        }
    }
    (kept, rejected)
}

/// Count rejected records per reason, in a stable order.
#[must_use]
pub fn count_by_reason(rejected: &[RejectedRecord]) -> BTreeMap<RejectReason, usize> {
    let mut counts = BTreeMap::new();
    for r in rejected {
        *counts.entry(r.reason).or_insert(0) += 1;
    }
    counts
}

#[cfg(test)]
mod lsn_tests {
    use super::*;

    fn rcrd_page(last_lsn: u64) -> Vec<u8> {
        let mut p = vec![0u8; LOG_PAGE_SIZE];
        p[0..4].copy_from_slice(b"RCRD");
        p[8..16].copy_from_slice(&last_lsn.to_le_bytes());
        p
    }

    #[test]
    fn empty_log_has_no_lsn() {
        assert_eq!(highest_rcrd_lsn(&[]), None);
    }

    #[test]
    fn log_without_rcrd_pages_has_no_lsn() {
        let mut data = vec![0u8; LOG_PAGE_SIZE * 2];
        data[0..4].copy_from_slice(b"RSTR");
        assert_eq!(highest_rcrd_lsn(&data), None);
    }

    #[test]
    fn single_page() {
        assert_eq!(highest_rcrd_lsn(&rcrd_page(3968)), Some(3968));
    }

    #[test]
    fn maximum_over_pages_in_any_order() {
        let mut data = rcrd_page(10);
        data.extend(rcrd_page(900));
        data.extend(rcrd_page(40));
        assert_eq!(highest_rcrd_lsn(&data), Some(900));
    }

    #[test]
    fn non_rcrd_pages_are_ignored() {
        let mut data = vec![0u8; LOG_PAGE_SIZE];
        data[8..16].copy_from_slice(&u64::MAX.to_le_bytes());
        data.extend(rcrd_page(7));
        assert_eq!(highest_rcrd_lsn(&data), Some(7));
    }

    #[test]
    fn trailing_partial_page_is_ignored() {
        let mut data = rcrd_page(5);
        let mut partial = rcrd_page(u64::MAX);
        partial.truncate(LOG_PAGE_SIZE - 1);
        data.extend(partial);
        assert_eq!(highest_rcrd_lsn(&data), Some(5));
    }

    /// Regression for the real-image value: offset 0x18 holds 0x0FE0 plus six
    /// 0xFF reserved bytes, and must not be taken for an LSN.
    #[test]
    fn bytes_at_0x18_are_not_an_lsn() {
        let mut page = rcrd_page(3968);
        page[0x18..0x20].copy_from_slice(&[0xE0, 0x0F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]);
        assert_eq!(highest_rcrd_lsn(&page), Some(3968));
        assert_eq!(
            u64::from_le_bytes(page[0x18..0x20].try_into().unwrap()),
            18_446_744_073_709_490_144
        );
    }
}

#[cfg(test)]
mod fixup_tests {
    use super::*;

    const USA_OFFSET: usize = 0x28;
    const USN: u16 = 0x6693;

    /// A page as stored on disk: sector tails hold `USN`, originals sit in the array.
    fn stored_page(originals: [u16; 8]) -> Vec<u8> {
        let mut p = vec![0u8; PAGE];
        p[0..4].copy_from_slice(b"RCRD");
        p[4..6].copy_from_slice(&(USA_OFFSET as u16).to_le_bytes());
        p[6..8].copy_from_slice(&9u16.to_le_bytes());
        p[USA_OFFSET..USA_OFFSET + 2].copy_from_slice(&USN.to_le_bytes());
        for (i, o) in originals.iter().enumerate() {
            p[USA_OFFSET + 2 + i * 2..USA_OFFSET + 4 + i * 2].copy_from_slice(&o.to_le_bytes());
            let tail = (i + 1) * SECTOR - 2;
            p[tail..tail + 2].copy_from_slice(&USN.to_le_bytes());
        }
        p
    }

    #[test]
    fn restores_every_sector_tail() {
        let originals = [
            0x1111, 0x2222, 0x3333, 0x4444, 0x5555, 0x6666, 0x7777, 0x8888,
        ];
        let (out, stats) = apply_page_fixups(&stored_page(originals));
        assert_eq!(
            stats,
            FixupStats {
                pages: 1,
                fixed: 1,
                skipped: 0
            }
        );
        for (i, o) in originals.iter().enumerate() {
            let tail = (i + 1) * SECTOR - 2;
            assert_eq!(le_u16(&out, tail), *o);
        }
    }

    #[test]
    fn input_is_not_modified() {
        let page = stored_page([1; 8]);
        let copy = page.clone();
        let _ = apply_page_fixups(&page);
        assert_eq!(page, copy);
    }

    #[test]
    fn torn_sector_leaves_page_untouched() {
        let mut page = stored_page([0x1111; 8]);
        page[3 * SECTOR - 2..3 * SECTOR].copy_from_slice(&0xDEADu16.to_le_bytes());
        let (out, stats) = apply_page_fixups(&page);
        assert_eq!(
            stats,
            FixupStats {
                pages: 1,
                fixed: 0,
                skipped: 1
            }
        );
        assert_eq!(out, page);
    }

    #[test]
    fn bad_array_header_is_skipped_not_panicked() {
        for (off, count) in [(0u16, 9u16), (0x28, 0), (0x28, 5), (4090, 9), (0xFFFF, 9)] {
            let mut page = stored_page([1; 8]);
            page[4..6].copy_from_slice(&off.to_le_bytes());
            page[6..8].copy_from_slice(&count.to_le_bytes());
            let (out, stats) = apply_page_fixups(&page);
            assert_eq!(stats.skipped, 1, "off={off} count={count}");
            assert_eq!(out, page);
        }
    }

    #[test]
    fn non_rcrd_pages_and_partial_tail_are_ignored() {
        let mut data = vec![0u8; PAGE];
        data[0..4].copy_from_slice(b"RSTR");
        data.extend(stored_page([9; 8]));
        data.extend(vec![0u8; 100]);
        let (out, stats) = apply_page_fixups(&data);
        assert_eq!(stats.pages, 1);
        assert_eq!(out.len(), data.len());
    }

    /// The failure seen on a real image: a field that straddles a sector boundary
    /// carries the sequence number in its top bytes until the fixup is applied.
    #[test]
    fn straddling_field_is_whole_after_fixup() {
        let mut page = stored_page([0; 8]);
        // 8-byte value 0x008C4C20 placed so its last two bytes are the sector tail.
        let start = SECTOR - 8;
        page[start..start + 6].copy_from_slice(&[0x20, 0x4C, 0x8C, 0x00, 0x00, 0x00]);
        // original tail bytes (zeros) live in the array; on disk the tail holds USN
        let raw = u64::from_le_bytes(page[start..start + 8].try_into().unwrap());
        assert_eq!(raw, 0x6693_0000_008C_4C20);
        let (out, _) = apply_page_fixups(&page);
        let fixed = u64::from_le_bytes(out[start..start + 8].try_into().unwrap());
        assert_eq!(fixed, 0x008C_4C20);
    }

    #[test]
    fn fallback_lsn_is_replaced_by_page_last_lsn() {
        let mut page = stored_page([0; 8]);
        page[0x08..0x10].copy_from_slice(&223_673_377u64.to_le_bytes());
        page[0x18..0x20].copy_from_slice(&[0xD8, 0x0F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]);
        let bogus = u64::from_le_bytes(page[0x18..0x20].try_into().unwrap());
        let mut data = vec![0u8; PAGE];
        data.extend(page);
        // a record in the second page, offset inside it
        assert_eq!(corrected_lsn(&data, PAGE + 0x200, bogus), Some(223_673_377));
        // a real record LSN is left alone
        assert_eq!(corrected_lsn(&data, PAGE + 0x200, 222_409_009), None);
        // offsets past the data are left alone
        assert_eq!(corrected_lsn(&data, 10 * PAGE, bogus), None);
    }
}

#[cfg(test)]
mod replay_tests {
    use super::*;

    const T: u64 = 132_000_000_000_000_000;

    fn index_entry(file: u64, name: &str) -> Vec<u8> {
        let units: Vec<u16> = name.encode_utf16().collect();
        let content = 0x42 + units.len() * 2;
        let len = (16 + content + 7) & !7;
        let mut e = vec![0u8; len];
        e[0..8].copy_from_slice(&(file | 1u64 << 48).to_le_bytes());
        e[8..10].copy_from_slice(&(len as u16).to_le_bytes());
        e[10..12].copy_from_slice(&(content as u16).to_le_bytes());
        e[16..24].copy_from_slice(&(5u64 | 5u64 << 48).to_le_bytes());
        for i in 0..4 {
            e[24 + i * 8..32 + i * 8].copy_from_slice(&T.to_le_bytes());
        }
        e[56..64].copy_from_slice(&64u64.to_le_bytes());
        e[64..72].copy_from_slice(&10u64.to_le_bytes());
        e[16 + 0x40] = units.len() as u8;
        e[16 + 0x41] = 1;
        for (i, u) in units.iter().enumerate() {
            e[16 + 0x42 + i * 2..16 + 0x44 + i * 2].copy_from_slice(&u.to_le_bytes());
        }
        e
    }

    /// Client data: op header, then redo bytes, then undo bytes.
    fn client(redo_op: u16, undo_op: u16, redo: &[u8], undo: &[u8]) -> Vec<u8> {
        let mut d = vec![0u8; 0x28];
        let redo_off = d.len();
        d.extend_from_slice(redo);
        let undo_off = d.len();
        d.extend_from_slice(undo);
        d[0..2].copy_from_slice(&redo_op.to_le_bytes());
        d[2..4].copy_from_slice(&undo_op.to_le_bytes());
        d[4..6].copy_from_slice(&(redo_off as u16).to_le_bytes());
        d[6..8].copy_from_slice(&(redo.len() as u16).to_le_bytes());
        d[8..10].copy_from_slice(&(undo_off as u16).to_le_bytes());
        d[10..12].copy_from_slice(&(undo.len() as u16).to_le_bytes());
        d
    }

    fn record(lsn: u64, tx: u32, data: &[u8]) -> Vec<u8> {
        let mut r = vec![0u8; RECORD_HEADER];
        r[0..8].copy_from_slice(&lsn.to_le_bytes());
        r[24..28].copy_from_slice(&(data.len() as u32).to_le_bytes());
        r[32..36].copy_from_slice(&1u32.to_le_bytes());
        r[36..40].copy_from_slice(&tx.to_le_bytes());
        r.extend_from_slice(data);
        while r.len() % 8 != 0 {
            r.push(0);
        }
        r
    }

    fn log(records: &[Vec<u8>]) -> Vec<u8> {
        let mut log = vec![0u8; PAGE_SIZE]; // a non-RCRD page
        let mut p = vec![0u8; PAGE_SIZE];
        p[0..4].copy_from_slice(b"RCRD");
        let mut off = PAGE_HEADER;
        for r in records {
            p[off..off + r.len()].copy_from_slice(r);
            off += r.len();
        }
        p[0x18..0x1A].copy_from_slice(&(off as u16).to_le_bytes());
        log.extend(p);
        log
    }

    #[test]
    fn index_adds_and_removals_are_decoded_and_counted() {
        let added = index_entry(300, "new.txt");
        let removed = index_entry(301, "gone.txt");
        let l = log(&[
            record(
                10,
                7,
                &client(
                    OP_ADD_INDEX_ALLOCATION,
                    OP_DELETE_INDEX_ALLOCATION,
                    &added,
                    &[],
                ),
            ),
            record(
                11,
                7,
                &client(OP_DELETE_INDEX_ROOT, OP_ADD_INDEX_ROOT, &[], &removed),
            ),
            record(12, 7, &client(OP_COMMIT_TRANSACTION, 0, &[], &[])),
            record(
                13,
                8,
                &client(
                    OP_DEALLOCATE_FILE_RECORD,
                    OP_INITIALIZE_FILE_RECORD,
                    &[],
                    &[],
                ),
            ),
        ]);
        let s = scan_log_records(&l);
        assert_eq!((s.pages, s.records, s.records_skipped), (1, 4, 0));
        assert_eq!(s.count(OP_COMMIT_TRANSACTION), 1);
        assert_eq!(s.count(OP_DEALLOCATE_FILE_RECORD), 1);
        assert_eq!(s.added_count(), 1);
        let gone: Vec<_> = s.removed().collect();
        assert_eq!(gone.len(), 1);
        assert_eq!(
            (
                gone[0].entry.name.as_str(),
                gone[0].entry.entry,
                gone[0].lsn,
                gone[0].transaction_id,
                gone[0].in_root
            ),
            ("gone.txt", 301, 11, 7, true)
        );
        assert_eq!(s.index_ops[0].entry.name, "new.txt");
        assert!(!s.index_ops[0].in_root);
    }

    #[test]
    fn undecodable_data_and_bad_records_are_counted() {
        let l = log(&[
            record(
                10,
                1,
                &client(OP_ADD_INDEX_ALLOCATION, 0, &[1, 2, 3, 4], &[]),
            ),
            record(0, 1, &client(OP_ADD_INDEX_ALLOCATION, 0, &[], &[])),
            record(12, 1, &client(OP_COMMIT_TRANSACTION, 0, &[], &[])),
        ]);
        let s = scan_log_records(&l);
        assert_eq!(s.index_ops_undecoded, 1);
        assert_eq!(s.records, 1);
        assert_eq!(s.records_skipped, 1); // reading of the page stops at the bad record
        assert!(s.index_ops.is_empty());
    }

    #[test]
    fn nonsense_never_panics() {
        let mut seed = 99u32;
        for len in [0usize, 100, 4096, 8192, 16384] {
            let mut d = vec![0u8; len];
            for b in &mut d {
                seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                *b = (seed >> 24) as u8;
            }
            for p in d.chunks_exact_mut(PAGE_SIZE) {
                p[0..4].copy_from_slice(b"RCRD");
            }
            let _ = scan_log_records(&d);
        }
    }
}

#[cfg(test)]
mod plausibility_tests {
    use super::*;

    const GOOD_TS: i64 = 1_705_320_000; // 2024-01-15T12:00:00Z
    const FILE_CREATE: u32 = 0x0000_0100;

    #[test]
    fn accepts_a_normal_record() {
        assert_eq!(check(GOOD_TS, "a.txt", FILE_CREATE), Ok(()));
    }

    #[test]
    fn rejects_unix_epoch() {
        assert_eq!(
            check(0, "a.txt", FILE_CREATE),
            Err(RejectReason::TimestampOutOfRange)
        );
    }

    #[test]
    fn rejects_far_future_timestamps_seen_in_real_logs() {
        // Year +24411 / +22281 style values from a real image's $LogFile.
        let year_24411 = 22_411_i64 * 365 * 86_400 + MIN_UNIX_SECS;
        assert_eq!(
            check(year_24411, "lastalive1.dat", FILE_CREATE),
            Err(RejectReason::TimestampOutOfRange)
        );
    }

    #[test]
    fn rejects_negative_timestamps() {
        assert_eq!(
            check(-1, "a.txt", FILE_CREATE),
            Err(RejectReason::TimestampOutOfRange)
        );
    }

    #[test]
    fn window_start_is_inclusive_and_end_is_exclusive() {
        assert_eq!(check(MIN_UNIX_SECS, "a", FILE_CREATE), Ok(()));
        assert_eq!(
            check(MIN_UNIX_SECS - 1, "a", FILE_CREATE),
            Err(RejectReason::TimestampOutOfRange)
        );
        assert_eq!(check(MAX_UNIX_SECS - 1, "a", FILE_CREATE), Ok(()));
        assert_eq!(
            check(MAX_UNIX_SECS, "a", FILE_CREATE),
            Err(RejectReason::TimestampOutOfRange)
        );
    }

    #[test]
    fn window_constants_are_the_stated_dates() {
        // 2000-01-01: 30 years x 365 days + 7 leap days (1972..=1996), in seconds.
        assert_eq!(MIN_UNIX_SECS, (30 * 365 + 7) * 86_400);
        // 2100-01-01: 130 years x 365 days + 32 leap days (every 4th year 1972..=2096).
        assert_eq!(MAX_UNIX_SECS, (130 * 365 + 32) * 86_400);
    }

    #[test]
    fn rejects_empty_filename() {
        assert_eq!(
            check(GOOD_TS, "", FILE_CREATE),
            Err(RejectReason::EmptyFilename)
        );
    }

    #[test]
    fn rejects_empty_reason_mask() {
        assert_eq!(check(GOOD_TS, "a.txt", 0), Err(RejectReason::NoReasonFlags));
    }

    #[test]
    fn first_failed_check_wins_and_order_is_fixed() {
        assert_eq!(check(0, "", 0), Err(RejectReason::TimestampOutOfRange));
        assert_eq!(check(GOOD_TS, "", 0), Err(RejectReason::EmptyFilename));
    }

    #[test]
    fn labels_are_distinct_and_non_empty() {
        let all = [
            RejectReason::TimestampOutOfRange,
            RejectReason::EmptyFilename,
            RejectReason::NoReasonFlags,
        ];
        let labels: std::collections::BTreeSet<_> = all.iter().map(|r| r.label()).collect();
        assert_eq!(labels.len(), all.len());
        assert!(labels.iter().all(|l| !l.is_empty()));
    }
}
