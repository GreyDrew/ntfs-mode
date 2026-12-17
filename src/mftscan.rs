// Copyright 2026 Midg.Inc Forensics. Licensed under the Apache License, Version 2.0.
//! Raw `$MFT` record scanner for details the `ntfs-core` entry type does not
//! expose: each record's Security Id (`$STANDARD_INFORMATION`) and the cluster
//! runs of its unnamed `$DATA` attribute.
//!
//! Entry numbers come from the record's position in the `$MFT` stream, so
//! `data` must be the whole, contiguous `$MFT` as extracted.
//!
//! Limits, stated so results are not over-read:
//! * Only the unnamed `$DATA` attribute inside the base record is decoded. If a
//!   record has an `$ATTRIBUTE_LIST` its runs may continue in extension records,
//!   so `has_attribute_list` is set and callers must treat the runs as possibly
//!   incomplete.
//! * Records failing the update-sequence check are counted and skipped.
//! * Every read is bounds-checked; corrupt records are skipped, never a panic.
//!
//! [`scan_times`] is a second, independent pass over the same bytes that reads the
//! raw timestamps (`$STANDARD_INFORMATION` and `$FILE_NAME`) with their full 100 ns
//! precision. It does not change [`MftMeta`] or [`scan_mft`].

const SECTOR_STRIDE: usize = 512;
const ATTR_STANDARD_INFORMATION: u32 = 0x10;
const ATTR_ATTRIBUTE_LIST: u32 = 0x20;
const ATTR_FILE_NAME: u32 = 0x30;
const ATTR_DATA: u32 = 0x80;
/// `$FILE_NAME` namespace of a DOS (8.3) name: the long name is in another attribute.
const NAMESPACE_DOS: u8 = 2;
/// FILETIME ticks (100 ns) in one second.
pub const TICKS_PER_SECOND: u64 = 10_000_000;
const ATTR_END: u32 = 0xFFFF_FFFF;
const FLAG_IN_USE: u16 = 0x0001;
const FLAG_DIRECTORY: u16 = 0x0002;
const MAX_RUNS: usize = 100_000;

/// One cluster run. `lcn` is `None` for a sparse run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Run {
    pub lcn: Option<u64>,
    pub clusters: u64,
}

/// The unnamed `$DATA` attribute of a record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataInfo {
    pub resident: bool,
    /// Resident content length, or the attribute's real size when non-resident.
    pub size: u64,
    /// Empty for resident data.
    pub runs: Vec<Run>,
}

/// What this scanner learns about one MFT record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MftMeta {
    pub entry: u64,
    pub sequence: u16,
    pub in_use: bool,
    pub is_dir: bool,
    /// Entry number of the base record when this is an extension record.
    pub base_entry: Option<u64>,
    /// `None` when the `$STANDARD_INFORMATION` is the short (pre-3.0) form or absent.
    pub security_id: Option<u32>,
    pub has_attribute_list: bool,
    pub data: Option<DataInfo>,
}

/// Counters for a whole-`$MFT` scan.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MftScanStats {
    pub slots: u64,
    pub parsed: u64,
    pub not_file_records: u64,
    pub bad_fixup: u64,
    pub malformed: u64,
}

fn le_u16(d: &[u8], off: usize) -> Option<u16> {
    let b = d.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}

fn le_u32(d: &[u8], off: usize) -> Option<u32> {
    let b = d.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn le_u64(d: &[u8], off: usize) -> Option<u64> {
    let b = d.get(off..off.checked_add(8)?)?;
    let mut raw = [0u8; 8];
    raw.copy_from_slice(b);
    Some(u64::from_le_bytes(raw))
}

/// Decode an NTFS run list. `None` when it is malformed.
#[must_use]
pub fn decode_runlist(b: &[u8]) -> Option<Vec<Run>> {
    let mut runs = Vec::new();
    let mut i = 0usize;
    let mut lcn: i64 = 0;
    while i < b.len() {
        let header = b[i];
        if header == 0 {
            break;
        }
        let len_size = usize::from(header & 0x0F);
        let off_size = usize::from(header >> 4);
        i += 1;
        if len_size == 0 || len_size > 8 || off_size > 8 || i + len_size + off_size > b.len() {
            return None;
        }
        let mut clusters: u64 = 0;
        for (k, &byte) in b[i..i + len_size].iter().enumerate() {
            clusters |= u64::from(byte) << (8 * k);
        }
        i += len_size;
        if clusters == 0 {
            return None;
        }
        if off_size == 0 {
            runs.push(Run {
                lcn: None,
                clusters,
            });
        } else {
            let mut delta: i64 = 0;
            for (k, &byte) in b[i..i + off_size].iter().enumerate() {
                delta |= i64::from(byte) << (8 * k);
            }
            if b[i + off_size - 1] & 0x80 != 0 && off_size < 8 {
                delta |= -1i64 << (8 * off_size);
            }
            lcn = lcn.checked_add(delta)?;
            if lcn < 0 {
                return None;
            }
            runs.push(Run {
                lcn: Some(lcn as u64),
                clusters,
            });
        }
        i += off_size;
        if runs.len() > MAX_RUNS {
            return None;
        }
    }
    Some(runs)
}

/// Undo the update-sequence protection of a record in place.
///
/// `false` when the protection does not check out (torn or corrupt record).
#[must_use]
pub fn apply_fixup(record: &mut [u8]) -> bool {
    let (Some(usa_off), Some(usa_count)) = (le_u16(record, 4), le_u16(record, 6)) else {
        return false;
    };
    let (usa_off, usa_count) = (usize::from(usa_off), usize::from(usa_count));
    if usa_count < 2 || usa_off + usa_count * 2 > record.len() {
        return false;
    }
    let (Some(usn0), Some(usn1)) = (record.get(usa_off), record.get(usa_off + 1)) else {
        return false;
    };
    let usn = [*usn0, *usn1];
    for i in 1..usa_count {
        let tail = i * SECTOR_STRIDE - 2;
        if tail + 2 > record.len() {
            return false;
        }
        if record[tail..tail + 2] != usn {
            return false;
        }
        let src = usa_off + 2 * i;
        record[tail] = record[src];
        record[tail + 1] = record[src + 1];
    }
    true
}

/// Parse one raw record. `Err(kind)` explains a skipped record.
fn parse_record(entry: u64, raw: &[u8]) -> Result<MftMeta, Skip> {
    if raw.len() < 0x30 || &raw[0..4] != b"FILE" {
        return Err(Skip::NotFile);
    }
    let mut rec = raw.to_vec();
    if !apply_fixup(&mut rec) {
        return Err(Skip::BadFixup);
    }
    let flags = le_u16(&rec, 0x16).ok_or(Skip::Malformed)?;
    let sequence = le_u16(&rec, 0x10).ok_or(Skip::Malformed)?;
    let first_attr = usize::from(le_u16(&rec, 0x14).ok_or(Skip::Malformed)?);
    let base_ref = le_u64(&rec, 0x20).ok_or(Skip::Malformed)?;
    let used = (le_u32(&rec, 0x18).ok_or(Skip::Malformed)? as usize).min(rec.len());

    let mut meta = MftMeta {
        entry,
        sequence,
        in_use: flags & FLAG_IN_USE != 0,
        is_dir: flags & FLAG_DIRECTORY != 0,
        base_entry: (base_ref & 0x0000_FFFF_FFFF_FFFF != 0)
            .then_some(base_ref & 0x0000_FFFF_FFFF_FFFF),
        security_id: None,
        has_attribute_list: false,
        data: None,
    };

    let mut off = first_attr;
    while off + 8 <= used {
        let kind = le_u32(&rec, off).ok_or(Skip::Malformed)?;
        if kind == ATTR_END {
            break;
        }
        let len = le_u32(&rec, off + 4).ok_or(Skip::Malformed)? as usize;
        if len < 0x10 || off + len > used {
            return Err(Skip::Malformed);
        }
        let attr = &rec[off..off + len];
        let non_resident = attr[8] != 0;
        let name_len = attr[9];
        match kind {
            ATTR_STANDARD_INFORMATION if !non_resident => {
                let c_len = le_u32(attr, 0x10).ok_or(Skip::Malformed)? as usize;
                let c_off = usize::from(le_u16(attr, 0x14).ok_or(Skip::Malformed)?);
                if c_len >= 0x38 && c_off + c_len <= attr.len() {
                    meta.security_id = le_u32(attr, c_off + 0x34);
                }
            }
            ATTR_ATTRIBUTE_LIST => meta.has_attribute_list = true,
            ATTR_DATA if name_len == 0 && meta.data.is_none() => {
                meta.data = Some(parse_data(attr, non_resident)?);
            }
            _ => {}
        }
        off += len;
    }
    Ok(meta)
}

fn parse_data(attr: &[u8], non_resident: bool) -> Result<DataInfo, Skip> {
    if !non_resident {
        let c_len = le_u32(attr, 0x10).ok_or(Skip::Malformed)?;
        return Ok(DataInfo {
            resident: true,
            size: u64::from(c_len),
            runs: Vec::new(),
        });
    }
    let run_off = usize::from(le_u16(attr, 0x20).ok_or(Skip::Malformed)?);
    let size = le_u64(attr, 0x30).ok_or(Skip::Malformed)?;
    let list = attr.get(run_off..).ok_or(Skip::Malformed)?;
    let runs = decode_runlist(list).ok_or(Skip::Malformed)?;
    Ok(DataInfo {
        resident: false,
        size,
        runs,
    })
}

enum Skip {
    NotFile,
    BadFixup,
    Malformed,
}

/// Walk a whole `$MFT` and call `f` for every record that parses.
pub fn scan_mft(data: &[u8], record_size: usize, mut f: impl FnMut(MftMeta)) -> MftScanStats {
    let mut stats = MftScanStats::default();
    if record_size < 0x30 {
        return stats;
    }
    for (i, raw) in data.chunks_exact(record_size).enumerate() {
        stats.slots += 1;
        match parse_record(i as u64, raw) {
            Ok(meta) => {
                stats.parsed += 1;
                f(meta);
            }
            Err(Skip::NotFile) => stats.not_file_records += 1,
            Err(Skip::BadFixup) => stats.bad_fixup += 1,
            Err(Skip::Malformed) => stats.malformed += 1,
        }
    }
    stats
}

/// The four timestamps of a `$STANDARD_INFORMATION` or `$FILE_NAME` attribute as raw
/// FILETIME values: 100 ns ticks since 1601-01-01 UTC. Zero means "not set".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawTimes {
    pub created: u64,
    pub modified: u64,
    pub mft_modified: u64,
    pub accessed: u64,
}

impl RawTimes {
    fn read(d: &[u8], off: usize) -> Option<Self> {
        Some(Self {
            created: le_u64(d, off)?,
            modified: le_u64(d, off.checked_add(8)?)?,
            mft_modified: le_u64(d, off.checked_add(16)?)?,
            accessed: le_u64(d, off.checked_add(24)?)?,
        })
    }
}

/// True when `ticks` is a set time that falls exactly on a whole second.
#[must_use]
pub fn is_whole_second(ticks: u64) -> bool {
    ticks != 0 && ticks / TICKS_PER_SECOND * TICKS_PER_SECOND == ticks
}

/// The raw timestamps of one base record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordTimes {
    pub entry: u64,
    pub sequence: u16,
    pub in_use: bool,
    pub is_dir: bool,
    /// `$STANDARD_INFORMATION`.
    pub si: RawTimes,
    /// The record's `$FILE_NAME`: a Win32, POSIX or Win32-and-DOS name when there is
    /// one, otherwise the DOS name. `None` when the record has none.
    pub file_name: Option<RawTimes>,
}

impl RecordTimes {
    /// `$STANDARD_INFORMATION` created and modified times are both set and both fall
    /// on a whole second.
    #[must_use]
    pub fn si_whole_seconds(&self) -> bool {
        is_whole_second(self.si.created) && is_whole_second(self.si.modified)
    }

    /// Whether the `$FILE_NAME` created time has a fraction of a second. `None` when
    /// there is no `$FILE_NAME` or its created time is not set.
    #[must_use]
    pub fn file_name_created_has_subsecond(&self) -> Option<bool> {
        let created = self.file_name?.created;
        (created != 0).then_some(!is_whole_second(created))
    }
}

/// Raw timestamps of one record. `Ok(None)` for a record that has none to report:
/// an extension record (its times live in the base record) or one with no usable
/// `$STANDARD_INFORMATION`.
fn parse_times(entry: u64, raw: &[u8]) -> Result<Option<RecordTimes>, Skip> {
    if raw.len() < 0x30 || &raw[0..4] != b"FILE" {
        return Err(Skip::NotFile);
    }
    let mut rec = raw.to_vec();
    if !apply_fixup(&mut rec) {
        return Err(Skip::BadFixup);
    }
    let flags = le_u16(&rec, 0x16).ok_or(Skip::Malformed)?;
    let sequence = le_u16(&rec, 0x10).ok_or(Skip::Malformed)?;
    let first_attr = usize::from(le_u16(&rec, 0x14).ok_or(Skip::Malformed)?);
    let base_ref = le_u64(&rec, 0x20).ok_or(Skip::Malformed)?;
    let used = (le_u32(&rec, 0x18).ok_or(Skip::Malformed)? as usize).min(rec.len());
    if base_ref & 0x0000_FFFF_FFFF_FFFF != 0 {
        return Ok(None);
    }

    let mut si: Option<RawTimes> = None;
    // (namespace, times) of the best `$FILE_NAME` so far; a DOS name loses to any other.
    let mut name: Option<(u8, RawTimes)> = None;
    let mut off = first_attr;
    while off + 8 <= used {
        let kind = le_u32(&rec, off).ok_or(Skip::Malformed)?;
        if kind == ATTR_END {
            break;
        }
        let len = le_u32(&rec, off + 4).ok_or(Skip::Malformed)? as usize;
        if len < 0x10 || off + len > used {
            return Err(Skip::Malformed);
        }
        let attr = &rec[off..off + len];
        let resident = attr[8] == 0;
        if resident && (kind == ATTR_STANDARD_INFORMATION || kind == ATTR_FILE_NAME) {
            let c_len = le_u32(attr, 0x10).ok_or(Skip::Malformed)? as usize;
            let c_off = usize::from(le_u16(attr, 0x14).ok_or(Skip::Malformed)?);
            let fits = c_off
                .checked_add(c_len)
                .is_some_and(|end| end <= attr.len());
            if kind == ATTR_STANDARD_INFORMATION && si.is_none() && fits && c_len >= 0x20 {
                si = RawTimes::read(attr, c_off);
            } else if kind == ATTR_FILE_NAME && fits && c_len >= 0x42 {
                let namespace = attr[c_off + 0x41];
                if let Some(times) = RawTimes::read(attr, c_off + 0x08) {
                    let better = match name {
                        None => true,
                        Some((current, _)) => {
                            current == NAMESPACE_DOS && namespace != NAMESPACE_DOS
                        }
                    };
                    if better {
                        name = Some((namespace, times));
                    }
                }
            }
        }
        off += len;
    }
    Ok(si.map(|si| RecordTimes {
        entry,
        sequence,
        in_use: flags & FLAG_IN_USE != 0,
        is_dir: flags & FLAG_DIRECTORY != 0,
        si,
        file_name: name.map(|(_, times)| times),
    }))
}

/// Walk a whole `$MFT` and call `f` with the raw timestamps of every base record
/// that has a `$STANDARD_INFORMATION`.
///
/// Counts follow [`scan_mft`]: a record that parses counts as `parsed` even when it
/// has no timestamps to report (an extension record, say).
pub fn scan_times(data: &[u8], record_size: usize, mut f: impl FnMut(RecordTimes)) -> MftScanStats {
    let mut stats = MftScanStats::default();
    if record_size < 0x30 {
        return stats;
    }
    for (i, raw) in data.chunks_exact(record_size).enumerate() {
        stats.slots += 1;
        match parse_times(i as u64, raw) {
            Ok(found) => {
                stats.parsed += 1;
                if let Some(times) = found {
                    f(times);
                }
            }
            Err(Skip::NotFile) => stats.not_file_records += 1,
            Err(Skip::BadFixup) => stats.bad_fixup += 1,
            Err(Skip::Malformed) => stats.malformed += 1,
        }
    }
    stats
}

#[cfg(test)]
mod tests {
    use super::*;

    const REC: usize = 1024;

    fn attr_header(kind: u32, len: usize, non_resident: bool, name_len: u8) -> Vec<u8> {
        let mut a = vec![0u8; len];
        a[0..4].copy_from_slice(&kind.to_le_bytes());
        a[4..8].copy_from_slice(&(len as u32).to_le_bytes());
        a[8] = u8::from(non_resident);
        a[9] = name_len;
        a
    }

    fn si_attr(security_id: Option<u32>) -> Vec<u8> {
        let content = if security_id.is_some() { 72 } else { 48 };
        let mut a = attr_header(ATTR_STANDARD_INFORMATION, 0x18 + content, false, 0);
        a[0x10..0x14].copy_from_slice(&(content as u32).to_le_bytes());
        a[0x14..0x16].copy_from_slice(&0x18u16.to_le_bytes());
        if let Some(id) = security_id {
            a[0x18 + 0x34..0x18 + 0x38].copy_from_slice(&id.to_le_bytes());
        }
        a
    }

    fn resident_data(len: u32) -> Vec<u8> {
        let mut a = attr_header(ATTR_DATA, 0x18 + 8, false, 0);
        a[0x10..0x14].copy_from_slice(&len.to_le_bytes());
        a[0x14..0x16].copy_from_slice(&0x18u16.to_le_bytes());
        a
    }

    fn nonresident_data(runlist: &[u8], real_size: u64, name_len: u8) -> Vec<u8> {
        let total = (0x40 + runlist.len() + 7) & !7;
        let mut a = attr_header(ATTR_DATA, total, true, name_len);
        a[0x20..0x22].copy_from_slice(&0x40u16.to_le_bytes());
        a[0x30..0x38].copy_from_slice(&real_size.to_le_bytes());
        a[0x40..0x40 + runlist.len()].copy_from_slice(runlist);
        a
    }

    fn record(flags: u16, seq: u16, base: u64, attrs: &[Vec<u8>]) -> Vec<u8> {
        let mut r = vec![0u8; REC];
        r[0..4].copy_from_slice(b"FILE");
        r[4..6].copy_from_slice(&0x30u16.to_le_bytes());
        r[6..8].copy_from_slice(&3u16.to_le_bytes());
        r[0x10..0x12].copy_from_slice(&seq.to_le_bytes());
        r[0x14..0x16].copy_from_slice(&0x38u16.to_le_bytes());
        r[0x16..0x18].copy_from_slice(&flags.to_le_bytes());
        r[0x20..0x28].copy_from_slice(&base.to_le_bytes());
        let mut off = 0x38;
        for a in attrs {
            r[off..off + a.len()].copy_from_slice(a);
            off += a.len();
        }
        r[off..off + 4].copy_from_slice(&ATTR_END.to_le_bytes());
        off += 8;
        r[0x18..0x1C].copy_from_slice(&(off as u32).to_le_bytes());
        // Update sequence: value 0x7777, protect the last two bytes of each sector.
        r[0x30..0x32].copy_from_slice(&0x7777u16.to_le_bytes());
        for i in 1..3usize {
            let tail = i * 512 - 2;
            let orig = [r[tail], r[tail + 1]];
            r[0x30 + 2 * i..0x30 + 2 * i + 2].copy_from_slice(&orig);
            r[tail..tail + 2].copy_from_slice(&0x7777u16.to_le_bytes());
        }
        r
    }

    #[test]
    fn runlist_simple_negative_delta_and_sparse() {
        // run 1: 4 clusters at LCN 0x10; sparse 2; run 3: 3 clusters at 0x10-0x08 = 0x08
        let rl = [0x11, 0x04, 0x10, 0x01, 0x02, 0x11, 0x03, 0xF8, 0x00];
        let runs = decode_runlist(&rl).unwrap();
        assert_eq!(
            runs,
            vec![
                Run {
                    lcn: Some(0x10),
                    clusters: 4
                },
                Run {
                    lcn: None,
                    clusters: 2
                },
                Run {
                    lcn: Some(0x08),
                    clusters: 3
                },
            ]
        );
    }

    #[test]
    fn runlist_multi_byte_fields() {
        // length 0x0102 (2 bytes), offset 0x030201 (3 bytes)
        let rl = [0x32, 0x02, 0x01, 0x01, 0x02, 0x03, 0x00];
        let runs = decode_runlist(&rl).unwrap();
        assert_eq!(
            runs,
            vec![Run {
                lcn: Some(0x03_0201),
                clusters: 0x0102
            }]
        );
    }

    #[test]
    fn runlist_rejects_malformed() {
        assert!(decode_runlist(&[0x01]).is_none()); // truncated
        assert!(decode_runlist(&[0x11, 0x00, 0x10]).is_none()); // zero length
        assert!(decode_runlist(&[0x00, 0x10]).unwrap().is_empty()); // terminator first
        assert!(decode_runlist(&[0x91, 0x01, 0x01]).is_none()); // offset size 9
        assert!(decode_runlist(&[0x11, 0x01, 0x80]).is_none()); // LCN would go negative
        assert!(decode_runlist(&[0x01, 0x01]).unwrap().len() == 1); // sparse, no terminator
    }

    #[test]
    fn fixup_restores_sector_tails() {
        let mut r = record(FLAG_IN_USE, 1, 0, &[si_attr(None)]);
        r[510] = 0x7777u16.to_le_bytes()[0];
        assert!(apply_fixup(&mut r));
        // tails restored from the array (which held zeros for these sectors)
        assert_eq!(&r[510..512], &[0, 0]);
        assert_eq!(&r[1022..1024], &[0, 0]);
    }

    #[test]
    fn fixup_detects_torn_record_and_bad_headers() {
        let mut torn = record(FLAG_IN_USE, 1, 0, &[]);
        torn[1022] ^= 0xFF;
        assert!(!apply_fixup(&mut torn));
        let mut bad = record(FLAG_IN_USE, 1, 0, &[]);
        bad[6..8].copy_from_slice(&1u16.to_le_bytes());
        assert!(!apply_fixup(&mut bad));
        let mut oob = record(FLAG_IN_USE, 1, 0, &[]);
        oob[4..6].copy_from_slice(&0xFFF0u16.to_le_bytes());
        assert!(!apply_fixup(&mut oob));
        assert!(!apply_fixup(&mut [0u8; 4]));
    }

    #[test]
    fn extracts_security_id_and_runs() {
        let rl = [0x11, 0x04, 0x10, 0x00];
        let r = record(
            FLAG_IN_USE,
            7,
            0,
            &[si_attr(Some(0x101)), nonresident_data(&rl, 16384, 0)],
        );
        let mut got = Vec::new();
        let stats = scan_mft(&r, REC, |m| got.push(m));
        assert_eq!(stats.parsed, 1);
        let m = &got[0];
        assert_eq!((m.entry, m.sequence), (0, 7));
        assert!(m.in_use && !m.is_dir && !m.has_attribute_list);
        assert_eq!(m.security_id, Some(0x101));
        let d = m.data.as_ref().unwrap();
        assert!(!d.resident);
        assert_eq!(d.size, 16384);
        assert_eq!(
            d.runs,
            vec![Run {
                lcn: Some(0x10),
                clusters: 4
            }]
        );
    }

    #[test]
    fn short_standard_information_has_no_security_id() {
        let r = record(FLAG_IN_USE, 1, 0, &[si_attr(None)]);
        let mut got = Vec::new();
        scan_mft(&r, REC, |m| got.push(m));
        assert_eq!(got[0].security_id, None);
    }

    #[test]
    fn deleted_directory_and_resident_data_flags() {
        let r = record(FLAG_DIRECTORY, 2, 0, &[resident_data(10)]);
        let mut got = Vec::new();
        scan_mft(&r, REC, |m| got.push(m));
        assert!(!got[0].in_use && got[0].is_dir);
        let d = got[0].data.as_ref().unwrap();
        assert!(d.resident && d.size == 10 && d.runs.is_empty());
    }

    #[test]
    fn named_data_streams_are_not_the_main_data() {
        let named = nonresident_data(&[0x11, 0x01, 0x05, 0x00], 4096, 4);
        let main = resident_data(3);
        let r = record(FLAG_IN_USE, 1, 0, &[named, main]);
        let mut got = Vec::new();
        scan_mft(&r, REC, |m| got.push(m));
        assert!(got[0].data.as_ref().unwrap().resident);
    }

    #[test]
    fn attribute_list_is_flagged() {
        let al = attr_header(ATTR_ATTRIBUTE_LIST, 0x18, false, 0);
        let r = record(FLAG_IN_USE, 1, 0, &[al]);
        let mut got = Vec::new();
        scan_mft(&r, REC, |m| got.push(m));
        assert!(got[0].has_attribute_list);
    }

    #[test]
    fn extension_records_report_their_base() {
        let base_ref = 5u64 | (3u64 << 48);
        let r = record(FLAG_IN_USE, 1, base_ref, &[]);
        let mut got = Vec::new();
        scan_mft(&r, REC, |m| got.push(m));
        assert_eq!(got[0].base_entry, Some(5));
    }

    #[test]
    fn scan_numbers_entries_by_position_and_counts_skips() {
        let good = record(FLAG_IN_USE, 1, 0, &[si_attr(Some(0x100))]);
        let zeros = vec![0u8; REC];
        let mut torn = record(FLAG_IN_USE, 1, 0, &[]);
        torn[1022] ^= 0xFF;
        let mut bad_attr = record(FLAG_IN_USE, 1, 0, &[si_attr(None)]);
        // corrupt the first attribute's length (undo fixup-protected bytes untouched)
        bad_attr[0x38 + 4..0x38 + 8].copy_from_slice(&0xFFFFu32.to_le_bytes());
        let mut data = good.clone();
        data.extend(&zeros);
        data.extend(&torn);
        data.extend(&bad_attr);
        data.extend(&good);
        data.extend(vec![0u8; 100]); // trailing partial slot ignored
        let mut entries = Vec::new();
        let stats = scan_mft(&data, REC, |m| entries.push(m.entry));
        assert_eq!(entries, vec![0, 4]);
        assert_eq!(
            stats,
            MftScanStats {
                slots: 5,
                parsed: 2,
                not_file_records: 1,
                bad_fixup: 1,
                malformed: 1
            }
        );
    }

    #[test]
    fn nonsense_never_panics() {
        let mut data = vec![0xFFu8; REC * 2];
        data[0..4].copy_from_slice(b"FILE");
        let _ = scan_mft(&data, REC, |_| {});
        let _ = scan_mft(&[], REC, |_| {});
        let _ = scan_mft(&data, 0, |_| {});
        let mut r = record(FLAG_IN_USE, 1, 0, &[si_attr(Some(1))]);
        r[0x14..0x16].copy_from_slice(&0xFFFFu16.to_le_bytes());
        let _ = scan_mft(&r, REC, |_| {});
        let mut r2 = record(
            FLAG_IN_USE,
            1,
            0,
            &[nonresident_data(&[0x11, 0x01, 0x05, 0x00], 1, 0)],
        );
        r2[0x38 + 0x20..0x38 + 0x22].copy_from_slice(&0xFFFFu16.to_le_bytes());
        let _ = scan_mft(&r2, REC, |_| {});
    }

    // ─── scan_times ──────────────────────────────────────────────────────────

    const SEC: u64 = TICKS_PER_SECOND;

    /// `$STANDARD_INFORMATION` with the four timestamps filled in.
    fn si_times_attr(t: [u64; 4]) -> Vec<u8> {
        let mut a = attr_header(ATTR_STANDARD_INFORMATION, 0x18 + 72, false, 0);
        a[0x10..0x14].copy_from_slice(&72u32.to_le_bytes());
        a[0x14..0x16].copy_from_slice(&0x18u16.to_le_bytes());
        for (i, v) in t.iter().enumerate() {
            a[0x18 + i * 8..0x20 + i * 8].copy_from_slice(&v.to_le_bytes());
        }
        a
    }

    /// `$FILE_NAME` in `namespace` with the four timestamps filled in.
    fn fn_attr(namespace: u8, t: [u64; 4]) -> Vec<u8> {
        let content = 0x48usize;
        let mut a = attr_header(ATTR_FILE_NAME, 0x18 + content, false, 0);
        a[0x10..0x14].copy_from_slice(&(content as u32).to_le_bytes());
        a[0x14..0x16].copy_from_slice(&0x18u16.to_le_bytes());
        for (i, v) in t.iter().enumerate() {
            a[0x18 + 0x08 + i * 8..0x18 + 0x10 + i * 8].copy_from_slice(&v.to_le_bytes());
        }
        a[0x18 + 0x41] = namespace;
        a
    }

    fn times(created: u64, modified: u64) -> [u64; 4] {
        [created, modified, modified, modified]
    }

    fn scan_one(record: &[u8]) -> Vec<RecordTimes> {
        let mut got = Vec::new();
        scan_times(record, REC, |t| got.push(t));
        got
    }

    #[test]
    fn whole_second_rule() {
        assert!(is_whole_second(SEC));
        assert!(is_whole_second(132_000 * SEC));
        assert!(!is_whole_second(0));
        assert!(!is_whole_second(SEC + 1));
        assert!(!is_whole_second(SEC - 1));
    }

    #[test]
    fn times_are_read_with_full_precision() {
        let c = 132_000 * SEC + 1_234_567;
        let r = record(
            FLAG_IN_USE,
            3,
            0,
            &[
                si_times_attr([c, c + 1, c + 2, c + 3]),
                fn_attr(1, [c + 10, c + 11, c + 12, c + 13]),
            ],
        );
        let got = scan_one(&r);
        assert_eq!(got.len(), 1);
        let t = got[0];
        assert_eq!(
            (t.entry, t.sequence, t.in_use, t.is_dir),
            (0, 3, true, false)
        );
        assert_eq!(
            t.si,
            RawTimes {
                created: c,
                modified: c + 1,
                mft_modified: c + 2,
                accessed: c + 3
            }
        );
        let n = t.file_name.unwrap();
        assert_eq!((n.created, n.accessed), (c + 10, c + 13));
    }

    #[test]
    fn file_name_prefers_a_non_dos_namespace_in_either_order() {
        let si = si_times_attr(times(SEC, SEC));
        let long = fn_attr(1, [100 * SEC + 5; 4]);
        let dos = fn_attr(2, [200 * SEC + 7; 4]);
        for attrs in [
            vec![si.clone(), dos.clone(), long.clone()],
            vec![si.clone(), long.clone(), dos.clone()],
        ] {
            let got = scan_one(&record(FLAG_IN_USE, 1, 0, &attrs));
            assert_eq!(got[0].file_name.unwrap().created, 100 * SEC + 5);
        }
        // With only the DOS name, that is what is reported.
        let got = scan_one(&record(FLAG_IN_USE, 1, 0, &[si, dos]));
        assert_eq!(got[0].file_name.unwrap().created, 200 * SEC + 7);
    }

    #[test]
    fn si_whole_seconds_needs_created_and_modified_both() {
        let whole = 100 * SEC;
        let frac = 100 * SEC + 5;
        let case = |c: u64, m: u64| {
            let r = record(FLAG_IN_USE, 1, 0, &[si_times_attr(times(c, m))]);
            scan_one(&r)[0].si_whole_seconds()
        };
        assert!(case(whole, whole + SEC));
        assert!(!case(whole, frac));
        assert!(!case(frac, whole));
        assert!(!case(frac, frac));
        assert!(!case(0, whole), "an unset time is not a whole second");
    }

    #[test]
    fn file_name_created_subsecond_is_reported_only_when_known() {
        let si = si_times_attr(times(SEC, SEC));
        let one = |attrs: &[Vec<u8>]| scan_one(&record(FLAG_IN_USE, 1, 0, attrs))[0];
        assert_eq!(
            one(std::slice::from_ref(&si)).file_name_created_has_subsecond(),
            None
        );
        let frac = fn_attr(1, [100 * SEC + 5; 4]);
        assert_eq!(
            one(&[si.clone(), frac]).file_name_created_has_subsecond(),
            Some(true)
        );
        let whole = fn_attr(1, [100 * SEC; 4]);
        assert_eq!(
            one(&[si.clone(), whole]).file_name_created_has_subsecond(),
            Some(false)
        );
        let unset = fn_attr(1, [0; 4]);
        assert_eq!(one(&[si, unset]).file_name_created_has_subsecond(), None);
    }

    #[test]
    fn deleted_and_directory_flags_are_carried() {
        let r = record(FLAG_DIRECTORY, 9, 0, &[si_times_attr(times(SEC, SEC))]);
        let t = scan_one(&r)[0];
        assert!(!t.in_use && t.is_dir);
        assert_eq!(t.sequence, 9);
    }

    #[test]
    fn extension_and_timeless_records_report_nothing_but_still_parse() {
        let ext = record(
            FLAG_IN_USE,
            1,
            5u64 | (3u64 << 48),
            &[si_times_attr(times(SEC, SEC))],
        );
        let no_si = record(FLAG_IN_USE, 1, 0, &[resident_data(3)]);
        let mut short = attr_header(ATTR_STANDARD_INFORMATION, 0x18 + 16, false, 0);
        short[0x10..0x14].copy_from_slice(&16u32.to_le_bytes());
        short[0x14..0x16].copy_from_slice(&0x18u16.to_le_bytes());
        let short_si = record(FLAG_IN_USE, 1, 0, &[short]);
        let mut data = ext;
        data.extend(no_si);
        data.extend(short_si);
        let mut got = Vec::new();
        let stats = scan_times(&data, REC, |t| got.push(t));
        assert!(got.is_empty());
        assert_eq!((stats.slots, stats.parsed), (3, 3));
    }

    #[test]
    fn times_scan_numbers_entries_by_position_and_counts_skips() {
        let good = record(FLAG_IN_USE, 1, 0, &[si_times_attr(times(SEC, SEC))]);
        let zeros = vec![0u8; REC];
        let mut torn = record(FLAG_IN_USE, 1, 0, &[]);
        torn[1022] ^= 0xFF;
        let mut bad_attr = record(FLAG_IN_USE, 1, 0, &[si_attr(None)]);
        bad_attr[0x38 + 4..0x38 + 8].copy_from_slice(&0xFFFFu32.to_le_bytes());
        let mut data = good.clone();
        data.extend(&zeros);
        data.extend(&torn);
        data.extend(&bad_attr);
        data.extend(&good);
        data.extend(vec![0u8; 100]); // trailing partial slot ignored
        let mut entries = Vec::new();
        let stats = scan_times(&data, REC, |t| entries.push(t.entry));
        assert_eq!(entries, vec![0, 4]);
        assert_eq!(
            stats,
            MftScanStats {
                slots: 5,
                parsed: 2,
                not_file_records: 1,
                bad_fixup: 1,
                malformed: 1
            }
        );
    }

    #[test]
    fn times_scan_never_panics_on_nonsense() {
        let mut data = vec![0xFFu8; REC * 2];
        data[0..4].copy_from_slice(b"FILE");
        let _ = scan_times(&data, REC, |_| {});
        let _ = scan_times(&[], REC, |_| {});
        let _ = scan_times(&data, 0, |_| {});
        // Content offsets that point outside the attribute.
        for kind in [ATTR_STANDARD_INFORMATION, ATTR_FILE_NAME] {
            let mut a = if kind == ATTR_FILE_NAME {
                fn_attr(1, [SEC; 4])
            } else {
                si_times_attr([SEC; 4])
            };
            a[0x14..0x16].copy_from_slice(&0xFFFFu16.to_le_bytes());
            let r = record(FLAG_IN_USE, 1, 0, &[a]);
            assert!(scan_one(&r).is_empty());
        }
        let mut r = record(FLAG_IN_USE, 1, 0, &[si_times_attr([SEC; 4])]);
        r[0x14..0x16].copy_from_slice(&0xFFFFu16.to_le_bytes());
        let _ = scan_times(&r, REC, |_| {});
    }
}
