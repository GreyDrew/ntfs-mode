// Copyright 2026 Midg.Inc Forensics. Licensed under the Apache License, Version 2.0.
//! One pass over the raw `$MFT` that joins each record with its security
//! descriptor (`$SDS`) and, for deleted records, the current cluster status
//! (`$Bitmap`).
//!
//! Counts are facts about the volume as extracted. "Unresolved" security ids are
//! ids a record refers to that are absent from the `$SDS` that was read.
//!
//! The cluster-status test it relies on for deleted records, [`assess`], lives in the
//! first section below.

use std::collections::BTreeMap;

use crate::bitmap::{ClusterBitmap, RangeStatus};
use crate::mftscan::{scan_mft, MftMeta, MftScanStats};
use crate::secure::{SdsEntry, SecurityIndex};

// ─── Cluster status of a deleted file ──────────────────────────────────────
//
// Whether the clusters a file's `$DATA` once used are still free.
//
// This is a statement about the *current* `$Bitmap`, not proof that file data
// survives. Even "all free" says only that no file owns those clusters now; the
// content may already have been overwritten or trimmed, and a deleted record's
// run list may itself have been changed after deletion.

/// Cluster status of a record's unnamed `$DATA`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Recoverability {
    /// No `$DATA`, resident data (kept inside the record), or only sparse runs.
    NoClusters,
    /// Every cluster is currently unallocated.
    AllFree,
    /// Some clusters are allocated to something now, some are not.
    PartiallyAllocated,
    /// Every cluster is currently allocated (to some other file, for a deleted record).
    AllAllocated,
    /// The run list may be incomplete (attribute list) or lies outside the bitmap.
    Unknown,
}

impl Recoverability {
    /// Short, stable label.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::NoClusters => "no-clusters",
            Self::AllFree => "all-clusters-free",
            Self::PartiallyAllocated => "clusters-partly-allocated",
            Self::AllAllocated => "all-clusters-allocated",
            Self::Unknown => "unknown",
        }
    }
}

/// Assess one record against the bitmap.
#[must_use]
pub fn assess(meta: &MftMeta, bitmap: &ClusterBitmap) -> Recoverability {
    if meta.has_attribute_list {
        return Recoverability::Unknown;
    }
    let Some(data) = &meta.data else {
        return Recoverability::NoClusters;
    };
    if data.resident {
        return Recoverability::NoClusters;
    }
    let (mut free, mut used, mut any) = (false, false, false);
    for run in &data.runs {
        let Some(lcn) = run.lcn else { continue };
        any = true;
        match bitmap.range_status(lcn, run.clusters) {
            RangeStatus::AllFree => free = true,
            RangeStatus::AllAllocated => used = true,
            RangeStatus::Mixed => {
                free = true;
                used = true;
            }
            RangeStatus::Unknown => return Recoverability::Unknown,
        }
    }
    match (any, free, used) {
        (false, _, _) => Recoverability::NoClusters,
        (true, true, false) => Recoverability::AllFree,
        (true, false, true) => Recoverability::AllAllocated,
        _ => Recoverability::PartiallyAllocated,
    }
}

// ─── Scan summary ──────────────────────────────────────────────────────────

/// One scanned record with what could be joined to it.
pub struct Row<'a> {
    pub meta: &'a MftMeta,
    /// Security descriptor entry, when the record has an id and `$SDS` knows it.
    pub security: Option<&'a SdsEntry>,
    /// Cluster status; only computed for deleted base records with non-resident data.
    pub recoverability: Option<Recoverability>,
}

/// Totals for the whole scan.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScanSummary {
    pub stats: MftScanStats,
    /// Records per security id (ids as stored in `$STANDARD_INFORMATION`).
    pub security_id_use: BTreeMap<u32, u64>,
    /// Ids in use but missing from `$SDS` (only when a `$SDS` was supplied).
    pub unresolved_ids: BTreeMap<u32, u64>,
    /// Records with no security id (short `$STANDARD_INFORMATION` or none).
    pub without_security_id: u64,
    /// Deleted base records with non-resident data, by cluster status.
    pub deleted_by_status: BTreeMap<Recoverability, u64>,
}

/// Scan `mft` and join each record. `on_row` sees every parsed record, in entry order.
pub fn summarize(
    mft: &[u8],
    record_size: usize,
    sds: Option<&SecurityIndex>,
    bitmap: Option<&ClusterBitmap>,
    mut on_row: impl FnMut(&Row<'_>),
) -> ScanSummary {
    let mut summary = ScanSummary::default();
    summary.stats = scan_mft(mft, record_size, |meta| {
        let security = match meta.security_id {
            Some(id) => {
                *summary.security_id_use.entry(id).or_insert(0) += 1;
                let hit = sds.and_then(|s| s.get(id));
                if sds.is_some() && hit.is_none() {
                    *summary.unresolved_ids.entry(id).or_insert(0) += 1;
                }
                hit
            }
            None => {
                summary.without_security_id += 1;
                None
            }
        };
        let deleted_with_clusters = !meta.in_use
            && meta.base_entry.is_none()
            && meta.data.as_ref().is_some_and(|d| !d.resident);
        let recoverability = match (bitmap, deleted_with_clusters) {
            (Some(b), true) => {
                let r = assess(&meta, b);
                *summary.deleted_by_status.entry(r).or_insert(0) += 1;
                Some(r)
            }
            _ => None,
        };
        on_row(&Row {
            meta: &meta,
            security,
            recoverability,
        });
    });
    summary
}

#[cfg(test)]
mod recover_tests {
    use super::*;
    use crate::mftscan::{DataInfo, Run};

    fn meta(data: Option<DataInfo>, attr_list: bool) -> MftMeta {
        MftMeta {
            entry: 1,
            sequence: 1,
            in_use: false,
            is_dir: false,
            base_entry: None,
            security_id: None,
            has_attribute_list: attr_list,
            data,
        }
    }

    fn runs(r: &[(Option<u64>, u64)]) -> Option<DataInfo> {
        Some(DataInfo {
            resident: false,
            size: 0,
            runs: r
                .iter()
                .map(|&(lcn, clusters)| Run { lcn, clusters })
                .collect(),
        })
    }

    // clusters 0..=3 allocated, 4..=15 free
    fn bitmap() -> ClusterBitmap {
        ClusterBitmap::new(vec![0b0000_1111, 0x00], 16)
    }

    #[test]
    fn all_free() {
        assert_eq!(
            assess(
                &meta(runs(&[(Some(4), 4), (Some(10), 2)]), false),
                &bitmap()
            ),
            Recoverability::AllFree
        );
    }

    #[test]
    fn all_allocated() {
        assert_eq!(
            assess(&meta(runs(&[(Some(0), 4)]), false), &bitmap()),
            Recoverability::AllAllocated
        );
    }

    #[test]
    fn mixed_within_one_run_and_across_runs() {
        assert_eq!(
            assess(&meta(runs(&[(Some(2), 4)]), false), &bitmap()),
            Recoverability::PartiallyAllocated
        );
        assert_eq!(
            assess(&meta(runs(&[(Some(0), 2), (Some(8), 2)]), false), &bitmap()),
            Recoverability::PartiallyAllocated
        );
    }

    #[test]
    fn sparse_runs_are_ignored() {
        assert_eq!(
            assess(&meta(runs(&[(None, 5), (Some(4), 2)]), false), &bitmap()),
            Recoverability::AllFree
        );
        assert_eq!(
            assess(&meta(runs(&[(None, 5)]), false), &bitmap()),
            Recoverability::NoClusters
        );
    }

    #[test]
    fn resident_missing_and_empty_data() {
        let resident = Some(DataInfo {
            resident: true,
            size: 10,
            runs: vec![],
        });
        assert_eq!(
            assess(&meta(resident, false), &bitmap()),
            Recoverability::NoClusters
        );
        assert_eq!(
            assess(&meta(None, false), &bitmap()),
            Recoverability::NoClusters
        );
        assert_eq!(
            assess(&meta(runs(&[]), false), &bitmap()),
            Recoverability::NoClusters
        );
    }

    #[test]
    fn attribute_list_and_out_of_range_are_unknown() {
        assert_eq!(
            assess(&meta(runs(&[(Some(4), 2)]), true), &bitmap()),
            Recoverability::Unknown
        );
        assert_eq!(
            assess(&meta(runs(&[(Some(14), 8)]), false), &bitmap()),
            Recoverability::Unknown
        );
    }

    #[test]
    fn labels_are_distinct() {
        let all = [
            Recoverability::NoClusters,
            Recoverability::AllFree,
            Recoverability::PartiallyAllocated,
            Recoverability::AllAllocated,
            Recoverability::Unknown,
        ];
        let set: std::collections::BTreeSet<_> = all.iter().map(|r| r.label()).collect();
        assert_eq!(set.len(), all.len());
    }
}

#[cfg(test)]
mod summary_tests {
    use super::*;

    const REC: usize = 1024;

    fn record(flags: u16, base: u64, security_id: Option<u32>, runlist: Option<&[u8]>) -> Vec<u8> {
        let mut r = vec![0u8; REC];
        r[0..4].copy_from_slice(b"FILE");
        r[4..6].copy_from_slice(&0x30u16.to_le_bytes());
        r[6..8].copy_from_slice(&3u16.to_le_bytes());
        r[0x10..0x12].copy_from_slice(&1u16.to_le_bytes());
        r[0x14..0x16].copy_from_slice(&0x38u16.to_le_bytes());
        r[0x16..0x18].copy_from_slice(&flags.to_le_bytes());
        r[0x20..0x28].copy_from_slice(&base.to_le_bytes());
        let mut off = 0x38;
        // $STANDARD_INFORMATION
        let content = if security_id.is_some() { 72 } else { 48 };
        let len = 0x18 + content;
        r[off..off + 4].copy_from_slice(&0x10u32.to_le_bytes());
        r[off + 4..off + 8].copy_from_slice(&(len as u32).to_le_bytes());
        r[off + 0x10..off + 0x14].copy_from_slice(&(content as u32).to_le_bytes());
        r[off + 0x14..off + 0x16].copy_from_slice(&0x18u16.to_le_bytes());
        if let Some(id) = security_id {
            r[off + 0x18 + 0x34..off + 0x18 + 0x38].copy_from_slice(&id.to_le_bytes());
        }
        off += len;
        if let Some(rl) = runlist {
            let total = (0x40 + rl.len() + 7) & !7;
            r[off..off + 4].copy_from_slice(&0x80u32.to_le_bytes());
            r[off + 4..off + 8].copy_from_slice(&(total as u32).to_le_bytes());
            r[off + 8] = 1;
            r[off + 0x20..off + 0x22].copy_from_slice(&0x40u16.to_le_bytes());
            r[off + 0x40..off + 0x40 + rl.len()].copy_from_slice(rl);
            off += total;
        }
        r[off..off + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        off += 8;
        r[0x18..0x1C].copy_from_slice(&(off as u32).to_le_bytes());
        r[0x30..0x32].copy_from_slice(&0x7777u16.to_le_bytes());
        for i in 1..3usize {
            let tail = i * 512 - 2;
            let orig = [r[tail], r[tail + 1]];
            r[0x30 + 2 * i..0x30 + 2 * i + 2].copy_from_slice(&orig);
            r[tail..tail + 2].copy_from_slice(&0x7777u16.to_le_bytes());
        }
        r
    }

    fn sds_with(id: u32) -> SecurityIndex {
        // minimal valid descriptor: header + owner SID S-1-5-18, no DACL flag
        let sid = [1u8, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
        let mut sd = vec![1u8, 0, 0x00, 0x80];
        sd.extend_from_slice(&20u32.to_le_bytes());
        sd.extend_from_slice(&20u32.to_le_bytes());
        sd.extend_from_slice(&0u32.to_le_bytes());
        sd.extend_from_slice(&0u32.to_le_bytes());
        sd.extend_from_slice(&sid);
        let length = (20 + sd.len()) as u32;
        let mut e = Vec::new();
        e.extend_from_slice(&0u32.to_le_bytes());
        e.extend_from_slice(&id.to_le_bytes());
        e.extend_from_slice(&0u64.to_le_bytes());
        e.extend_from_slice(&length.to_le_bytes());
        e.extend_from_slice(&sd);
        e.resize(e.len().next_multiple_of(16), 0);
        SecurityIndex::parse(&e)
    }

    // clusters 0..=3 allocated, 4..=15 free
    fn bitmap() -> ClusterBitmap {
        ClusterBitmap::new(vec![0b0000_1111, 0x00], 16)
    }

    #[test]
    fn joins_security_and_classifies_deleted_files() {
        let mut mft = Vec::new();
        mft.extend(record(1, 0, Some(0x100), None)); // 0: in use, resolved
        mft.extend(record(1, 0, Some(0x200), None)); // 1: in use, unresolved id
        mft.extend(record(1, 0, None, None)); // 2: no security id
        mft.extend(record(0, 0, Some(0x100), Some(&[0x11, 0x04, 0x04, 0x00]))); // 3: deleted, clusters 4..8 free
        mft.extend(record(0, 0, Some(0x100), Some(&[0x11, 0x04, 0x00, 0x00]))); // 4: deleted, clusters 0..4 used
        mft.extend(record(0, 0, Some(0x100), Some(&[0x11, 0x04, 0x02, 0x00]))); // 5: deleted, mixed
        mft.extend(record(1, 0, Some(0x100), Some(&[0x11, 0x04, 0x04, 0x00]))); // 6: in use: not classified

        let sds = sds_with(0x100);
        let bm = bitmap();
        let mut rows = Vec::new();
        let s = summarize(&mft, REC, Some(&sds), Some(&bm), |r| {
            rows.push((r.meta.entry, r.security.map(|e| e.id), r.recoverability));
        });

        assert_eq!(s.stats.parsed, 7);
        assert_eq!(s.security_id_use.get(&0x100), Some(&5));
        assert_eq!(s.security_id_use.get(&0x200), Some(&1));
        assert_eq!(s.unresolved_ids.get(&0x200), Some(&1));
        assert!(!s.unresolved_ids.contains_key(&0x100));
        assert_eq!(s.without_security_id, 1);
        assert_eq!(s.deleted_by_status.get(&Recoverability::AllFree), Some(&1));
        assert_eq!(
            s.deleted_by_status.get(&Recoverability::AllAllocated),
            Some(&1)
        );
        assert_eq!(
            s.deleted_by_status.get(&Recoverability::PartiallyAllocated),
            Some(&1)
        );
        assert_eq!(s.deleted_by_status.values().sum::<u64>(), 3);

        assert_eq!(rows[0], (0, Some(0x100), None));
        assert_eq!(rows[1], (1, None, None));
        assert_eq!(rows[3], (3, Some(0x100), Some(Recoverability::AllFree)));
        assert_eq!(rows[6], (6, Some(0x100), None));
        assert_eq!(
            rows.iter().map(|r| r.0).collect::<Vec<_>>(),
            (0..7).collect::<Vec<_>>()
        );
    }

    #[test]
    fn without_sds_nothing_is_unresolved() {
        let mft = record(1, 0, Some(0x100), None);
        let s = summarize(&mft, REC, None, None, |_| {});
        assert!(s.unresolved_ids.is_empty());
        assert_eq!(s.security_id_use.get(&0x100), Some(&1));
    }

    #[test]
    fn without_bitmap_nothing_is_classified() {
        let mft = record(0, 0, Some(0x100), Some(&[0x11, 0x04, 0x04, 0x00]));
        let s = summarize(&mft, REC, None, None, |r| {
            assert!(r.recoverability.is_none())
        });
        assert!(s.deleted_by_status.is_empty());
    }

    #[test]
    fn extension_records_are_not_classified() {
        let base = 5u64 | (1u64 << 48);
        let mft = record(0, base, None, Some(&[0x11, 0x04, 0x04, 0x00]));
        let bm = bitmap();
        let s = summarize(&mft, REC, None, Some(&bm), |_| {});
        assert!(s.deleted_by_status.is_empty());
    }

    #[test]
    fn empty_input_gives_empty_summary() {
        assert_eq!(
            summarize(&[], REC, None, None, |_| {}),
            ScanSummary::default()
        );
    }
}
