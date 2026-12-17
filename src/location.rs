// Copyright 2026 Midg.Inc Forensics. Licensed under the Apache License, Version 2.0.
//! Where a file's data sits on the volume: logical clusters from the `$MFT`, and byte
//! offsets when the volume geometry (and, for a disk offset, the partition start) is known.
//!
//! Built from the same `$MFT` bytes the engine already holds, with [`crate::mftscan`].
//! One small row is kept per base record that has a `$DATA` attribute; the full run list
//! is kept only for fragmented files.
//!
//! Limits, stated so results are not over-read:
//! * Only the unnamed `$DATA` attribute in the base record is described. When the record
//!   has an `$ATTRIBUTE_LIST`, its runs may continue in extension records, so the row is
//!   marked `incomplete` and the run list must not be read as the whole file.
//! * The location is the record as it is now. A journal record whose (entry, sequence)
//!   no longer matches the `$MFT` gets no location: that slot has been reused.
//! * A resident file has no clusters; its data sits inside the MFT record.
//! * A deleted file's run list may have been changed or cleared after deletion.
//! * Offsets from a sparse run are never reported; sparse runs occupy no clusters.
//! * `volume_offset` is relative to the start of the NTFS volume. `disk_offset` adds the
//!   partition start and exists only when the caller knows it (an image).

use std::collections::HashMap;

use crate::mftscan::{scan_mft, MftMeta, Run};

const MAX_RUNS_TEXT: usize = 64;

/// What kind of `$DATA` the record has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataKind {
    /// Data stored inside the MFT record.
    Resident,
    /// Data in clusters.
    NonResident,
    /// Non-resident, but every run is sparse (no clusters on disk).
    SparseOnly,
}

impl DataKind {
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Resident => "resident",
            Self::NonResident => "non-resident",
            Self::SparseOnly => "sparse-only",
        }
    }
}

/// Location of one record's unnamed `$DATA`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Location {
    pub kind: DataKind,
    /// Real size in bytes (resident length, or the attribute's real size).
    pub size: u64,
    /// First non-sparse cluster of the file, if any.
    pub first_lcn: Option<u64>,
    /// Number of runs, sparse ones included.
    pub run_count: u32,
    /// Total clusters over all runs, sparse ones included.
    pub clusters: u64,
    /// The run list may continue in extension records.
    pub incomplete: bool,
    /// Every run, kept only when there is more than one.
    runs: Option<Box<[Run]>>,
}

impl Location {
    /// `None` when the record has no `$DATA`.
    #[must_use]
    pub fn from_meta(meta: &MftMeta) -> Option<Self> {
        let d = meta.data.as_ref()?;
        if d.resident {
            return Some(Self {
                kind: DataKind::Resident,
                size: d.size,
                first_lcn: None,
                run_count: 0,
                clusters: 0,
                incomplete: meta.has_attribute_list,
                runs: None,
            });
        }
        let first_lcn = d.runs.iter().find_map(|r| r.lcn);
        let clusters = d
            .runs
            .iter()
            .fold(0u64, |a, r| a.saturating_add(r.clusters));
        Some(Self {
            kind: if first_lcn.is_none() {
                DataKind::SparseOnly
            } else {
                DataKind::NonResident
            },
            size: d.size,
            first_lcn,
            run_count: u32::try_from(d.runs.len()).unwrap_or(u32::MAX),
            clusters,
            incomplete: meta.has_attribute_list,
            runs: (d.runs.len() > 1).then(|| d.runs.clone().into_boxed_slice()),
        })
    }

    /// Runs as `(lcn, clusters)`; `lcn` is `None` for a sparse run.
    #[must_use]
    pub fn runs(&self) -> Vec<Run> {
        match (&self.runs, self.first_lcn) {
            (Some(r), _) => r.to_vec(),
            (None, Some(lcn)) if self.run_count == 1 => vec![Run {
                lcn: Some(lcn),
                clusters: self.clusters,
            }],
            (None, None) if self.run_count == 1 => vec![Run {
                lcn: None,
                clusters: self.clusters,
            }],
            _ => Vec::new(),
        }
    }

    /// Run list as text: `lcn+clusters` per run, `sparse+clusters` for holes,
    /// separated by `;`, cut after 64 runs.
    #[must_use]
    pub fn runs_text(&self) -> String {
        let runs = self.runs();
        let mut out = String::new();
        for (i, r) in runs.iter().take(MAX_RUNS_TEXT).enumerate() {
            if i > 0 {
                out.push(';');
            }
            match r.lcn {
                Some(l) => out.push_str(&format!("{l}+{}", r.clusters)),
                None => out.push_str(&format!("sparse+{}", r.clusters)),
            }
        }
        if runs.len() > MAX_RUNS_TEXT {
            out.push_str(&format!(";...(+{} more)", runs.len() - MAX_RUNS_TEXT));
        }
        out
    }

    /// Byte offset of the first cluster from the start of the volume.
    #[must_use]
    pub fn volume_offset(&self, cluster_size: Option<u64>) -> Option<u64> {
        self.first_lcn?.checked_mul(cluster_size?)
    }

    /// Byte offset of the first cluster from the start of the disk or image.
    #[must_use]
    pub fn disk_offset(
        &self,
        cluster_size: Option<u64>,
        partition_start: Option<u64>,
    ) -> Option<u64> {
        self.volume_offset(cluster_size)?
            .checked_add(partition_start?)
    }
}

/// Locations by (entry, sequence), plus what is needed to place the `$MFT`'s own records.
#[derive(Debug, Default)]
pub struct LocationMap {
    rows: HashMap<(u64, u16), Location>,
    /// Bytes per cluster, when the volume geometry is known.
    pub cluster_size: Option<u64>,
    /// Start of the NTFS partition in the image, when known.
    pub partition_start: Option<u64>,
    /// MFT record size used for the scan.
    pub record_size: usize,
    /// Runs of the `$MFT` itself (entry 0); `None` when absent or incomplete.
    mft_runs: Option<Vec<Run>>,
}

impl LocationMap {
    /// One pass over the whole `$MFT` as extracted.
    #[must_use]
    pub fn build(
        mft: &[u8],
        record_size: usize,
        cluster_size: Option<u64>,
        partition_start: Option<u64>,
    ) -> Self {
        let mut map = Self {
            cluster_size,
            partition_start,
            record_size,
            ..Self::default()
        };
        scan_mft(mft, record_size, |m| {
            if m.base_entry.is_some() {
                return;
            }
            if m.entry == 0 && !m.has_attribute_list {
                if let Some(d) = m.data.as_ref().filter(|d| !d.resident) {
                    map.mft_runs = Some(d.runs.clone());
                }
            }
            if let Some(loc) = Location::from_meta(&m) {
                map.rows.insert((m.entry, m.sequence), loc);
            }
        });
        map
    }

    /// The location of a record whose sequence matches the `$MFT` now.
    #[must_use]
    pub fn get(&self, entry: u64, sequence: u16) -> Option<&Location> {
        self.rows.get(&(entry, sequence))
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.rows.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    /// Byte offset, from the start of the volume, of MFT record `entry`, found by
    /// following the `$MFT`'s own runs. `None` without geometry, without the `$MFT`'s
    /// run list, or when the record lies past the mapped clusters or in a sparse run.
    #[must_use]
    pub fn mft_record_volume_offset(&self, entry: u64) -> Option<u64> {
        let cs = self.cluster_size.filter(|&c| c > 0)?;
        let runs = self.mft_runs.as_ref()?;
        let mut within = entry.checked_mul(self.record_size as u64)?;
        for r in runs {
            let len = r.clusters.checked_mul(cs)?;
            if within < len {
                return r.lcn?.checked_mul(cs)?.checked_add(within);
            }
            within -= len;
        }
        None
    }
}

/// Column names for the location fields, in the order [`LocationMap::cells`] returns them.
pub const COLUMNS: [&str; 9] = [
    "DataKind",
    "FirstLcn",
    "RunCount",
    "Clusters",
    "VolumeOffset",
    "DiskOffset",
    "Runs",
    "RunsIncomplete",
    "MftRecordVolumeOffset",
];

impl LocationMap {
    /// The location fields of one journal record as text, in [`COLUMNS`] order. Empty
    /// strings when the (entry, sequence) has no matching `$MFT` record with data.
    #[must_use]
    pub fn cells(&self, entry: u64, sequence: u16) -> [String; 9] {
        let num = |v: Option<u64>| v.map_or_else(String::new, |n| n.to_string());
        let record_offset = num(self.mft_record_volume_offset(entry));
        let Some(l) = self.get(entry, sequence) else {
            return [
                String::new(),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
                record_offset,
            ];
        };
        [
            l.kind.label().to_string(),
            num(l.first_lcn),
            l.run_count.to_string(),
            l.clusters.to_string(),
            num(l.volume_offset(self.cluster_size)),
            num(l.disk_offset(self.cluster_size, self.partition_start)),
            l.runs_text(),
            if l.incomplete { "yes" } else { "no" }.to_string(),
            record_offset,
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mftscan::DataInfo;

    const REC: usize = 1024;

    fn meta(entry: u64, seq: u16, data: Option<DataInfo>, attr_list: bool) -> MftMeta {
        MftMeta {
            entry,
            sequence: seq,
            in_use: true,
            is_dir: false,
            base_entry: None,
            security_id: None,
            has_attribute_list: attr_list,
            data,
        }
    }
    fn nonres(runs: &[(Option<u64>, u64)], size: u64) -> Option<DataInfo> {
        Some(DataInfo {
            resident: false,
            size,
            runs: runs
                .iter()
                .map(|&(lcn, clusters)| Run { lcn, clusters })
                .collect(),
        })
    }

    #[test]
    fn single_run_is_kept_inline() {
        let l = Location::from_meta(&meta(9, 1, nonres(&[(Some(100), 8)], 30000), false)).unwrap();
        assert_eq!(
            (l.kind, l.first_lcn, l.run_count, l.clusters),
            (DataKind::NonResident, Some(100), 1, 8)
        );
        assert!(l.runs.is_none());
        assert_eq!(l.runs_text(), "100+8");
        assert_eq!(
            l.runs(),
            vec![Run {
                lcn: Some(100),
                clusters: 8
            }]
        );
    }

    #[test]
    fn fragmented_file_keeps_every_run_and_sparse_is_named() {
        let l = Location::from_meta(&meta(
            9,
            1,
            nonres(&[(Some(100), 8), (None, 4), (Some(900), 2)], 1),
            false,
        ))
        .unwrap();
        assert_eq!((l.run_count, l.clusters, l.first_lcn), (3, 14, Some(100)));
        assert_eq!(l.runs_text(), "100+8;sparse+4;900+2");
    }

    #[test]
    fn leading_sparse_run_does_not_become_the_first_lcn() {
        let l = Location::from_meta(&meta(9, 1, nonres(&[(None, 4), (Some(50), 2)], 1), false))
            .unwrap();
        assert_eq!(l.first_lcn, Some(50));
        let s = Location::from_meta(&meta(9, 1, nonres(&[(None, 4)], 1), false)).unwrap();
        assert_eq!((s.kind, s.first_lcn), (DataKind::SparseOnly, None));
        assert_eq!(s.runs_text(), "sparse+4");
        assert_eq!(s.volume_offset(Some(4096)), None);
    }

    #[test]
    fn resident_and_missing_data() {
        let d = Some(DataInfo {
            resident: true,
            size: 10,
            runs: vec![],
        });
        let l = Location::from_meta(&meta(1, 1, d, false)).unwrap();
        assert_eq!(
            (l.kind, l.size, l.first_lcn, l.run_count),
            (DataKind::Resident, 10, None, 0)
        );
        assert_eq!(l.runs_text(), "");
        assert!(Location::from_meta(&meta(1, 1, None, false)).is_none());
    }

    #[test]
    fn attribute_list_marks_the_row_incomplete() {
        let l = Location::from_meta(&meta(1, 1, nonres(&[(Some(5), 1)], 1), true)).unwrap();
        assert!(l.incomplete);
    }

    #[test]
    fn offsets_need_geometry_and_partition_start() {
        let l = Location::from_meta(&meta(1, 1, nonres(&[(Some(100), 8)], 1), false)).unwrap();
        assert_eq!(l.volume_offset(Some(4096)), Some(409_600));
        assert_eq!(l.volume_offset(None), None);
        assert_eq!(l.disk_offset(Some(4096), Some(1_048_576)), Some(1_458_176));
        assert_eq!(l.disk_offset(Some(4096), None), None);
        let big =
            Location::from_meta(&meta(1, 1, nonres(&[(Some(u64::MAX / 2), 1)], 1), false)).unwrap();
        assert_eq!(
            big.volume_offset(Some(4096)),
            None,
            "overflow must not wrap"
        );
    }

    #[test]
    fn long_run_lists_are_cut_in_text_only() {
        let runs: Vec<(Option<u64>, u64)> = (0..70).map(|i| (Some(i * 10), 1)).collect();
        let l = Location::from_meta(&meta(1, 1, nonres(&runs, 1), false)).unwrap();
        assert_eq!(l.runs().len(), 70);
        assert!(l.runs_text().ends_with(";...(+6 more)"));
    }

    // ---- a tiny $MFT built from raw records, to test build() end to end ----

    fn record(seq: u16, flags: u16, base: u64, attrs: &[Vec<u8>]) -> Vec<u8> {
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
    fn data_attr(runlist: &[u8], real: u64) -> Vec<u8> {
        let total = (0x40 + runlist.len() + 7) & !7;
        let mut a = vec![0u8; total];
        a[0..4].copy_from_slice(&0x80u32.to_le_bytes());
        a[4..8].copy_from_slice(&(total as u32).to_le_bytes());
        a[8] = 1;
        a[0x20..0x22].copy_from_slice(&0x40u16.to_le_bytes());
        a[0x30..0x38].copy_from_slice(&real.to_le_bytes());
        a[0x40..0x40 + runlist.len()].copy_from_slice(runlist);
        a
    }

    #[test]
    fn build_matches_on_sequence_and_places_mft_records() {
        // entry 0 ($MFT): 2 clusters at LCN 4 (4 clusters of 512 B = 2048 B = 2 records).
        // entry 1: 3 clusters at LCN 20, sequence 7.
        let mut mft = record(1, 1, 0, &[data_attr(&[0x11, 0x04, 0x04, 0x00], 2048)]);
        mft.extend(record(
            7,
            1,
            0,
            &[data_attr(&[0x11, 0x03, 0x14, 0x00], 1536)],
        ));
        let map = LocationMap::build(&mft, REC, Some(512), Some(1_048_576));
        assert_eq!(map.len(), 2);
        let l = map.get(1, 7).unwrap();
        assert_eq!(l.first_lcn, Some(20));
        assert_eq!(
            l.disk_offset(map.cluster_size, map.partition_start),
            Some(1_048_576 + 20 * 512)
        );
        assert!(
            map.get(1, 6).is_none(),
            "a reused slot must not match an old sequence"
        );
        assert_eq!(map.mft_record_volume_offset(0), Some(4 * 512));
        assert_eq!(map.mft_record_volume_offset(1), Some(4 * 512 + 1024));
        assert_eq!(
            map.mft_record_volume_offset(4),
            None,
            "past the mapped clusters"
        );
    }

    #[test]
    fn cells_line_up_with_columns_and_blank_when_unmatched() {
        let mut mft = record(1, 1, 0, &[data_attr(&[0x11, 0x04, 0x04, 0x00], 2048)]);
        mft.extend(record(
            7,
            1,
            0,
            &[data_attr(&[0x11, 0x03, 0x14, 0x00], 1536)],
        ));
        let map = LocationMap::build(&mft, REC, Some(512), Some(1000));
        let c = map.cells(1, 7);
        assert_eq!(c.len(), COLUMNS.len());
        assert_eq!(c[0], "non-resident");
        assert_eq!(c[1], "20");
        assert_eq!(c[4], "10240");
        assert_eq!(c[5], "11240");
        assert_eq!(c[6], "20+3");
        assert_eq!(c[7], "no");
        assert_eq!(c[8], "3072");
        let miss = map.cells(1, 99);
        assert!(miss[..8].iter().all(String::is_empty));
        assert_eq!(
            miss[8], "3072",
            "the MFT record position does not depend on the sequence"
        );
    }

    #[test]
    fn no_geometry_gives_lcn_but_no_offsets() {
        let mft = record(1, 1, 0, &[data_attr(&[0x11, 0x04, 0x04, 0x00], 2048)]);
        let map = LocationMap::build(&mft, REC, None, None);
        assert_eq!(map.get(0, 1).unwrap().first_lcn, Some(4));
        assert_eq!(map.mft_record_volume_offset(0), None);
    }

    #[test]
    fn nonsense_never_panics() {
        let _ = LocationMap::build(&[0xFFu8; 4096], REC, Some(4096), None);
        let _ = LocationMap::build(&[], REC, Some(4096), None);
        let _ = LocationMap::build(&[0u8; 2048], 0, Some(0), Some(0));
        let m = LocationMap::default();
        assert_eq!(m.mft_record_volume_offset(0), None);
    }
}
