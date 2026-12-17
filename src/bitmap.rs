// Copyright 2026 Midg.Inc Forensics. Licensed under the Apache License, Version 2.0.
//! NTFS volume geometry and the `$Bitmap` cluster allocation map.
//!
//! `$Bitmap` holds one bit per cluster (bit 0 of byte 0 is cluster 0); a set bit
//! means the cluster is allocated. Used to restrict carving to free space and
//! to tell whether a deleted file's old clusters have since been reused.

/// Geometry read from the NTFS boot sector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VolumeGeometry {
    pub bytes_per_sector: u32,
    pub sectors_per_cluster: u32,
    pub total_sectors: u64,
    pub mft_record_size: u32,
}

impl VolumeGeometry {
    /// Parse an NTFS boot sector (at least 512 bytes).
    ///
    /// Returns `None` for anything that is not a sane NTFS boot sector. Cluster
    /// sizes encoded with the "negative exponent" form of the sectors-per-cluster
    /// byte (values above 0x80) are not supported and also give `None`.
    #[must_use]
    pub fn parse(boot: &[u8]) -> Option<Self> {
        if boot.len() < 512 || &boot[3..11] != b"NTFS    " {
            return None;
        }
        let bytes_per_sector = u32::from(u16::from_le_bytes([boot[0x0B], boot[0x0C]]));
        if !(256..=4096).contains(&bytes_per_sector) || !bytes_per_sector.is_power_of_two() {
            return None;
        }
        let spc = u32::from(boot[0x0D]);
        if spc == 0 || spc > 0x80 || !spc.is_power_of_two() {
            return None;
        }
        let mut raw = [0u8; 8];
        raw.copy_from_slice(&boot[0x28..0x30]);
        let total_sectors = u64::from_le_bytes(raw);
        if total_sectors == 0 {
            return None;
        }
        let cluster_size = bytes_per_sector * spc;
        let c = boot[0x40] as i8;
        let mft_record_size = if c > 0 {
            u32::from(c.unsigned_abs()).checked_mul(cluster_size)?
        } else if (-31..0).contains(&c) {
            1u32 << u32::from(c.unsigned_abs())
        } else {
            return None;
        };
        if !(256..=65536).contains(&mft_record_size) || !mft_record_size.is_power_of_two() {
            return None;
        }
        Some(Self {
            bytes_per_sector,
            sectors_per_cluster: spc,
            total_sectors,
            mft_record_size,
        })
    }

    /// Bytes per cluster.
    #[must_use]
    pub fn cluster_size(&self) -> u64 {
        u64::from(self.bytes_per_sector) * u64::from(self.sectors_per_cluster)
    }

    /// Number of whole clusters on the volume.
    #[must_use]
    pub fn total_clusters(&self) -> u64 {
        self.total_sectors / u64::from(self.sectors_per_cluster)
    }

    /// Volume size in bytes.
    #[must_use]
    pub fn volume_bytes(&self) -> u64 {
        self.total_sectors * u64::from(self.bytes_per_sector)
    }
}

/// Allocation status of a run of clusters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RangeStatus {
    AllFree,
    AllAllocated,
    Mixed,
    /// Empty range or part of it lies outside the bitmap.
    Unknown,
}

/// The cluster allocation bitmap.
#[derive(Debug, Clone)]
pub struct ClusterBitmap {
    bits: Vec<u8>,
    /// Clusters actually covered: the volume's cluster count, limited by the
    /// bitmap's length.
    covered: u64,
    /// True when the bitmap was shorter than the volume needs.
    pub truncated: bool,
}

impl ClusterBitmap {
    /// Build from the raw `$Bitmap` stream and the volume's cluster count.
    #[must_use]
    pub fn new(bits: Vec<u8>, total_clusters: u64) -> Self {
        let capacity = (bits.len() as u64).saturating_mul(8);
        Self {
            covered: total_clusters.min(capacity),
            truncated: capacity < total_clusters,
            bits,
        }
    }

    /// Number of clusters the bitmap describes.
    #[must_use]
    pub fn covered_clusters(&self) -> u64 {
        self.covered
    }

    /// `Some(true)` when allocated, `None` outside the bitmap.
    #[must_use]
    pub fn is_allocated(&self, lcn: u64) -> Option<bool> {
        if lcn >= self.covered {
            return None;
        }
        let byte = *self.bits.get(usize::try_from(lcn / 8).ok()?)?;
        Some(byte & (1 << (lcn % 8)) != 0)
    }

    /// Free runs as `(first_lcn, cluster_count)`, ascending and non-adjacent.
    #[must_use]
    pub fn free_ranges(&self) -> Vec<(u64, u64)> {
        let mut out: Vec<(u64, u64)> = Vec::new();
        let mut run_start: Option<u64> = None;
        let mut lcn = 0u64;
        while lcn < self.covered {
            let byte = self.bits[(lcn / 8) as usize];
            let in_byte = (8 - lcn % 8).min(self.covered - lcn);
            if in_byte == 8 && (byte == 0xFF || byte == 0x00) {
                if byte == 0x00 {
                    run_start.get_or_insert(lcn);
                } else if let Some(s) = run_start.take() {
                    out.push((s, lcn - s));
                }
                lcn += 8;
                continue;
            }
            for i in 0..in_byte {
                let allocated = byte & (1 << ((lcn + i) % 8)) != 0;
                if allocated {
                    if let Some(s) = run_start.take() {
                        out.push((s, lcn + i - s));
                    }
                } else {
                    run_start.get_or_insert(lcn + i);
                }
            }
            lcn += in_byte;
        }
        if let Some(s) = run_start {
            out.push((s, self.covered - s));
        }
        out
    }

    /// Total free clusters.
    #[must_use]
    pub fn free_clusters(&self) -> u64 {
        self.free_ranges().iter().map(|&(_, n)| n).sum()
    }

    /// Total allocated clusters (within the covered range).
    #[must_use]
    pub fn allocated_clusters(&self) -> u64 {
        self.covered - self.free_clusters()
    }

    /// Status of `count` clusters starting at `start`.
    #[must_use]
    pub fn range_status(&self, start: u64, count: u64) -> RangeStatus {
        let Some(end) = start.checked_add(count) else {
            return RangeStatus::Unknown;
        };
        if count == 0 || end > self.covered {
            return RangeStatus::Unknown;
        }
        let (mut free, mut used) = (false, false);
        for lcn in start..end {
            if self.is_allocated(lcn) == Some(true) {
                used = true;
            } else {
                free = true;
            }
            if free && used {
                return RangeStatus::Mixed;
            }
        }
        if used {
            RangeStatus::AllAllocated
        } else {
            RangeStatus::AllFree
        }
    }

    /// Free space as byte ranges `(offset, length)` relative to the volume start,
    /// clipped to the volume size.
    #[must_use]
    pub fn free_byte_ranges(&self, geometry: &VolumeGeometry) -> Vec<(u64, u64)> {
        let cs = geometry.cluster_size();
        let limit = geometry.volume_bytes();
        self.free_ranges()
            .into_iter()
            .filter_map(|(lcn, n)| {
                let start = lcn.checked_mul(cs)?;
                if start >= limit {
                    return None;
                }
                let len = n.checked_mul(cs)?.min(limit - start);
                (len > 0).then_some((start, len))
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn boot(bps: u16, spc: u8, total: u64, c_per_rec: i8) -> Vec<u8> {
        let mut b = vec![0u8; 512];
        b[3..11].copy_from_slice(b"NTFS    ");
        b[0x0B..0x0D].copy_from_slice(&bps.to_le_bytes());
        b[0x0D] = spc;
        b[0x28..0x30].copy_from_slice(&total.to_le_bytes());
        b[0x40] = c_per_rec as u8;
        b
    }

    #[test]
    fn geometry_typical_4k_clusters() {
        let g = VolumeGeometry::parse(&boot(512, 8, 1_000_000, -10)).unwrap();
        assert_eq!(g.cluster_size(), 4096);
        assert_eq!(g.mft_record_size, 1024);
        assert_eq!(g.total_clusters(), 125_000);
        assert_eq!(g.volume_bytes(), 512_000_000);
    }

    #[test]
    fn geometry_4kn_sectors_and_positive_record_size() {
        let g = VolumeGeometry::parse(&boot(4096, 1, 1000, 1)).unwrap();
        assert_eq!(g.cluster_size(), 4096);
        assert_eq!(g.mft_record_size, 4096);
    }

    #[test]
    fn geometry_rejects_bad_boot_sectors() {
        assert!(VolumeGeometry::parse(&[0u8; 100]).is_none());
        let mut b = boot(512, 8, 100, -10);
        b[3] = b'X';
        assert!(VolumeGeometry::parse(&b).is_none());
        assert!(VolumeGeometry::parse(&boot(500, 8, 100, -10)).is_none()); // not a power of two
        assert!(VolumeGeometry::parse(&boot(512, 0, 100, -10)).is_none());
        assert!(VolumeGeometry::parse(&boot(512, 3, 100, -10)).is_none());
        assert!(VolumeGeometry::parse(&boot(512, 0xF4, 100, -10)).is_none()); // exponent form
        assert!(VolumeGeometry::parse(&boot(512, 8, 0, -10)).is_none());
        assert!(VolumeGeometry::parse(&boot(512, 8, 100, 0)).is_none());
        assert!(VolumeGeometry::parse(&boot(512, 8, 100, -3)).is_none()); // 8-byte records
    }

    #[test]
    fn allocation_bits_are_lsb_first() {
        let bm = ClusterBitmap::new(vec![0b0000_0101], 8);
        assert_eq!(bm.is_allocated(0), Some(true));
        assert_eq!(bm.is_allocated(1), Some(false));
        assert_eq!(bm.is_allocated(2), Some(true));
        assert_eq!(bm.is_allocated(7), Some(false));
        assert_eq!(bm.is_allocated(8), None);
    }

    #[test]
    fn free_ranges_basic_and_merging_across_bytes() {
        // clusters: 0 used | 1..=7 free | 8..=15 free | 16 used | 17..=23 free
        let bm = ClusterBitmap::new(vec![0b0000_0001, 0x00, 0b0000_0001], 24);
        assert_eq!(bm.free_ranges(), vec![(1, 15), (17, 7)]);
        assert_eq!(bm.free_clusters(), 22);
        assert_eq!(bm.allocated_clusters(), 2);
    }

    #[test]
    fn free_ranges_all_free_all_used_and_partial_last_byte() {
        assert_eq!(
            ClusterBitmap::new(vec![0; 4], 32).free_ranges(),
            vec![(0, 32)]
        );
        assert!(ClusterBitmap::new(vec![0xFF; 4], 32)
            .free_ranges()
            .is_empty());
        // 10 clusters in two bytes: bits beyond cluster 9 must not count.
        let bm = ClusterBitmap::new(vec![0xFF, 0b0000_0000], 10);
        assert_eq!(bm.free_ranges(), vec![(8, 2)]);
        let bm = ClusterBitmap::new(vec![0b1111_1100], 5);
        assert_eq!(bm.free_ranges(), vec![(0, 2)]);
    }

    #[test]
    fn free_ranges_matches_bit_by_bit_reference() {
        let mut seed = 0x1234_5678u32;
        let mut bits = Vec::new();
        for _ in 0..64 {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            // bias towards long runs so the byte fast paths are exercised
            bits.push(match seed >> 29 {
                0 | 1 => 0x00,
                2 | 3 => 0xFF,
                _ => (seed >> 8) as u8,
            });
        }
        for total in [1u64, 7, 8, 9, 63, 64, 200, 511, 512] {
            let bm = ClusterBitmap::new(bits.clone(), total);
            let mut expected: Vec<(u64, u64)> = Vec::new();
            for lcn in 0..bm.covered_clusters() {
                if bm.is_allocated(lcn) == Some(false) {
                    match expected.last_mut() {
                        Some((s, n)) if *s + *n == lcn => *n += 1,
                        _ => expected.push((lcn, 1)),
                    }
                }
            }
            assert_eq!(bm.free_ranges(), expected, "total={total}");
        }
    }

    #[test]
    fn short_bitmap_is_flagged_and_limits_coverage() {
        let bm = ClusterBitmap::new(vec![0x00], 100);
        assert!(bm.truncated);
        assert_eq!(bm.covered_clusters(), 8);
        assert_eq!(bm.free_ranges(), vec![(0, 8)]);
        assert!(!ClusterBitmap::new(vec![0x00; 13], 100).truncated);
    }

    #[test]
    fn range_status_cases() {
        let bm = ClusterBitmap::new(vec![0b0000_1111, 0x00], 16);
        assert_eq!(bm.range_status(0, 4), RangeStatus::AllAllocated);
        assert_eq!(bm.range_status(4, 12), RangeStatus::AllFree);
        assert_eq!(bm.range_status(2, 4), RangeStatus::Mixed);
        assert_eq!(bm.range_status(10, 7), RangeStatus::Unknown);
        assert_eq!(bm.range_status(0, 0), RangeStatus::Unknown);
        assert_eq!(bm.range_status(u64::MAX, 2), RangeStatus::Unknown);
    }

    #[test]
    fn free_byte_ranges_scale_and_clip() {
        let g = VolumeGeometry::parse(&boot(512, 8, 80, -10)).unwrap(); // 10 clusters, 40960 bytes
        let bm = ClusterBitmap::new(vec![0b0000_0011, 0b0000_0000], 10);
        assert_eq!(bm.free_byte_ranges(&g), vec![(2 * 4096, 8 * 4096)]);
        // Bitmap claims more clusters than the geometry: ranges are clipped.
        let big = ClusterBitmap::new(vec![0x00; 4], 32);
        assert_eq!(big.free_byte_ranges(&g), vec![(0, 40_960)]);
    }
}
