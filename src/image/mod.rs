// Modified by Midg.Inc Forensics (ntfs-mode), 2026. Originally part of
// usnjrnl-forensic, Copyright 2024 Security Ronin, licensed under the Apache
// License 2.0. See NOTICE for the list of changes.
//! Disk image format detection and NTFS artifact extraction.
//!
//! Supported containers (detected by magic bytes, never by file extension):
//!
//! | Container | Produced by | Handling |
//! |-----------|-------------|----------|
//! | EWF v1 `E01`/`S01` | EnCase 1–7, FTK Imager, linen, SMART | opened via the `ewf` crate |
//! | EWF v2 `Ex01` | EnCase 7+ | not tested: opened via the `ewf` crate if it supports Ex01, otherwise a clear error |
//! | EWF logical `L01`/`Lx01` | EnCase logical evidence | rejected with an explanation (no disk, no `$MFT`/`$UsnJrnl`) |
//! | Raw / dd (single file) | dd, FTK Imager, etc. | opened directly |
//! | Raw split `.001`, `.002`, … | dd split, FTK Imager | segments are stitched together |
//!
//! Partition discovery handles a bare NTFS volume, MBR (primary **and**
//! extended/logical partitions) and GPT (512-byte and 4096-byte sectors).
//! Partitions are reported in table order.
//!
//! Extraction ([`extract_artifacts`]) no longer assumes the *first* NTFS
//! partition is the right one: on disks with a small NTFS "System Reserved" or
//! Recovery partition in front of the system volume, the first NTFS partition
//! has no `$UsnJrnl`. With [`PartitionSelect::Auto`] every NTFS partition is
//! tried in table order and the first one whose artifacts can be extracted
//! (including `$UsnJrnl:$J`) wins; the partitions that were skipped, and why,
//! are reported back to the caller.

pub mod unallocated;

use anyhow::{bail, Result};
use std::collections::HashSet;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

#[allow(unused_imports)]
use log::info;

/// Object-safe alias for "something we can read and seek", so EWF readers, raw
/// files and split-raw readers all flow through the same extraction core.
pub trait ReadSeek: Read + Seek {}
impl<T: Read + Seek> ReadSeek for T {}

/// Detected disk image container.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum ImageFormat {
    /// EWF v1 physical image: `.E01` / `.S01` (EnCase 1–7, FTK Imager, SMART).
    Ewf,
    /// EWF v1 logical evidence file: `.L01` (EnCase 5–7).
    EwfLogical,
    /// EWF v2 physical image: `.Ex01` (EnCase 7+).
    Ewf2,
    /// EWF v2 logical evidence file: `.Lx01` (EnCase 7+).
    Ewf2Logical,
    /// Raw disk image (dd), possibly split into `.001`, `.002`, … segments.
    Raw,
}

/// EWF v1 signature (`E01`, `S01`): "EVF\x09\x0d\x0a\xff\x00"
const EWF_SIGNATURE: [u8; 8] = [0x45, 0x56, 0x46, 0x09, 0x0d, 0x0a, 0xff, 0x00];

/// EWF v1 logical evidence signature (`L01`): "LVF\x09\x0d\x0a\xff\x00"
const EWF_LOGICAL_SIGNATURE: [u8; 8] = [0x4c, 0x56, 0x46, 0x09, 0x0d, 0x0a, 0xff, 0x00];

/// EWF v2 physical signature (`Ex01`): "EVF2\x0d\x0a\x81\x00"
const EWF2_SIGNATURE: [u8; 8] = [0x45, 0x56, 0x46, 0x32, 0x0d, 0x0a, 0x81, 0x00];

/// EWF v2 logical signature (`Lx01`): "LEF2\x0d\x0a\x81\x00"
const EWF2_LOGICAL_SIGNATURE: [u8; 8] = [0x4c, 0x45, 0x46, 0x32, 0x0d, 0x0a, 0x81, 0x00];

/// MBR boot signature at offset 510-511.
const MBR_SIGNATURE: [u8; 2] = [0x55, 0xAA];

/// NTFS OEM ID at VBR offset 3.
const NTFS_OEM_ID: &[u8; 8] = b"NTFS    ";

/// MBR partition type for NTFS / HPFS / exFAT.
const PARTITION_TYPE_NTFS: u8 = 0x07;

/// MBR partition type for GPT protective MBR.
const PARTITION_TYPE_GPT: u8 = 0xEE;

/// MBR partition types that describe an extended partition (CHS, LBA, Linux).
const MBR_EXTENDED_TYPES: [u8; 3] = [0x05, 0x0F, 0x85];

/// Upper bound on EBRs followed per extended partition (loop guard).
const MAX_EBR_CHAIN: usize = 128;

/// GPT header signature.
const GPT_SIGNATURE: &[u8; 8] = b"EFI PART";

/// Microsoft Basic Data partition type GUID (mixed-endian bytes).
const GUID_BASIC_DATA: [u8; 16] = [
    0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44, 0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99, 0xC7,
];

/// Sector size in bytes (MBR math, and the default GPT sector size).
const SECTOR_SIZE: u64 = 512;

/// GPT sector sizes probed, in order (512-byte and 4Kn disks).
const GPT_SECTOR_SIZES: [u64; 2] = [512, 4096];

/// A discovered partition on disk.
#[derive(Debug, Clone, PartialEq)]
pub struct PartitionEntry {
    /// Partition type byte (MBR) or 0x07 for NTFS-detected GPT partitions.
    pub partition_type: u8,
    /// Byte offset of partition start on disk.
    pub offset: u64,
    /// Size of partition in bytes.
    pub size: u64,
}

/// Where a partition was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PartitionScheme {
    /// No partition table: the image is a bare NTFS volume.
    Bare,
    /// A primary MBR partition.
    Mbr,
    /// A logical partition inside an MBR extended partition.
    MbrLogical,
    /// A GPT partition.
    Gpt,
}

/// One partition-table slot, with NTFS detection applied.
#[derive(Debug, Clone, PartialEq)]
pub struct PartitionInfo {
    /// 0-based position in table order (primary entries, with logicals
    /// expanded in place of their extended container).
    pub slot: usize,
    /// Partition table the entry came from.
    pub scheme: PartitionScheme,
    /// Offset, size and raw type of the entry.
    pub entry: PartitionEntry,
    /// `true` if the volume boot record carries the NTFS OEM ID.
    pub is_ntfs: bool,
    /// 0-based index among NTFS partitions only — the value `--partition`
    /// and [`PartitionSelect::Index`] take. `None` for non-NTFS slots.
    pub ntfs_index: Option<usize>,
}

/// Which NTFS partition to extract artifacts from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PartitionSelect {
    /// Try every NTFS partition in table order; use the first one whose
    /// artifacts (including `$UsnJrnl:$J`) can be extracted.
    Auto,
    /// Use exactly the n-th NTFS partition (0-based). No fallback.
    Index(usize),
}

impl PartitionSelect {
    /// Map an optional CLI value onto a selection (`None` → [`Auto`](Self::Auto)).
    pub fn from_option(index: Option<usize>) -> Self {
        index.map_or(PartitionSelect::Auto, PartitionSelect::Index)
    }
}

/// An NTFS partition that [`PartitionSelect::Auto`] tried and skipped.
#[derive(Debug, Clone, PartialEq)]
pub struct SkippedPartition {
    /// 0-based NTFS partition index.
    pub index: usize,
    /// Byte offset of the partition.
    pub offset: u64,
    /// Why extraction from it failed.
    pub reason: String,
}

/// Paths to extracted NTFS artifacts, and which partition they came from.
#[derive(Debug)]
pub struct ExtractedArtifacts {
    pub mft: PathBuf,
    pub usnjrnl: PathBuf,
    pub logfile: PathBuf,
    pub mftmirr: PathBuf,
    /// The NTFS partition the artifacts were extracted from.
    pub partition: PartitionEntry,
    /// 0-based NTFS partition index of [`partition`](Self::partition).
    pub partition_index: usize,
    /// Number of NTFS partitions found in the image.
    pub ntfs_partition_count: usize,
    /// NTFS partitions tried before this one and why they were skipped.
    pub skipped: Vec<SkippedPartition>,
    /// Extracted `$Secure:$SDS`, when it could be read.
    pub sds: Option<PathBuf>,
    /// Extracted `$Bitmap`, when it could be read.
    pub bitmap: Option<PathBuf>,
    /// Volume geometry from the boot sector, when it parsed.
    pub geometry: Option<crate::bitmap::VolumeGeometry>,
    /// Why optional artifacts are missing (never fatal).
    pub notes: Vec<String>,
}

// ─── Container detection ─────────────────────────────────────────────────────

impl ImageFormat {
    /// Classify an image by its first eight bytes.
    pub fn from_magic(magic: &[u8; 8]) -> Self {
        if *magic == EWF_SIGNATURE {
            ImageFormat::Ewf
        } else if *magic == EWF_LOGICAL_SIGNATURE {
            ImageFormat::EwfLogical
        } else if *magic == EWF2_SIGNATURE {
            ImageFormat::Ewf2
        } else if *magic == EWF2_LOGICAL_SIGNATURE {
            ImageFormat::Ewf2Logical
        } else {
            ImageFormat::Raw
        }
    }

    /// Detect the disk image format by reading magic bytes from the file.
    ///
    /// Files shorter than eight bytes are classified as [`ImageFormat::Raw`];
    /// they fail later with a partition error rather than a read error.
    pub fn detect(path: &Path) -> Result<Self> {
        let mut file = File::open(path)?;
        let mut buf = [0u8; 8];
        let mut filled = 0;
        while filled < buf.len() {
            let n = file.read(&mut buf[filled..])?;
            if n == 0 {
                break;
            }
            filled += n;
        }
        Ok(Self::from_magic(&buf))
    }

    /// Human-readable container name for messages.
    pub fn description(&self) -> &'static str {
        match self {
            ImageFormat::Ewf => "EWF v1 (E01/S01)",
            ImageFormat::EwfLogical => "EWF v1 logical evidence (L01)",
            ImageFormat::Ewf2 => "EWF v2 (Ex01)",
            ImageFormat::Ewf2Logical => "EWF v2 logical evidence (Lx01)",
            ImageFormat::Raw => "raw (dd)",
        }
    }
}

// ─── Opening images ──────────────────────────────────────────────────────────

/// Open any supported image as a seekable byte stream of the *disk*.
///
/// Detects the container, then returns an EWF reader or a raw reader (single
/// file or stitched `.001`/`.002`… segments). Logical evidence containers are
/// rejected because they hold files, not a disk.
pub fn open_image(image_path: &Path) -> Result<Box<dyn ReadSeek>> {
    let format = ImageFormat::detect(image_path)
        .map_err(|e| anyhow::anyhow!("Failed to read image {}: {e}", image_path.display()))?;
    info!("Detected image format: {}", format.description());

    match format {
        ImageFormat::Ewf | ImageFormat::Ewf2 => open_ewf(image_path, format),
        ImageFormat::EwfLogical | ImageFormat::Ewf2Logical => bail!(
            "{} is a {} container. Logical evidence files hold individual files, \
             not a disk, so there is no NTFS volume ($MFT/$UsnJrnl) to parse. \
             Re-acquire the evidence as a physical or volume image (E01 or raw).",
            image_path.display(),
            format.description()
        ),
        ImageFormat::Raw => open_raw(image_path),
    }
}

#[cfg(feature = "image")]
fn open_ewf(path: &Path, format: ImageFormat) -> Result<Box<dyn ReadSeek>> {
    match ewf::EwfReader::open(path) {
        Ok(reader) => Ok(Box::new(reader)),
        Err(e) if format == ImageFormat::Ewf2 => bail!(
            "Failed to open EWF v2 (Ex01) image: {e}. If this build's `ewf` crate \
             does not support Ex01, convert the image to E01 or raw (for example \
             with FTK Imager or ewfexport) and retry."
        ),
        Err(e) => bail!("Failed to open EWF image: {e}"),
    }
}

#[cfg(not(feature = "image"))]
fn open_ewf(_path: &Path, _format: ImageFormat) -> Result<Box<dyn ReadSeek>> {
    bail!(
        "EWF image support requires the 'image' feature.\n\
         Rebuild with: cargo build --release --features image"
    )
}

fn open_raw(path: &Path) -> Result<Box<dyn ReadSeek>> {
    let segments = discover_raw_segments(path);
    if segments.len() > 1 {
        info!("Raw image split into {} segments", segments.len());
        Ok(Box::new(SegmentedReader::open(&segments)?))
    } else {
        Ok(Box::new(File::open(path)?))
    }
}

/// Find the segments of a split raw image.
///
/// If `path` ends in a numeric extension of three or more digits that is
/// exactly `1` (for example `disk.001`), the following segments (`disk.002`,
/// `disk.003`, …, same width) are collected while they exist. Any other path
/// returns just itself.
pub fn discover_raw_segments(path: &Path) -> Vec<PathBuf> {
    let mut segments = vec![path.to_path_buf()];
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return segments;
    };
    if ext.len() < 3 || !ext.bytes().all(|b| b.is_ascii_digit()) {
        return segments;
    }
    let Ok(first) = ext.parse::<u64>() else {
        return segments;
    };
    if first != 1 {
        return segments;
    }
    let width = ext.len();
    let mut n = first;
    loop {
        n += 1;
        let next = path.with_extension(format!("{n:0width$}"));
        if next.is_file() {
            segments.push(next);
        } else {
            break;
        }
    }
    segments
}

struct Segment {
    file: File,
    start: u64,
    len: u64,
}

/// A `Read + Seek` view over several files laid end to end (split raw images).
pub struct SegmentedReader {
    segments: Vec<Segment>,
    total: u64,
    pos: u64,
}

impl SegmentedReader {
    /// Open the given segment files, in order.
    pub fn open(paths: &[PathBuf]) -> Result<Self> {
        if paths.is_empty() {
            bail!("No image segments given");
        }
        let mut segments = Vec::with_capacity(paths.len());
        let mut total = 0u64;
        for p in paths {
            let file = File::open(p)
                .map_err(|e| anyhow::anyhow!("Failed to open segment {}: {e}", p.display()))?;
            let len = file.metadata()?.len();
            segments.push(Segment {
                file,
                start: total,
                len,
            });
            total += len;
        }
        Ok(Self {
            segments,
            total,
            pos: 0,
        })
    }

    /// Total size of all segments in bytes.
    pub fn len(&self) -> u64 {
        self.total
    }

    /// `true` if every segment is empty.
    pub fn is_empty(&self) -> bool {
        self.total == 0
    }
}

impl Read for SegmentedReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.total || buf.is_empty() {
            return Ok(0);
        }
        // First segment whose end lies beyond the current position.
        let idx = self
            .segments
            .partition_point(|s| s.start + s.len <= self.pos);
        let seg = &mut self.segments[idx];
        let off = self.pos - seg.start;
        let max = (seg.len - off).min(buf.len() as u64) as usize;
        seg.file.seek(SeekFrom::Start(off))?;
        let n = seg.file.read(&mut buf[..max])?;
        self.pos += n as u64;
        Ok(n)
    }
}

impl Seek for SegmentedReader {
    fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
        let target: i128 = match from {
            SeekFrom::Start(n) => n as i128,
            SeekFrom::End(d) => self.total as i128 + d as i128,
            SeekFrom::Current(d) => self.pos as i128 + d as i128,
        };
        if target < 0 || target > u64::MAX as i128 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid seek to a negative or overflowing position",
            ));
        }
        self.pos = target as u64;
        Ok(self.pos)
    }
}

// ─── Partition tables ────────────────────────────────────────────────────────

/// Decode MBR table entry `i` (0–3) of a 512-byte sector as
/// `(type, start_lba, size_sectors)`.
fn mbr_entry(sector: &[u8; 512], i: usize) -> (u8, u32, u32) {
    let base = 446 + i * 16;
    let ptype = sector[base + 4];
    let start_lba = u32::from_le_bytes([
        sector[base + 8],
        sector[base + 9],
        sector[base + 10],
        sector[base + 11],
    ]);
    let size_sectors = u32::from_le_bytes([
        sector[base + 12],
        sector[base + 13],
        sector[base + 14],
        sector[base + 15],
    ]);
    (ptype, start_lba, size_sectors)
}

/// Parse MBR partition table entries from the first 512 bytes.
///
/// Returns the four primary slots as written (extended containers included);
/// use [`list_partitions`] to also expand logical partitions.
pub fn parse_mbr_partitions<R: Read + Seek>(reader: &mut R) -> Result<Vec<PartitionEntry>> {
    reader.seek(SeekFrom::Start(0))?;
    let mut mbr = [0u8; 512];
    reader.read_exact(&mut mbr)?;

    if mbr[510] != MBR_SIGNATURE[0] || mbr[511] != MBR_SIGNATURE[1] {
        bail!("Invalid MBR signature");
    }

    let mut partitions = Vec::new();

    for i in 0..4 {
        let (ptype, start_lba, size_sectors) = mbr_entry(&mbr, i);
        if ptype == 0 {
            continue;
        }

        partitions.push(PartitionEntry {
            partition_type: ptype,
            offset: start_lba as u64 * SECTOR_SIZE,
            size: size_sectors as u64 * SECTOR_SIZE,
        });
    }

    Ok(partitions)
}

/// Walk the EBR chain of an extended partition starting at byte `ext_start`
/// and return its logical partitions.
fn parse_extended_chain<R: Read + Seek>(reader: &mut R, ext_start: u64) -> Vec<PartitionEntry> {
    let mut logicals = Vec::new();
    let mut visited = HashSet::new();
    let mut ebr_off = ext_start;

    for _ in 0..MAX_EBR_CHAIN {
        if !visited.insert(ebr_off) {
            break; // loop in the chain
        }
        let mut ebr = [0u8; 512];
        if reader.seek(SeekFrom::Start(ebr_off)).is_err() || reader.read_exact(&mut ebr).is_err() {
            break;
        }
        if ebr[510] != MBR_SIGNATURE[0] || ebr[511] != MBR_SIGNATURE[1] {
            break;
        }

        // Entry 0: the logical partition, relative to this EBR.
        let (ptype0, start0, size0) = mbr_entry(&ebr, 0);
        if ptype0 != 0 && !MBR_EXTENDED_TYPES.contains(&ptype0) {
            logicals.push(PartitionEntry {
                partition_type: ptype0,
                offset: ebr_off + start0 as u64 * SECTOR_SIZE,
                size: size0 as u64 * SECTOR_SIZE,
            });
        }

        // Entry 1: link to the next EBR, relative to the extended partition.
        let (ptype1, start1, _) = mbr_entry(&ebr, 1);
        if MBR_EXTENDED_TYPES.contains(&ptype1) && start1 != 0 {
            ebr_off = ext_start + start1 as u64 * SECTOR_SIZE;
        } else {
            break;
        }
    }

    logicals
}

/// Find which supported GPT sector size (if any) has a GPT header at LBA 1.
fn detect_gpt_sector_size<R: Read + Seek>(reader: &mut R) -> Option<u64> {
    for &sector in &GPT_SECTOR_SIZES {
        let mut sig = [0u8; 8];
        if reader.seek(SeekFrom::Start(sector)).is_ok()
            && reader.read_exact(&mut sig).is_ok()
            && &sig == GPT_SIGNATURE
        {
            return Some(sector);
        }
    }
    None
}

/// Parse GPT partition table entries (512-byte or 4096-byte sectors).
pub fn parse_gpt_partitions<R: Read + Seek>(reader: &mut R) -> Result<Vec<PartitionEntry>> {
    let Some(sector) = detect_gpt_sector_size(reader) else {
        bail!("Invalid GPT signature");
    };
    parse_gpt_partitions_with_sector(reader, sector)
}

fn parse_gpt_partitions_with_sector<R: Read + Seek>(
    reader: &mut R,
    sector: u64,
) -> Result<Vec<PartitionEntry>> {
    reader.seek(SeekFrom::Start(sector))?;
    let mut header = [0u8; 92];
    reader.read_exact(&mut header)?;

    if &header[0..8] != GPT_SIGNATURE {
        bail!("Invalid GPT signature");
    }

    let entry_start_lba = u64::from_le_bytes(header[72..80].try_into().unwrap());
    let num_entries = u32::from_le_bytes(header[80..84].try_into().unwrap());
    let entry_size = u32::from_le_bytes(header[84..88].try_into().unwrap());

    if !(128..=4096).contains(&entry_size) || num_entries > 1024 {
        bail!("Invalid GPT entry parameters: size={entry_size}, count={num_entries}");
    }

    let Some(entries_offset) = entry_start_lba.checked_mul(sector) else {
        bail!("Invalid GPT entry table location: LBA {entry_start_lba}");
    };
    reader.seek(SeekFrom::Start(entries_offset))?;

    let mut partitions = Vec::new();

    for _ in 0..num_entries {
        let mut entry = vec![0u8; entry_size as usize];
        reader.read_exact(&mut entry)?;

        if entry[0..16].iter().all(|&b| b == 0) {
            continue;
        }

        let start_lba = u64::from_le_bytes(entry[32..40].try_into().unwrap());
        let end_lba = u64::from_le_bytes(entry[40..48].try_into().unwrap());

        if end_lba < start_lba {
            continue;
        }

        let size = (end_lba - start_lba + 1).saturating_mul(sector);

        let partition_type = if entry[0..16] == GUID_BASIC_DATA {
            PARTITION_TYPE_NTFS
        } else {
            0xFF
        };

        partitions.push(PartitionEntry {
            partition_type,
            offset: start_lba.saturating_mul(sector),
            size,
        });
    }

    Ok(partitions)
}

/// Check if an NTFS volume boot record starts at the given offset.
pub fn is_ntfs_at<R: Read + Seek>(reader: &mut R, offset: u64) -> Result<bool> {
    reader.seek(SeekFrom::Start(offset + 3))?;
    let mut oem_id = [0u8; 8];
    reader.read_exact(&mut oem_id)?;
    Ok(&oem_id == NTFS_OEM_ID)
}

/// Enumerate every partition-table slot in table order, with NTFS detection.
///
/// Handles a bare NTFS volume (no table), MBR with extended/logical
/// partitions, and GPT (512 or 4096-byte sectors). An image with no
/// recognisable table and no bare NTFS volume yields an empty list.
pub fn list_partitions<R: Read + Seek>(reader: &mut R) -> Result<Vec<PartitionInfo>> {
    let mut raw: Vec<(PartitionScheme, PartitionEntry)> = Vec::new();

    if is_ntfs_at(reader, 0).unwrap_or(false) {
        // Bare NTFS volume (no partition table)
        let size = reader.seek(SeekFrom::End(0))?;
        raw.push((
            PartitionScheme::Bare,
            PartitionEntry {
                partition_type: PARTITION_TYPE_NTFS,
                offset: 0,
                size,
            },
        ));
    } else if let Ok(mbr_parts) = parse_mbr_partitions(reader) {
        let is_gpt = mbr_parts
            .iter()
            .any(|p| p.partition_type == PARTITION_TYPE_GPT);

        if is_gpt {
            if let Ok(gpt_parts) = parse_gpt_partitions(reader) {
                raw.extend(gpt_parts.into_iter().map(|p| (PartitionScheme::Gpt, p)));
            }
        } else {
            for part in mbr_parts {
                if MBR_EXTENDED_TYPES.contains(&part.partition_type) {
                    for logical in parse_extended_chain(reader, part.offset) {
                        raw.push((PartitionScheme::MbrLogical, logical));
                    }
                } else {
                    raw.push((PartitionScheme::Mbr, part));
                }
            }
        }
    }

    let mut infos = Vec::with_capacity(raw.len());
    let mut ntfs_seen = 0usize;
    for (slot, (scheme, entry)) in raw.into_iter().enumerate() {
        let is_ntfs = is_ntfs_at(reader, entry.offset).unwrap_or(false);
        let ntfs_index = is_ntfs.then(|| {
            let i = ntfs_seen;
            ntfs_seen += 1;
            i
        });
        infos.push(PartitionInfo {
            slot,
            scheme,
            entry,
            is_ntfs,
            ntfs_index,
        });
    }
    Ok(infos)
}

/// Return ALL NTFS partitions, in partition-table order.
///
/// Any slot whose volume boot record carries the NTFS OEM ID counts,
/// whatever its type byte or GUID says. Each returned entry is tagged
/// with [`PARTITION_TYPE_NTFS`].
pub fn find_ntfs_partitions<R: Read + Seek>(reader: &mut R) -> Result<Vec<PartitionEntry>> {
    let found: Vec<PartitionEntry> = list_partitions(reader)?
        .into_iter()
        .filter(|p| p.is_ntfs)
        .map(|p| PartitionEntry {
            partition_type: PARTITION_TYPE_NTFS,
            ..p.entry
        })
        .collect();

    if found.is_empty() {
        bail!("No NTFS partition found in disk image");
    }

    Ok(found)
}

/// Find the byte offset and size of the FIRST NTFS partition.
/// Thin wrapper over find_ntfs_partitions for backward compatibility.
///
/// Prefer [`extract_artifacts`] / [`PartitionSelect::Auto`]: the first NTFS
/// partition is often a small System Reserved or Recovery volume.
pub fn find_ntfs_partition<R: Read + Seek>(reader: &mut R) -> Result<PartitionEntry> {
    let mut all = find_ntfs_partitions(reader)?;
    Ok(all.remove(0))
}

// ─── Partition selection ─────────────────────────────────────────────────────

/// Apply `select` to `partitions`, calling `attempt` on candidates.
///
/// Returns the chosen NTFS index, the value `attempt` produced, and the
/// partitions skipped on the way (always empty for [`PartitionSelect::Index`]).
#[cfg_attr(not(feature = "image"), allow(dead_code))]
fn select_partition<T>(
    partitions: &[PartitionEntry],
    select: PartitionSelect,
    mut attempt: impl FnMut(&PartitionEntry) -> Result<T>,
) -> Result<(usize, T, Vec<SkippedPartition>)> {
    match select {
        PartitionSelect::Index(idx) => {
            if idx >= partitions.len() {
                bail!(
                    "Partition index {} out of range (found {} NTFS partition{})",
                    idx,
                    partitions.len(),
                    if partitions.len() == 1 { "" } else { "s" }
                );
            }
            let p = &partitions[idx];
            let value = attempt(p)
                .map_err(|e| anyhow::anyhow!("NTFS partition #{idx} (offset {}): {e}", p.offset))?;
            Ok((idx, value, Vec::new()))
        }
        PartitionSelect::Auto => {
            let mut skipped = Vec::new();
            for (idx, p) in partitions.iter().enumerate() {
                match attempt(p) {
                    Ok(value) => return Ok((idx, value, skipped)),
                    Err(e) => skipped.push(SkippedPartition {
                        index: idx,
                        offset: p.offset,
                        reason: e.to_string(),
                    }),
                }
            }
            let detail = skipped
                .iter()
                .map(|s| format!("#{} (offset {}): {}", s.index, s.offset, s.reason))
                .collect::<Vec<_>>()
                .join("\n  ");
            bail!(
                "No NTFS partition yielded a readable $UsnJrnl:$J (tried {}):\n  {}\n\
                 Use --list-partitions to inspect the disk, or --partition N to force one.",
                skipped.len(),
                detail
            )
        }
    }
}

// ─── Artifact extraction ─────────────────────────────────────────────────────

/// Extract NTFS artifacts from an image into `output_dir`, choosing the
/// partition automatically ([`PartitionSelect::Auto`]).
///
/// Works on every container [`open_image`] accepts.
#[cfg(feature = "image")]
pub fn extract_artifacts(image_path: &Path, output_dir: &Path) -> Result<ExtractedArtifacts> {
    extract_artifacts_with(image_path, output_dir, PartitionSelect::Auto)
}

/// Like [`extract_artifacts`], with an explicit partition selection.
#[cfg(feature = "image")]
pub fn extract_artifacts_with(
    image_path: &Path,
    output_dir: &Path,
    select: PartitionSelect,
) -> Result<ExtractedArtifacts> {
    info!("Opening disk image: {}", image_path.display());
    let reader = open_image(image_path)?;
    extract_artifacts_from_reader_with(reader, output_dir, select)
}

/// Extract the artifacts from any `Read + Seek` disk image — the testable core.
/// Partition choice is automatic.
#[cfg(feature = "image")]
pub fn extract_artifacts_from_reader<R: Read + Seek>(
    reader: R,
    output_dir: &Path,
) -> Result<ExtractedArtifacts> {
    extract_artifacts_from_reader_with(reader, output_dir, PartitionSelect::Auto)
}

/// [`extract_artifacts_from_reader`] with an explicit partition selection.
#[cfg(feature = "image")]
pub fn extract_artifacts_from_reader_with<R: Read + Seek>(
    mut reader: R,
    output_dir: &Path,
    select: PartitionSelect,
) -> Result<ExtractedArtifacts> {
    std::fs::create_dir_all(output_dir)?;

    let partitions = find_ntfs_partitions(&mut reader)?;
    let (partition_index, files, skipped) = select_partition(&partitions, select, |p| {
        info!(
            "Trying NTFS partition at offset {} ({:.1} MB)",
            p.offset,
            p.size as f64 / 1_048_576.0
        );
        extract_from_partition(&mut reader, p, output_dir)
    })?;

    let partition = partitions[partition_index].clone();
    info!(
        "Selected NTFS partition #{} at offset {} ({:.1} MB)",
        partition_index,
        partition.offset,
        partition.size as f64 / 1_048_576.0
    );

    Ok(ExtractedArtifacts {
        mft: files.mft,
        mftmirr: files.mftmirr,
        logfile: files.logfile,
        usnjrnl: files.usnjrnl,
        partition,
        partition_index,
        ntfs_partition_count: partitions.len(),
        skipped,
        sds: files.sds,
        bitmap: files.bitmap,
        geometry: files.geometry,
        notes: files.notes,
    })
}

#[cfg(feature = "image")]
struct ArtifactFiles {
    mft: PathBuf,
    mftmirr: PathBuf,
    logfile: PathBuf,
    usnjrnl: PathBuf,
    sds: Option<PathBuf>,
    bitmap: Option<PathBuf>,
    geometry: Option<crate::bitmap::VolumeGeometry>,
    notes: Vec<String>,
}

/// Read the first 512 bytes of the volume.
#[cfg(feature = "image")]
fn read_boot_sector<R: Read + Seek>(reader: &mut R, offset: u64) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; 512];
    reader.seek(std::io::SeekFrom::Start(offset)).ok()?;
    reader.read_exact(&mut buf).ok()?;
    Some(buf)
}

/// Extract the four artifacts from one NTFS partition.
///
/// `$UsnJrnl:$J` is read first: it is the artifact missing on System Reserved
/// and Recovery volumes, so a wrong partition fails fast.
#[cfg(feature = "image")]
fn extract_from_partition<R: Read + Seek>(
    reader: &mut R,
    partition: &PartitionEntry,
    output_dir: &Path,
) -> Result<ArtifactFiles> {
    use std::io::Write;

    // Boot sector first, while the reader is still free (geometry is optional).
    let geometry = read_boot_sector(reader, partition.offset)
        .as_deref()
        .and_then(crate::bitmap::VolumeGeometry::parse);

    // Re-base the volume to offset 0 (bounded to the partition) and open it.
    let part = ntfs_core::OffsetReader::new(&mut *reader, partition.offset, partition.size)
        .map_err(|e| anyhow::anyhow!("partition window: {e}"))?;
    let mut fs =
        ntfs_core::NtfsFs::open(part).map_err(|e| anyhow::anyhow!("open NTFS volume: {e}"))?;

    let write_artifact = |name: &str, bytes: &[u8]| -> Result<PathBuf> {
        let path = output_dir.join(name);
        File::create(&path)?.write_all(bytes)?;
        info!("Extracted {name} ({} bytes)", bytes.len());
        Ok(path)
    };

    // The USN change journal is the named $DATA stream $UsnJrnl:$J.
    let usnjrnl = write_artifact(
        "$UsnJrnl_$J",
        &fs.read_named_stream(r"\$Extend\$UsnJrnl", "$J")
            .map_err(|e| anyhow::anyhow!("read $UsnJrnl:$J: {e}"))?,
    )?;
    let mft = write_artifact(
        "$MFT",
        &fs.read_file(r"\$MFT")
            .map_err(|e| anyhow::anyhow!("read $MFT: {e}"))?,
    )?;
    let mftmirr = write_artifact(
        "$MFTMirr",
        &fs.read_file(r"\$MFTMirr")
            .map_err(|e| anyhow::anyhow!("read $MFTMirr: {e}"))?,
    )?;
    let logfile = write_artifact(
        "$LogFile",
        &fs.read_file(r"\$LogFile")
            .map_err(|e| anyhow::anyhow!("read $LogFile: {e}"))?,
    )?;

    // Optional artifacts: a failure here is recorded, never fatal.
    let mut notes = Vec::new();
    if geometry.is_none() {
        notes.push("volume geometry could not be read from the boot sector".to_string());
    }
    let sds = match fs.read_named_stream(r"\$Secure", "$SDS") {
        Ok(bytes) => Some(write_artifact("$Secure_$SDS", &bytes)?),
        Err(e) => {
            notes.push(format!("$Secure:$SDS not extracted: {e}"));
            None
        }
    };
    let bitmap = match fs.read_file(r"\$Bitmap") {
        Ok(bytes) => Some(write_artifact("$Bitmap", &bytes)?),
        Err(e) => {
            notes.push(format!("$Bitmap not extracted: {e}"));
            None
        }
    };

    Ok(ArtifactFiles {
        mft,
        mftmirr,
        logfile,
        usnjrnl,
        sds,
        bitmap,
        geometry,
        notes,
    })
}

// ─── Partition inspection (--list-partitions) ────────────────────────────────

/// What inspecting a partition found.
#[derive(Debug, Clone, PartialEq)]
pub enum PartitionStatus {
    /// Not an NTFS volume (boot record has no NTFS OEM ID).
    NotNtfs,
    /// Looks like NTFS but the volume could not be opened.
    VolumeOpenFailed(String),
    /// NTFS volume opened, but `$UsnJrnl:$J` could not be read.
    NoUsnJournal(String),
    /// NTFS volume with a readable `$UsnJrnl:$J` of this many bytes.
    UsnJournal { bytes: u64 },
}

impl PartitionStatus {
    /// One-line description for CLI output.
    pub fn summary(&self) -> String {
        match self {
            PartitionStatus::NotNtfs => "not NTFS".to_string(),
            PartitionStatus::VolumeOpenFailed(e) => format!("NTFS, volume failed to open: {e}"),
            PartitionStatus::NoUsnJournal(e) => format!("NTFS, no readable $UsnJrnl:$J: {e}"),
            PartitionStatus::UsnJournal { bytes } => format!(
                "NTFS, $UsnJrnl:$J readable ({:.1} MB)",
                *bytes as f64 / 1_048_576.0
            ),
        }
    }
}

/// A partition-table slot plus what was found inside it.
#[derive(Debug, Clone, PartialEq)]
pub struct PartitionReport {
    pub info: PartitionInfo,
    pub status: PartitionStatus,
}

/// List every partition and probe each NTFS volume for `$UsnJrnl:$J`.
///
/// The probe reads the whole journal stream, so this can take a while on
/// volumes with a very large `$J`.
#[cfg(feature = "image")]
pub fn inspect_partitions<R: Read + Seek>(reader: &mut R) -> Result<Vec<PartitionReport>> {
    let infos = list_partitions(reader)?;
    let mut reports = Vec::with_capacity(infos.len());
    for info in infos {
        let status = if info.is_ntfs {
            probe_volume(reader, &info.entry)
        } else {
            PartitionStatus::NotNtfs
        };
        reports.push(PartitionReport { info, status });
    }
    Ok(reports)
}

/// Open an image and [`inspect_partitions`] it.
#[cfg(feature = "image")]
pub fn inspect_image(image_path: &Path) -> Result<Vec<PartitionReport>> {
    let mut reader = open_image(image_path)?;
    inspect_partitions(&mut reader)
}

#[cfg(feature = "image")]
fn probe_volume<R: Read + Seek>(reader: &mut R, partition: &PartitionEntry) -> PartitionStatus {
    let part = match ntfs_core::OffsetReader::new(&mut *reader, partition.offset, partition.size) {
        Ok(p) => p,
        Err(e) => return PartitionStatus::VolumeOpenFailed(format!("partition window: {e}")),
    };
    let mut fs = match ntfs_core::NtfsFs::open(part) {
        Ok(fs) => fs,
        Err(e) => return PartitionStatus::VolumeOpenFailed(e.to_string()),
    };
    match fs.read_named_stream(r"\$Extend\$UsnJrnl", "$J") {
        Ok(bytes) => PartitionStatus::UsnJournal {
            bytes: bytes.len() as u64,
        },
        Err(e) => PartitionStatus::NoUsnJournal(e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Cursor, Write};
    use tempfile::NamedTempFile;

    // --- Format detection tests ---

    #[test]
    fn detect_ewf_format_from_magic_bytes() {
        let mut file = NamedTempFile::new().unwrap();
        file.write_all(&EWF_SIGNATURE).unwrap();
        file.flush().unwrap();

        let format = ImageFormat::detect(file.path()).unwrap();
        assert_eq!(format, ImageFormat::Ewf);
    }

    #[test]
    fn detect_raw_format_for_non_ewf_files() {
        let mut file = NamedTempFile::new().unwrap();
        file.write_all(&[0x00; 512]).unwrap();
        file.flush().unwrap();

        let format = ImageFormat::detect(file.path()).unwrap();
        assert_eq!(format, ImageFormat::Raw);
    }

    #[test]
    fn detect_format_returns_error_for_nonexistent_file() {
        let result = ImageFormat::detect(Path::new("/nonexistent/file.E01"));
        assert!(result.is_err());
    }

    // --- MBR partition parsing tests ---

    fn build_mbr_with_ntfs_partition(start_lba: u32, size_sectors: u32) -> Vec<u8> {
        let mut mbr = vec![0u8; 512];
        mbr[446] = 0x80; // Active
        mbr[446 + 4] = PARTITION_TYPE_NTFS;
        mbr[446 + 8..446 + 12].copy_from_slice(&start_lba.to_le_bytes());
        mbr[446 + 12..446 + 16].copy_from_slice(&size_sectors.to_le_bytes());
        mbr[510] = 0x55;
        mbr[511] = 0xAA;
        mbr
    }

    #[test]
    fn parse_mbr_finds_ntfs_partition() {
        let mbr = build_mbr_with_ntfs_partition(2048, 1_048_576);
        let mut cursor = Cursor::new(mbr);

        let partitions = parse_mbr_partitions(&mut cursor).unwrap();
        assert_eq!(partitions.len(), 1);
        assert_eq!(partitions[0].partition_type, PARTITION_TYPE_NTFS);
        assert_eq!(partitions[0].offset, 2048 * 512);
        assert_eq!(partitions[0].size, 1_048_576 * 512);
    }

    #[test]
    fn parse_mbr_skips_empty_entries() {
        let mut mbr = vec![0u8; 512];
        mbr[510] = 0x55;
        mbr[511] = 0xAA;
        let mut cursor = Cursor::new(mbr);

        let partitions = parse_mbr_partitions(&mut cursor).unwrap();
        assert_eq!(partitions.len(), 0);
    }

    #[test]
    fn parse_mbr_rejects_invalid_signature() {
        let mbr = vec![0u8; 512];
        let mut cursor = Cursor::new(mbr);

        let result = parse_mbr_partitions(&mut cursor);
        assert!(result.is_err());
    }

    #[test]
    fn parse_mbr_finds_multiple_partitions() {
        let mut mbr = vec![0u8; 512];
        mbr[446 + 4] = PARTITION_TYPE_NTFS;
        mbr[446 + 8..446 + 12].copy_from_slice(&2048u32.to_le_bytes());
        mbr[446 + 12..446 + 16].copy_from_slice(&500_000u32.to_le_bytes());
        mbr[462 + 4] = 0x0C; // FAT32
        mbr[462 + 8..462 + 12].copy_from_slice(&502_048u32.to_le_bytes());
        mbr[462 + 12..462 + 16].copy_from_slice(&200_000u32.to_le_bytes());
        mbr[510] = 0x55;
        mbr[511] = 0xAA;
        let mut cursor = Cursor::new(mbr);

        let partitions = parse_mbr_partitions(&mut cursor).unwrap();
        assert_eq!(partitions.len(), 2);
        assert_eq!(partitions[0].partition_type, PARTITION_TYPE_NTFS);
        assert_eq!(partitions[1].partition_type, 0x0C);
    }

    // --- GPT partition parsing tests ---

    /// Build a synthetic GPT disk image with one Basic Data partition.
    fn build_gpt_disk(ntfs_start_lba: u64, ntfs_end_lba: u64) -> Vec<u8> {
        // Need enough space: MBR + GPT header + entries + partition start + NTFS VBR
        let total_size = ((ntfs_start_lba + 1) * SECTOR_SIZE + 512) as usize;
        let mut disk = vec![0u8; total_size];

        // Protective MBR at LBA 0
        disk[446 + 4] = PARTITION_TYPE_GPT; // 0xEE
        disk[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes()); // start LBA 1
        disk[446 + 12..446 + 16].copy_from_slice(&0xFFFFFFFFu32.to_le_bytes());
        disk[510] = 0x55;
        disk[511] = 0xAA;

        // GPT header at LBA 1 (offset 512)
        let gpt_offset = 512;
        disk[gpt_offset..gpt_offset + 8].copy_from_slice(GPT_SIGNATURE);
        // Partition entries at LBA 2
        disk[gpt_offset + 72..gpt_offset + 80].copy_from_slice(&2u64.to_le_bytes());
        // 1 partition entry
        disk[gpt_offset + 80..gpt_offset + 84].copy_from_slice(&1u32.to_le_bytes());
        // Entry size 128
        disk[gpt_offset + 84..gpt_offset + 88].copy_from_slice(&128u32.to_le_bytes());

        // GPT partition entry at LBA 2 (offset 1024)
        let entry_offset = 1024;
        // Type GUID: Microsoft Basic Data
        disk[entry_offset..entry_offset + 16].copy_from_slice(&GUID_BASIC_DATA);
        // Start LBA
        disk[entry_offset + 32..entry_offset + 40].copy_from_slice(&ntfs_start_lba.to_le_bytes());
        // End LBA
        disk[entry_offset + 40..entry_offset + 48].copy_from_slice(&ntfs_end_lba.to_le_bytes());

        // NTFS OEM ID at partition start
        let part_byte_offset = (ntfs_start_lba * SECTOR_SIZE) as usize;
        if part_byte_offset + 11 < disk.len() {
            disk[part_byte_offset + 3..part_byte_offset + 11].copy_from_slice(NTFS_OEM_ID);
        }

        disk
    }

    #[test]
    fn parse_gpt_finds_basic_data_partition() {
        let disk = build_gpt_disk(2048, 1_000_000);
        let mut cursor = Cursor::new(disk);

        let partitions = parse_gpt_partitions(&mut cursor).unwrap();
        assert_eq!(partitions.len(), 1);
        assert_eq!(partitions[0].offset, 2048 * SECTOR_SIZE);
        assert_eq!(partitions[0].size, (1_000_000 - 2048 + 1) * SECTOR_SIZE);
    }

    #[test]
    fn parse_gpt_rejects_invalid_signature() {
        let disk = vec![0u8; 2048];
        // No "EFI PART" at offset 512
        let mut cursor = Cursor::new(disk);

        let result = parse_gpt_partitions(&mut cursor);
        assert!(result.is_err());
    }

    #[test]
    fn find_ntfs_partition_via_gpt() {
        let disk = build_gpt_disk(2048, 1_000_000);
        let mut cursor = Cursor::new(disk);

        let part = find_ntfs_partition(&mut cursor).unwrap();
        assert_eq!(part.offset, 2048 * SECTOR_SIZE);
        assert_eq!(part.partition_type, PARTITION_TYPE_NTFS);
    }

    #[test]
    fn parse_gpt_rejects_bad_entry_params() {
        // entry_size < 128 must be rejected.
        let mut disk = build_gpt_disk(2048, 1_000_000);
        disk[512 + 84..512 + 88].copy_from_slice(&64u32.to_le_bytes());
        let mut cursor = Cursor::new(disk);
        assert!(parse_gpt_partitions(&mut cursor).is_err());
    }

    /// Build a GPT disk with three entries: empty, end<start, and unknown-type.
    fn build_gpt_disk_three_entries() -> Vec<u8> {
        let entry_size = 128usize;
        let gpt_offset = 512usize;
        let entries_lba = 2u64;
        let mut disk = vec![0u8; 8192];
        // Protective MBR
        disk[446 + 4] = PARTITION_TYPE_GPT;
        disk[510] = 0x55;
        disk[511] = 0xAA;
        // GPT header
        disk[gpt_offset..gpt_offset + 8].copy_from_slice(GPT_SIGNATURE);
        disk[gpt_offset + 72..gpt_offset + 80].copy_from_slice(&entries_lba.to_le_bytes());
        disk[gpt_offset + 80..gpt_offset + 84].copy_from_slice(&3u32.to_le_bytes());
        disk[gpt_offset + 84..gpt_offset + 88].copy_from_slice(&(entry_size as u32).to_le_bytes());
        let eoff = (entries_lba as usize) * 512;
        // entry 0: all-zero GUID -> skipped
        // entry 1: non-zero GUID, end_lba < start_lba -> skipped
        let e1 = eoff + entry_size;
        disk[e1] = 0x11;
        disk[e1 + 32..e1 + 40].copy_from_slice(&100u64.to_le_bytes());
        disk[e1 + 40..e1 + 48].copy_from_slice(&50u64.to_le_bytes());
        // entry 2: non-zero, non-Basic-Data GUID -> type 0xFF
        let e2 = eoff + 2 * entry_size;
        disk[e2] = 0x22;
        disk[e2 + 32..e2 + 40].copy_from_slice(&10u64.to_le_bytes());
        disk[e2 + 40..e2 + 48].copy_from_slice(&20u64.to_le_bytes());
        disk
    }

    #[test]
    fn parse_gpt_skips_empty_and_invalid_entries() {
        let mut cursor = Cursor::new(build_gpt_disk_three_entries());
        let parts = parse_gpt_partitions(&mut cursor).unwrap();
        // entry 0 (empty) and entry 1 (end<start) skipped; entry 2 -> unknown type.
        assert_eq!(parts.len(), 1);
        assert_eq!(parts[0].partition_type, 0xFF);
    }

    #[test]
    fn find_ntfs_gpt_no_ntfs_partition_bails() {
        // GPT partition present but its boot record lacks the NTFS OEM id, so the
        // is_ntfs_at check is false (loop falls through) and the search bails.
        let mut disk = build_gpt_disk(2048, 1_000_000);
        let off = (2048 * SECTOR_SIZE) as usize;
        disk[off + 3..off + 11].copy_from_slice(&[0u8; 8]);
        let mut cursor = Cursor::new(disk);
        assert!(find_ntfs_partition(&mut cursor).is_err());
    }

    #[test]
    fn find_ntfs_via_mbr_type_07() {
        // Pure MBR with a type-0x07 partition whose boot record has the NTFS OEM.
        let start_lba = 4u32;
        let mut disk = build_mbr_with_ntfs_partition(start_lba, 1000);
        let off = start_lba as usize * 512;
        disk.resize(off + 512, 0);
        disk[off + 3..off + 11].copy_from_slice(NTFS_OEM_ID);
        let mut cursor = Cursor::new(disk);
        let part = find_ntfs_partition(&mut cursor).unwrap();
        assert_eq!(part.offset, off as u64);
    }

    #[test]
    fn find_ntfs_via_mbr_fallback_non_07_type() {
        // MBR partition tagged FAT32 (0x0C) but holding an NTFS volume: the
        // type-0x07 pass misses it and the fallback signature scan finds it.
        let start_lba = 4u32;
        let off = start_lba as usize * 512;
        let mut disk = vec![0u8; off + 512];
        disk[446 + 4] = 0x0C;
        disk[446 + 8..446 + 12].copy_from_slice(&start_lba.to_le_bytes());
        disk[446 + 12..446 + 16].copy_from_slice(&1000u32.to_le_bytes());
        disk[510] = 0x55;
        disk[511] = 0xAA;
        disk[off + 3..off + 11].copy_from_slice(NTFS_OEM_ID);
        let mut cursor = Cursor::new(disk);
        let part = find_ntfs_partition(&mut cursor).unwrap();
        assert_eq!(part.offset, off as u64);
    }

    #[test]
    fn find_ntfs_pure_mbr_no_ntfs_bails() {
        // A non-NTFS MBR partition with no NTFS OEM anywhere: both MBR passes fall
        // through and the search bails.
        let mut disk = vec![0u8; 4096];
        disk[446 + 4] = 0x0C; // FAT32
        disk[446 + 8..446 + 12].copy_from_slice(&4u32.to_le_bytes());
        disk[446 + 12..446 + 16].copy_from_slice(&1u32.to_le_bytes());
        disk[510] = 0x55;
        disk[511] = 0xAA;
        let mut cursor = Cursor::new(disk);
        assert!(find_ntfs_partition(&mut cursor).is_err());
    }

    #[test]
    fn find_ntfs_gpt_protective_but_invalid_gpt_bails() {
        // Protective MBR (0xEE) but no valid GPT header: parse_gpt errors, the
        // if-let-Ok falls through, and the search bails.
        let mut disk = vec![0u8; 4096];
        disk[446 + 4] = PARTITION_TYPE_GPT;
        disk[510] = 0x55;
        disk[511] = 0xAA;
        let mut cursor = Cursor::new(disk);
        assert!(find_ntfs_partition(&mut cursor).is_err());
    }

    // --- NTFS detection tests ---

    #[test]
    fn is_ntfs_at_detects_ntfs_boot_sector() {
        let mut data = vec![0u8; 512];
        data[3..11].copy_from_slice(NTFS_OEM_ID);
        let mut cursor = Cursor::new(data);

        assert!(is_ntfs_at(&mut cursor, 0).unwrap());
    }

    #[test]
    fn is_ntfs_at_rejects_non_ntfs() {
        let data = vec![0u8; 512];
        let mut cursor = Cursor::new(data);

        assert!(!is_ntfs_at(&mut cursor, 0).unwrap());
    }

    #[test]
    fn is_ntfs_at_checks_correct_offset() {
        let partition_offset: u64 = 1_048_576;
        let total_size = partition_offset + 512;
        let mut data = vec![0u8; total_size as usize];
        data[(partition_offset + 3) as usize..(partition_offset + 11) as usize]
            .copy_from_slice(NTFS_OEM_ID);
        let mut cursor = Cursor::new(data);

        assert!(!is_ntfs_at(&mut cursor, 0).unwrap());
        assert!(is_ntfs_at(&mut cursor, partition_offset).unwrap());
    }

    // --- find_ntfs_partition tests ---

    #[test]
    fn find_ntfs_partition_direct_ntfs_image() {
        let mut data = vec![0u8; 4096];
        data[3..11].copy_from_slice(NTFS_OEM_ID);
        let mut cursor = Cursor::new(data);

        let part = find_ntfs_partition(&mut cursor).unwrap();
        assert_eq!(part.offset, 0);
        assert_eq!(part.size, 4096);
    }

    #[test]
    fn find_ntfs_partition_via_mbr() {
        let start_lba: u32 = 2048;
        let size_sectors: u32 = 100_000;
        let partition_offset = start_lba as u64 * SECTOR_SIZE;

        let total = partition_offset + 512;
        let mut data = vec![0u8; total as usize];

        let mbr = build_mbr_with_ntfs_partition(start_lba, size_sectors);
        data[..512].copy_from_slice(&mbr);
        data[(partition_offset + 3) as usize..(partition_offset + 11) as usize]
            .copy_from_slice(NTFS_OEM_ID);

        let mut cursor = Cursor::new(data);
        let part = find_ntfs_partition(&mut cursor).unwrap();
        assert_eq!(part.offset, partition_offset);
        assert_eq!(part.size, size_sectors as u64 * SECTOR_SIZE);
    }

    #[test]
    fn find_ntfs_partition_fails_when_no_ntfs() {
        let mut data = vec![0u8; 512];
        data[510] = 0x55;
        data[511] = 0xAA;
        let mut cursor = Cursor::new(data);

        let result = find_ntfs_partition(&mut cursor);
        assert!(result.is_err());
    }

    // ═══ Container detection (EWF v1/v2, logical, raw) ═══════════════════════

    #[test]
    fn from_magic_classifies_every_container() {
        assert_eq!(ImageFormat::from_magic(&EWF_SIGNATURE), ImageFormat::Ewf);
        assert_eq!(
            ImageFormat::from_magic(&EWF_LOGICAL_SIGNATURE),
            ImageFormat::EwfLogical
        );
        assert_eq!(ImageFormat::from_magic(&EWF2_SIGNATURE), ImageFormat::Ewf2);
        assert_eq!(
            ImageFormat::from_magic(&EWF2_LOGICAL_SIGNATURE),
            ImageFormat::Ewf2Logical
        );
        assert_eq!(ImageFormat::from_magic(&[0u8; 8]), ImageFormat::Raw);
    }

    #[test]
    fn signature_bytes_match_published_values() {
        assert_eq!(&EWF_SIGNATURE[..3], b"EVF");
        assert_eq!(&EWF_LOGICAL_SIGNATURE[..3], b"LVF");
        assert_eq!(&EWF2_SIGNATURE[..4], b"EVF2");
        assert_eq!(&EWF2_LOGICAL_SIGNATURE[..4], b"LEF2");
        assert_eq!(EWF2_SIGNATURE[4..], [0x0d, 0x0a, 0x81, 0x00]);
        assert_eq!(EWF2_LOGICAL_SIGNATURE[4..], [0x0d, 0x0a, 0x81, 0x00]);
    }

    #[test]
    fn detect_each_container_from_file() {
        for (sig, expected) in [
            (EWF_SIGNATURE, ImageFormat::Ewf),
            (EWF_LOGICAL_SIGNATURE, ImageFormat::EwfLogical),
            (EWF2_SIGNATURE, ImageFormat::Ewf2),
            (EWF2_LOGICAL_SIGNATURE, ImageFormat::Ewf2Logical),
        ] {
            let mut file = NamedTempFile::new().unwrap();
            file.write_all(&sig).unwrap();
            file.write_all(&[0u8; 64]).unwrap();
            file.flush().unwrap();
            assert_eq!(ImageFormat::detect(file.path()).unwrap(), expected);
        }
    }

    #[test]
    fn detect_short_file_is_raw_not_an_error() {
        let mut file = NamedTempFile::new().unwrap();
        file.write_all(&[0x45, 0x56, 0x46]).unwrap();
        file.flush().unwrap();
        assert_eq!(ImageFormat::detect(file.path()).unwrap(), ImageFormat::Raw);
    }

    #[test]
    fn format_descriptions_are_distinct() {
        let all = [
            ImageFormat::Ewf,
            ImageFormat::EwfLogical,
            ImageFormat::Ewf2,
            ImageFormat::Ewf2Logical,
            ImageFormat::Raw,
        ];
        let set: HashSet<&str> = all.iter().map(|f| f.description()).collect();
        assert_eq!(set.len(), all.len());
    }

    #[test]
    fn open_image_rejects_logical_containers_with_explanation() {
        for sig in [EWF_LOGICAL_SIGNATURE, EWF2_LOGICAL_SIGNATURE] {
            let mut file = NamedTempFile::new().unwrap();
            file.write_all(&sig).unwrap();
            file.write_all(&[0u8; 64]).unwrap();
            file.flush().unwrap();
            let err = open_image(file.path()).err().expect("must be rejected");
            let msg = err.to_string();
            assert!(msg.contains("logical"), "unexpected message: {msg}");
            assert!(msg.contains("no NTFS volume"), "unexpected message: {msg}");
        }
    }

    #[test]
    fn open_image_reads_a_raw_file() {
        let data: Vec<u8> = (0..2048u32).map(|i| (i % 251) as u8).collect();
        let mut file = NamedTempFile::new().unwrap();
        file.write_all(&data).unwrap();
        file.flush().unwrap();

        let mut reader = open_image(file.path()).unwrap();
        reader.seek(SeekFrom::Start(1000)).unwrap();
        let mut buf = [0u8; 16];
        reader.read_exact(&mut buf).unwrap();
        assert_eq!(&buf[..], &data[1000..1016]);
    }

    #[test]
    fn open_image_reports_missing_file() {
        let err = open_image(Path::new("/nonexistent/disk.raw"))
            .err()
            .expect("must fail");
        assert!(err.to_string().contains("/nonexistent/disk.raw"));
    }

    #[cfg(not(feature = "image"))]
    #[test]
    fn open_image_ewf_without_feature_explains_rebuild() {
        let mut file = NamedTempFile::new().unwrap();
        file.write_all(&EWF_SIGNATURE).unwrap();
        file.flush().unwrap();
        let err = open_image(file.path()).err().expect("must fail");
        assert!(err.to_string().contains("'image' feature"));
    }

    // ═══ Split raw images ════════════════════════════════════════════════════

    #[test]
    fn segmented_reader_reads_across_segment_boundaries() {
        let a: Vec<u8> = (0..100u8).collect();
        let b: Vec<u8> = (100..150u8).collect();
        let c: Vec<u8> = (150..200u8).collect();
        let mut files = Vec::new();
        for part in [&a, &b, &c] {
            let mut f = NamedTempFile::new().unwrap();
            f.write_all(part).unwrap();
            f.flush().unwrap();
            files.push(f);
        }
        let paths: Vec<PathBuf> = files.iter().map(|f| f.path().to_path_buf()).collect();

        let mut r = SegmentedReader::open(&paths).unwrap();
        assert_eq!(r.len(), 200);
        assert!(!r.is_empty());

        // Spans all three segments in one read_exact
        r.seek(SeekFrom::Start(90)).unwrap();
        let mut buf = vec![0u8; 70];
        r.read_exact(&mut buf).unwrap();
        let expected: Vec<u8> = (90..160u8).collect();
        assert_eq!(buf, expected);

        // Seek from the end and read the tail
        let pos = r.seek(SeekFrom::End(-10)).unwrap();
        assert_eq!(pos, 190);
        let mut tail = Vec::new();
        r.read_to_end(&mut tail).unwrap();
        assert_eq!(tail, (190..200u8).collect::<Vec<u8>>());

        // Reading at EOF returns 0
        let mut one = [0u8; 1];
        assert_eq!(r.read(&mut one).unwrap(), 0);

        // Relative seek
        r.seek(SeekFrom::Start(10)).unwrap();
        r.seek(SeekFrom::Current(5)).unwrap();
        r.read_exact(&mut one).unwrap();
        assert_eq!(one[0], 15);
    }

    #[test]
    fn segmented_reader_rejects_negative_seek_and_empty_input() {
        let mut f = NamedTempFile::new().unwrap();
        f.write_all(&[1, 2, 3]).unwrap();
        f.flush().unwrap();
        let mut r = SegmentedReader::open(&[f.path().to_path_buf()]).unwrap();
        assert!(r.seek(SeekFrom::Current(-1)).is_err());
        assert!(r.seek(SeekFrom::End(-4)).is_err());
        assert!(SegmentedReader::open(&[]).is_err());
        assert!(SegmentedReader::open(&[PathBuf::from("/nonexistent/x.001")]).is_err());
    }

    #[test]
    fn discover_raw_segments_collects_consecutive_numbered_files() {
        let dir = tempfile::tempdir().unwrap();
        for n in ["001", "002", "003", "005"] {
            std::fs::write(dir.path().join(format!("disk.{n}")), [0u8; 4]).unwrap();
        }
        let first = dir.path().join("disk.001");
        let segs = discover_raw_segments(&first);
        let names: Vec<String> = segs
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        // 004 is missing, so 005 is not part of the set
        assert_eq!(names, ["disk.001", "disk.002", "disk.003"]);
    }

    #[test]
    fn discover_raw_segments_ignores_other_names() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("disk.raw"), [0u8; 4]).unwrap();
        std::fs::write(dir.path().join("disk.002"), [0u8; 4]).unwrap();
        assert_eq!(discover_raw_segments(&dir.path().join("disk.raw")).len(), 1);
        // starting from .002 is not a segment-set start
        assert_eq!(discover_raw_segments(&dir.path().join("disk.002")).len(), 1);
        // no extension
        assert_eq!(discover_raw_segments(&dir.path().join("disk")).len(), 1);
    }

    #[test]
    fn open_image_stitches_split_raw_segments() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("d.001"), vec![1u8; 600]).unwrap();
        std::fs::write(dir.path().join("d.002"), vec![2u8; 600]).unwrap();
        let mut r = open_image(&dir.path().join("d.001")).unwrap();
        r.seek(SeekFrom::Start(598)).unwrap();
        let mut buf = [0u8; 4];
        r.read_exact(&mut buf).unwrap();
        assert_eq!(buf, [1, 1, 2, 2]);
    }

    // ═══ Partition enumeration ═══════════════════════════════════════════════

    /// MBR sector with up to four `(type, start_lba, size_sectors)` entries.
    fn mbr_with_entries(entries: &[(u8, u32, u32)]) -> Vec<u8> {
        let mut mbr = vec![0u8; 512];
        for (i, (t, start, size)) in entries.iter().enumerate() {
            let base = 446 + i * 16;
            mbr[base + 4] = *t;
            mbr[base + 8..base + 12].copy_from_slice(&start.to_le_bytes());
            mbr[base + 12..base + 16].copy_from_slice(&size.to_le_bytes());
        }
        mbr[510] = 0x55;
        mbr[511] = 0xAA;
        mbr
    }

    /// Stamp an NTFS OEM ID at `byte_off`, growing the disk if needed.
    fn put_ntfs(disk: &mut Vec<u8>, byte_off: usize) {
        if disk.len() < byte_off + 512 {
            disk.resize(byte_off + 512, 0);
        }
        disk[byte_off + 3..byte_off + 11].copy_from_slice(NTFS_OEM_ID);
    }

    #[test]
    fn two_ntfs_partitions_are_listed_in_table_order() {
        // Typical Windows layout: small System Reserved NTFS first, system volume second.
        let reserved_lba = 2048u32;
        let system_lba = 4096u32;
        let mut disk = mbr_with_entries(&[(0x07, reserved_lba, 2048), (0x07, system_lba, 100_000)]);
        put_ntfs(&mut disk, reserved_lba as usize * 512);
        put_ntfs(&mut disk, system_lba as usize * 512);

        let parts = find_ntfs_partitions(&mut Cursor::new(disk.clone())).unwrap();
        assert_eq!(parts.len(), 2);
        assert_eq!(parts[0].offset, reserved_lba as u64 * 512);
        assert_eq!(parts[1].offset, system_lba as u64 * 512);

        let infos = list_partitions(&mut Cursor::new(disk)).unwrap();
        assert_eq!(infos.len(), 2);
        assert_eq!(infos[0].ntfs_index, Some(0));
        assert_eq!(infos[1].ntfs_index, Some(1));
        assert!(infos.iter().all(|i| i.scheme == PartitionScheme::Mbr));
    }

    #[test]
    fn mbr_order_follows_table_not_partition_type() {
        // A 0x0C-tagged NTFS volume that comes FIRST in the table must stay first
        // (the old two-pass scan listed type-0x07 partitions ahead of it).
        let first_lba = 2048u32;
        let second_lba = 4096u32;
        let mut disk = mbr_with_entries(&[(0x0C, first_lba, 1000), (0x07, second_lba, 1000)]);
        put_ntfs(&mut disk, first_lba as usize * 512);
        put_ntfs(&mut disk, second_lba as usize * 512);

        let parts = find_ntfs_partitions(&mut Cursor::new(disk)).unwrap();
        assert_eq!(parts[0].offset, first_lba as u64 * 512);
        assert_eq!(parts[1].offset, second_lba as u64 * 512);
        assert!(parts
            .iter()
            .all(|p| p.partition_type == PARTITION_TYPE_NTFS));
    }

    #[test]
    fn list_partitions_marks_non_ntfs_slots() {
        let mut disk = mbr_with_entries(&[(0x0C, 2048, 1000), (0x07, 4096, 1000)]);
        put_ntfs(&mut disk, 4096 * 512);
        // FAT-ish boot record in slot 0
        disk.resize(4096 * 512 + 512, 0);

        let infos = list_partitions(&mut Cursor::new(disk)).unwrap();
        assert_eq!(infos.len(), 2);
        assert!(!infos[0].is_ntfs);
        assert_eq!(infos[0].ntfs_index, None);
        assert!(infos[1].is_ntfs);
        assert_eq!(infos[1].ntfs_index, Some(0));
        assert_eq!(infos[1].slot, 1);
    }

    #[test]
    fn list_partitions_bare_ntfs_volume() {
        let mut data = vec![0u8; 4096];
        data[3..11].copy_from_slice(NTFS_OEM_ID);
        let infos = list_partitions(&mut Cursor::new(data)).unwrap();
        assert_eq!(infos.len(), 1);
        assert_eq!(infos[0].scheme, PartitionScheme::Bare);
        assert_eq!(infos[0].entry.offset, 0);
        assert_eq!(infos[0].entry.size, 4096);
        assert_eq!(infos[0].ntfs_index, Some(0));
    }

    #[test]
    fn list_partitions_unrecognised_image_is_empty() {
        let infos = list_partitions(&mut Cursor::new(vec![0u8; 4096])).unwrap();
        assert!(infos.is_empty());
    }

    #[test]
    fn extended_partition_logicals_are_found() {
        // Primary NTFS @2048; extended container @4096 holding two NTFS logicals.
        let ext_lba = 4096u32;
        let mut disk = mbr_with_entries(&[(0x07, 2048, 1000), (0x05, ext_lba, 20_000)]);
        put_ntfs(&mut disk, 2048 * 512);

        // First EBR at the extended start: logical at +1 sector, link to next EBR at +2048.
        let ebr1 = ext_lba as usize * 512;
        disk.resize(ebr1 + 512, 0);
        let mut e1 = mbr_with_entries(&[(0x07, 1, 4000), (0x05, 2048, 8000)]);
        e1[510] = 0x55;
        e1[511] = 0xAA;
        disk[ebr1..ebr1 + 512].copy_from_slice(&e1);
        put_ntfs(&mut disk, (ext_lba as usize + 1) * 512);

        // Second EBR: logical at +1, no further link.
        let ebr2 = (ext_lba as usize + 2048) * 512;
        disk.resize(ebr2 + 512, 0);
        let e2 = mbr_with_entries(&[(0x07, 1, 4000)]);
        disk[ebr2..ebr2 + 512].copy_from_slice(&e2);
        put_ntfs(&mut disk, (ext_lba as usize + 2048 + 1) * 512);

        let infos = list_partitions(&mut Cursor::new(disk.clone())).unwrap();
        let ntfs: Vec<&PartitionInfo> = infos.iter().filter(|i| i.is_ntfs).collect();
        assert_eq!(ntfs.len(), 3);
        assert_eq!(ntfs[0].entry.offset, 2048 * 512);
        assert_eq!(ntfs[0].scheme, PartitionScheme::Mbr);
        assert_eq!(ntfs[1].entry.offset, (ext_lba as u64 + 1) * 512);
        assert_eq!(ntfs[1].scheme, PartitionScheme::MbrLogical);
        assert_eq!(ntfs[2].entry.offset, (ext_lba as u64 + 2048 + 1) * 512);
        assert_eq!(ntfs[2].ntfs_index, Some(2));

        let parts = find_ntfs_partitions(&mut Cursor::new(disk)).unwrap();
        assert_eq!(parts.len(), 3);
    }

    #[test]
    fn extended_chain_loop_terminates() {
        // An EBR whose link points back at itself must not hang.
        let ext_lba = 64u32;
        let mut disk = mbr_with_entries(&[(0x0F, ext_lba, 10_000)]);
        let ebr = ext_lba as usize * 512;
        disk.resize(ebr + 512, 0);
        // EBR #1: logical at +1 sector, link to the EBR one sector further on.
        let e = mbr_with_entries(&[(0x07, 1, 100), (0x05, 1, 100)]);
        disk[ebr..ebr + 512].copy_from_slice(&e);
        // EBR #2 links to ext+1 sector, which is itself: a cycle.
        let ebr2 = (ext_lba as usize + 1) * 512;
        disk.resize(ebr2 + 512, 0);
        let e2 = mbr_with_entries(&[(0x07, 1, 100), (0x05, 1, 100)]);
        disk[ebr2..ebr2 + 512].copy_from_slice(&e2);

        let parts = parse_extended_chain(&mut Cursor::new(disk), ext_lba as u64 * 512);
        assert_eq!(parts.len(), 2); // two distinct EBRs visited exactly once each
    }

    /// GPT disk with 4096-byte sectors and one NTFS partition.
    fn build_gpt_disk_4kn(start_lba: u64, end_lba: u64) -> Vec<u8> {
        let sector = 4096usize;
        let mut disk = vec![0u8; (start_lba as usize + 1) * sector + 512];
        // Protective MBR
        disk[446 + 4] = PARTITION_TYPE_GPT;
        disk[510] = 0x55;
        disk[511] = 0xAA;
        // GPT header at LBA 1
        let h = sector;
        disk[h..h + 8].copy_from_slice(GPT_SIGNATURE);
        disk[h + 72..h + 80].copy_from_slice(&2u64.to_le_bytes());
        disk[h + 80..h + 84].copy_from_slice(&1u32.to_le_bytes());
        disk[h + 84..h + 88].copy_from_slice(&128u32.to_le_bytes());
        // Entry at LBA 2
        let e = 2 * sector;
        disk[e..e + 16].copy_from_slice(&GUID_BASIC_DATA);
        disk[e + 32..e + 40].copy_from_slice(&start_lba.to_le_bytes());
        disk[e + 40..e + 48].copy_from_slice(&end_lba.to_le_bytes());
        // NTFS boot record
        let p = start_lba as usize * sector;
        disk[p + 3..p + 11].copy_from_slice(NTFS_OEM_ID);
        disk
    }

    #[test]
    fn gpt_with_4096_byte_sectors_is_parsed() {
        let disk = build_gpt_disk_4kn(3, 100);
        let parts = parse_gpt_partitions(&mut Cursor::new(disk.clone())).unwrap();
        assert_eq!(parts.len(), 1);
        assert_eq!(parts[0].offset, 3 * 4096);
        assert_eq!(parts[0].size, (100 - 3 + 1) * 4096);

        let ntfs = find_ntfs_partitions(&mut Cursor::new(disk)).unwrap();
        assert_eq!(ntfs.len(), 1);
        assert_eq!(ntfs[0].offset, 3 * 4096);
    }

    #[test]
    fn gpt_two_ntfs_partitions_in_table_order() {
        // Recovery-style NTFS partition first, system volume second.
        let sector = 512usize;
        let mut disk = vec![0u8; 20_000 * sector];
        disk[446 + 4] = PARTITION_TYPE_GPT;
        disk[510] = 0x55;
        disk[511] = 0xAA;
        let h = sector;
        disk[h..h + 8].copy_from_slice(GPT_SIGNATURE);
        disk[h + 72..h + 80].copy_from_slice(&2u64.to_le_bytes());
        disk[h + 80..h + 84].copy_from_slice(&2u32.to_le_bytes());
        disk[h + 84..h + 88].copy_from_slice(&128u32.to_le_bytes());
        for (i, (s, e)) in [(100u64, 999u64), (1000, 19_000)].iter().enumerate() {
            let off = 2 * sector + i * 128;
            disk[off..off + 16].copy_from_slice(&GUID_BASIC_DATA);
            disk[off + 32..off + 40].copy_from_slice(&s.to_le_bytes());
            disk[off + 40..off + 48].copy_from_slice(&e.to_le_bytes());
            let p = *s as usize * sector;
            disk[p + 3..p + 11].copy_from_slice(NTFS_OEM_ID);
        }
        let parts = find_ntfs_partitions(&mut Cursor::new(disk)).unwrap();
        assert_eq!(parts.len(), 2);
        assert_eq!(parts[0].offset, 100 * 512);
        assert_eq!(parts[1].offset, 1000 * 512);
    }

    #[test]
    fn gpt_rejects_oversized_entry_size() {
        let mut disk = build_gpt_disk(2048, 1_000_000);
        disk[512 + 84..512 + 88].copy_from_slice(&(1u32 << 30).to_le_bytes());
        assert!(parse_gpt_partitions(&mut Cursor::new(disk)).is_err());
    }

    // ═══ Partition selection ═════════════════════════════════════════════════

    fn fake_partitions(n: usize) -> Vec<PartitionEntry> {
        (0..n)
            .map(|i| PartitionEntry {
                partition_type: PARTITION_TYPE_NTFS,
                offset: (i as u64 + 1) * 1_048_576,
                size: 1_048_576,
            })
            .collect()
    }

    #[test]
    fn auto_skips_partitions_without_a_journal_and_reports_why() {
        // First partition has no $UsnJrnl (System Reserved), second works.
        let parts = fake_partitions(2);
        let (idx, value, skipped) = select_partition(&parts, PartitionSelect::Auto, |p| {
            if p.offset == parts[0].offset {
                bail!("read $UsnJrnl:$J: not found")
            } else {
                Ok("second")
            }
        })
        .unwrap();
        assert_eq!(idx, 1);
        assert_eq!(value, "second");
        assert_eq!(skipped.len(), 1);
        assert_eq!(skipped[0].index, 0);
        assert_eq!(skipped[0].offset, parts[0].offset);
        assert!(skipped[0].reason.contains("$UsnJrnl"));
    }

    #[test]
    fn auto_takes_first_partition_when_it_works() {
        let parts = fake_partitions(3);
        let mut attempts = 0;
        let (idx, _, skipped) = select_partition(&parts, PartitionSelect::Auto, |_| {
            attempts += 1;
            Ok(())
        })
        .unwrap();
        assert_eq!(idx, 0);
        assert!(skipped.is_empty());
        assert_eq!(attempts, 1);
    }

    #[test]
    fn auto_fails_listing_every_reason() {
        let parts = fake_partitions(2);
        let err = select_partition(&parts, PartitionSelect::Auto, |p| -> Result<()> {
            bail!("nope at {}", p.offset)
        })
        .expect_err("must fail");
        let msg = err.to_string();
        assert!(msg.contains("tried 2"), "{msg}");
        assert!(msg.contains("#0"), "{msg}");
        assert!(msg.contains("#1"), "{msg}");
        assert!(msg.contains("--list-partitions"), "{msg}");
    }

    #[test]
    fn explicit_index_does_not_fall_back() {
        let parts = fake_partitions(2);
        let mut seen = Vec::new();
        let err = select_partition(&parts, PartitionSelect::Index(0), |p| -> Result<()> {
            seen.push(p.offset);
            bail!("read $UsnJrnl:$J: not found")
        })
        .expect_err("must fail");
        assert_eq!(seen, vec![parts[0].offset]);
        let msg = err.to_string();
        assert!(msg.contains("#0"), "{msg}");
        assert!(msg.contains("$UsnJrnl"), "{msg}");
    }

    #[test]
    fn explicit_index_selects_that_partition() {
        let parts = fake_partitions(3);
        let (idx, offset, skipped) =
            select_partition(&parts, PartitionSelect::Index(2), |p| Ok(p.offset)).unwrap();
        assert_eq!(idx, 2);
        assert_eq!(offset, parts[2].offset);
        assert!(skipped.is_empty());
    }

    #[test]
    fn explicit_index_out_of_range_is_reported() {
        let parts = fake_partitions(2);
        let err =
            select_partition(&parts, PartitionSelect::Index(5), |_| Ok(())).expect_err("must fail");
        assert!(err
            .to_string()
            .contains("Partition index 5 out of range (found 2 NTFS partitions)"));

        let one = fake_partitions(1);
        let err =
            select_partition(&one, PartitionSelect::Index(1), |_| Ok(())).expect_err("must fail");
        assert!(err.to_string().contains("found 1 NTFS partition)"));
    }

    #[test]
    fn partition_select_from_option() {
        assert_eq!(PartitionSelect::from_option(None), PartitionSelect::Auto);
        assert_eq!(
            PartitionSelect::from_option(Some(3)),
            PartitionSelect::Index(3)
        );
    }

    #[test]
    fn partition_status_summaries() {
        assert_eq!(PartitionStatus::NotNtfs.summary(), "not NTFS");
        assert!(PartitionStatus::NoUsnJournal("missing".into())
            .summary()
            .contains("missing"));
        assert!(PartitionStatus::VolumeOpenFailed("bad".into())
            .summary()
            .contains("bad"));
        assert!(PartitionStatus::UsnJournal { bytes: 2_097_152 }
            .summary()
            .contains("2.0 MB"));
    }
}
