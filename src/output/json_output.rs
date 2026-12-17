use std::io::Write;

use anyhow::Result;
use serde::Serialize;

use ntfs_core::rewind::ResolvedRecord;

#[derive(Serialize)]
struct JsonRecord {
    filename: String,
    parent_path: String,
    extension: String,
    entry_number: u64,
    sequence_number: u16,
    in_use: Option<bool>,
    file_size: Option<u64>,
    si_created: Option<String>,
    si_modified: Option<String>,
    si_mft_modified: Option<String>,
    si_accessed: Option<String>,
    file_attributes: String,
    has_ads: Option<bool>,
    security_id: u32,
    owner: Option<String>,
    #[serde(flatten)]
    location: Option<JsonLocation>,
    clusters_allocated: Option<String>,
    si_before_fn: Option<bool>,
    entry_reused: Option<bool>,
    timestamp: String,
    usn: i64,
    reasons: String,
    source_info: u32,
    source: &'static str,
    parent_entry_number: u64,
    parent_sequence_number: u16,
    timestamp_conflict: Option<bool>,
    full_path: String,
    major_version: u16,
}

/// Location fields; empty values are `null`, never a guess.
#[derive(Serialize)]
struct JsonLocation {
    data_kind: Option<&'static str>,
    first_lcn: Option<u64>,
    run_count: Option<u32>,
    clusters: Option<u64>,
    volume_offset: Option<u64>,
    disk_offset: Option<u64>,
    runs: Option<String>,
    runs_incomplete: Option<bool>,
    mft_record_volume_offset: Option<u64>,
}

fn json_location(map: &crate::location::LocationMap, entry: u64, seq: u16) -> JsonLocation {
    let record_offset = map.mft_record_volume_offset(entry);
    match map.get(entry, seq) {
        None => JsonLocation {
            data_kind: None,
            first_lcn: None,
            run_count: None,
            clusters: None,
            volume_offset: None,
            disk_offset: None,
            runs: None,
            runs_incomplete: None,
            mft_record_volume_offset: record_offset,
        },
        Some(l) => JsonLocation {
            data_kind: Some(l.kind.label()),
            first_lcn: l.first_lcn,
            run_count: Some(l.run_count),
            clusters: Some(l.clusters),
            volume_offset: l.volume_offset(map.cluster_size),
            disk_offset: l.disk_offset(map.cluster_size, map.partition_start),
            runs: Some(l.runs_text()),
            runs_incomplete: Some(l.incomplete),
            mft_record_volume_offset: record_offset,
        },
    }
}

/// Export resolved USN records to JSON Lines (one JSON object per line).
pub fn export_jsonl<W: Write>(records: &[ResolvedRecord], writer: &mut W) -> Result<()> {
    export_jsonl_with_maps(records, None, None, None, writer)
}

/// Like [`export_jsonl`], with the data-location fields added when `locations` is given.
pub fn export_jsonl_with_location<W: Write>(
    records: &[ResolvedRecord],
    locations: Option<&crate::location::LocationMap>,
    writer: &mut W,
) -> Result<()> {
    export_jsonl_with_maps(records, None, locations, None, writer)
}

pub fn export_jsonl_with_maps<W: Write>(
    records: &[ResolvedRecord],
    files: Option<&crate::bodytimes::FileMap>,
    locations: Option<&crate::location::LocationMap>,
    events: Option<&crate::bodytimes::EventMap>,
    writer: &mut W,
) -> Result<()> {
    for resolved in records {
        let r = &resolved.record;
        let extension = r
            .filename
            .rsplit('.')
            .next()
            .filter(|ext| ext.len() < r.filename.len())
            .unwrap_or("")
            .to_string();
        let file = files.and_then(|m| m.get(r.mft_entry, r.mft_sequence));
        let flags = events.and_then(|m| m.get(r.mft_entry, r.mft_sequence, r.usn));
        let fmt = |dt: Option<chrono::DateTime<chrono::Utc>>| {
            dt.map(|d| d.to_rfc3339_opts(chrono::SecondsFormat::Nanos, true))
        };

        let json_rec = JsonRecord {
            filename: r.filename.clone(),
            parent_path: resolved.parent_path.clone(),
            extension,
            entry_number: r.mft_entry,
            sequence_number: r.mft_sequence,
            in_use: file.map(|f| f.in_use),
            file_size: file.map(|f| f.file_size),
            si_created: file.and_then(|f| fmt(f.si_created)),
            si_modified: file.and_then(|f| fmt(f.si_modified)),
            si_mft_modified: file.and_then(|f| fmt(f.si_mft_modified)),
            si_accessed: file.and_then(|f| fmt(f.si_accessed)),
            file_attributes: r.file_attributes.to_string(),
            has_ads: file.map(|f| f.has_ads),
            security_id: r.security_id,
            owner: file.and_then(|f| f.owner.clone()),
            location: locations.map(|m| json_location(m, r.mft_entry, r.mft_sequence)),
            clusters_allocated: file.and_then(|f| f.clusters_allocated.clone()),
            si_before_fn: file.and_then(|f| f.si_before_fn),
            entry_reused: flags.and_then(|f| f.entry_reused),
            timestamp: r
                .timestamp
                .to_rfc3339_opts(chrono::SecondsFormat::Nanos, true),
            usn: r.usn,
            reasons: r.reason.to_string(),
            source_info: r.source_info,
            source: resolved.source.as_str(),
            parent_entry_number: r.parent_mft_entry,
            parent_sequence_number: r.parent_mft_sequence,
            timestamp_conflict: flags.and_then(|f| f.timestamp_conflict),
            full_path: resolved.full_path.clone(),
            major_version: r.major_version,
        };

        serde_json::to_writer(&mut *writer, &json_rec)?;
        writeln!(writer)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::usn::{FileAttributes, UsnReason, UsnRecord};
    use chrono::DateTime;
    use ntfs_core::mft::MftEntry;
    use ntfs_core::rewind::ResolvedRecord;

    #[test]
    fn location_fields_appear_only_with_a_map() {
        let record = UsnRecord {
            mft_entry: 100,
            mft_sequence: 3,
            parent_mft_entry: 50,
            parent_mft_sequence: 1,
            usn: 1,
            timestamp: DateTime::from_timestamp(1700000000, 0).unwrap(),
            reason: UsnReason::FILE_CREATE,
            filename: "a.exe".into(),
            file_attributes: FileAttributes::ARCHIVE,
            source_info: 0,
            security_id: 0,
            major_version: 2,
        };
        let resolved = vec![ResolvedRecord {
            record,
            full_path: ".\\a.exe".into(),
            parent_path: ".".into(),
            source: ntfs_core::rewind::RecordSource::Allocated,
        }];
        let mut plain = Vec::new();
        export_jsonl(&resolved, &mut plain).unwrap();
        assert!(!String::from_utf8(plain).unwrap().contains("first_lcn"));
        let map = crate::location::LocationMap::default();
        let mft_entries = vec![MftEntry {
            entry_number: 100,
            sequence_number: 3,
            filename: "a.exe".into(),
            parent_entry: 50,
            parent_sequence: 1,
            is_directory: false,
            is_in_use: true,
            si_created: Some(DateTime::from_timestamp(1600000000, 0).unwrap()),
            si_modified: None,
            si_mft_modified: None,
            si_accessed: None,
            fn_created: Some(DateTime::from_timestamp(1600000001, 0).unwrap()),
            fn_modified: None,
            fn_mft_modified: None,
            fn_accessed: None,
            full_path: ".\\a.exe".into(),
            file_size: 1,
            has_ads: false,
        }];
        let mut files = crate::bodytimes::FileMap::build(&mft_entries);
        let file = files.get_mut(100, 3).unwrap();
        file.owner = Some("SYSTEM (S-1-5-18)".into());
        file.clusters_allocated = Some("all-clusters-free".into());
        let journal_records = resolved
            .iter()
            .map(|row| row.record.clone())
            .collect::<Vec<_>>();
        let events =
            crate::bodytimes::EventMap::build(&resolved, &journal_records, Some(&mft_entries));
        let mut with = Vec::new();
        export_jsonl_with_maps(
            &resolved,
            Some(&files),
            Some(&map),
            Some(&events),
            &mut with,
        )
        .unwrap();
        let v: serde_json::Value =
            serde_json::from_str(String::from_utf8(with).unwrap().trim()).unwrap();
        assert!(v["first_lcn"].is_null() && v.get("first_lcn").is_some());
        assert_eq!(v["filename"], "a.exe");
        assert_eq!(v["security_id"], 0);
        assert_eq!(v["owner"], "SYSTEM (S-1-5-18)");
        assert_eq!(v["clusters_allocated"], "all-clusters-free");
        assert_eq!(v["si_before_fn"], true);
        assert_eq!(v["entry_reused"], false);
        assert_eq!(v["timestamp_conflict"], true);
    }

    #[test]
    fn test_jsonl_export() {
        let record = UsnRecord {
            mft_entry: 100,
            mft_sequence: 3,
            parent_mft_entry: 50,
            parent_mft_sequence: 1,
            usn: 12345,
            timestamp: DateTime::from_timestamp(1700000000, 0).unwrap(),
            reason: UsnReason::FILE_CREATE,
            filename: "test.exe".into(),
            file_attributes: FileAttributes::ARCHIVE,
            source_info: 0,
            security_id: 0,
            major_version: 2,
        };
        let resolved = vec![ResolvedRecord {
            record,
            full_path: ".\\temp\\test.exe".into(),
            parent_path: ".\\temp".into(),
            source: ntfs_core::rewind::RecordSource::Allocated,
        }];
        let mut buf = Vec::new();
        export_jsonl(&resolved, &mut buf).unwrap();
        let output = String::from_utf8(buf).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(output.trim()).unwrap();
        assert_eq!(parsed["filename"], "test.exe");
        assert_eq!(parsed["full_path"], ".\\temp\\test.exe");
        assert_eq!(parsed["source"], "allocated");
    }
}
