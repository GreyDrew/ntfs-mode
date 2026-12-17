use std::io::Write;

use anyhow::Result;

use ntfs_core::rewind::ResolvedRecord;

/// Export resolved USN records to CSV.
///
/// Compatible with MFTECmd CSV format for interoperability.
pub fn export_csv<W: Write>(
    records: &[ResolvedRecord],
    files: Option<&crate::bodytimes::FileMap>,
    locations: Option<&crate::location::LocationMap>,
    events: Option<&crate::bodytimes::EventMap>,
    writer: &mut W,
) -> Result<()> {
    let mut wtr = csv::Writer::from_writer(writer);
    let mut header = vec![
        "FileName",
        "ParentPath",
        "Extension",
        "Entry",
        "Sequence",
        "InUse",
        "FileSize",
        "SiCreated",
        "SiModified",
        "SiMftModified",
        "SiAccessed",
        "Attributes",
        "HasAds",
        "SecurityId",
        "Owner",
    ];
    header.extend(crate::location::COLUMNS);
    header.extend([
        "ClustersAllocated",
        "SiBeforeFn",
        "EntryReused",
        "Timestamp",
        "Usn",
        "Reasons",
        "Source",
        "ParentEntry",
        "ParentSequence",
        "TimestampConflict",
    ]);
    wtr.write_record(&header)?;

    for resolved in records {
        let r = &resolved.record;
        let extension = r
            .filename
            .rsplit('.')
            .next()
            .filter(|ext| ext.len() < r.filename.len())
            .unwrap_or("");

        let fmt = |dt: Option<chrono::DateTime<chrono::Utc>>| {
            dt.map_or_else(String::new, |d| {
                d.to_rfc3339_opts(chrono::SecondsFormat::Nanos, true)
            })
        };
        let file = files.and_then(|m| m.get(r.mft_entry, r.mft_sequence));
        let mut row = vec![
            r.filename.clone(),
            resolved.parent_path.clone(),
            extension.to_string(),
            r.mft_entry.to_string(),
            r.mft_sequence.to_string(),
            file.map_or_else(String::new, |f| {
                if f.in_use {
                    "yes".into()
                } else {
                    "no".into()
                }
            }),
            file.map_or_else(String::new, |f| f.file_size.to_string()),
            file.map_or_else(String::new, |f| fmt(f.si_created)),
            file.map_or_else(String::new, |f| fmt(f.si_modified)),
            file.map_or_else(String::new, |f| fmt(f.si_mft_modified)),
            file.map_or_else(String::new, |f| fmt(f.si_accessed)),
            r.file_attributes.to_string(),
            file.map_or_else(String::new, |f| {
                if f.has_ads {
                    "yes".into()
                } else {
                    "no".into()
                }
            }),
            r.security_id.to_string(),
            file.and_then(|f| f.owner.clone()).unwrap_or_default(),
        ];
        if let Some(map) = locations {
            row.extend(map.cells(r.mft_entry, r.mft_sequence));
        } else {
            row.extend(std::iter::repeat_n(
                String::new(),
                crate::location::COLUMNS.len(),
            ));
        }
        row.extend([
            file.and_then(|f| f.clusters_allocated.clone())
                .unwrap_or_default(),
            file.and_then(|f| f.si_before_fn)
                .map_or_else(String::new, yes_no),
            events
                .and_then(|m| m.get(r.mft_entry, r.mft_sequence, r.usn))
                .and_then(|flags| flags.entry_reused)
                .map_or_else(String::new, yes_no),
            r.timestamp
                .to_rfc3339_opts(chrono::SecondsFormat::Nanos, true),
            r.usn.to_string(),
            r.reason.to_string(),
            resolved.source.as_str().to_string(),
            r.parent_mft_entry.to_string(),
            r.parent_mft_sequence.to_string(),
            events
                .and_then(|m| m.get(r.mft_entry, r.mft_sequence, r.usn))
                .and_then(|flags| flags.timestamp_conflict)
                .map_or_else(String::new, yes_no),
        ]);
        wtr.write_record(&row)?;
    }

    fn yes_no(value: bool) -> String {
        if value { "yes" } else { "no" }.to_string()
    }

    wtr.flush()?;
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
    fn test_csv_export_header() {
        let records: Vec<ResolvedRecord> = vec![];
        let mut buf = Vec::new();
        export_csv(&records, None, None, None, &mut buf).unwrap();
        let output = String::from_utf8(buf).unwrap();
        assert!(output.starts_with("FileName,ParentPath,Extension,Entry,Sequence,InUse"));
        assert!(output.contains("ParentPath"));
        assert!(output.contains("FileName"));
    }

    #[test]
    fn location_columns_are_added_only_when_a_map_is_given() {
        let mut buf = Vec::new();
        export_csv(
            &[],
            None,
            Some(&crate::location::LocationMap::default()),
            None,
            &mut buf,
        )
        .unwrap();
        let with = String::from_utf8(buf).unwrap();
        assert!(with.starts_with("FileName,ParentPath,Extension,Entry"));
        assert!(with.contains("MftRecordVolumeOffset,ClustersAllocated"));
        assert!(with.trim_end().ends_with("TimestampConflict"));
        let mut buf = Vec::new();
        export_csv(&[], None, None, None, &mut buf).unwrap();
        assert!(String::from_utf8(buf)
            .unwrap()
            .trim_end()
            .ends_with("TimestampConflict"));
    }

    #[test]
    fn test_csv_export_record() {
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
            full_path: ".\\Users\\test.exe".into(),
            parent_path: ".\\Users".into(),
            source: ntfs_core::rewind::RecordSource::Allocated,
        }];
        let mut buf = Vec::new();
        let mft_entries = vec![MftEntry {
            entry_number: 100,
            sequence_number: 3,
            filename: "test.exe".into(),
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
            full_path: ".\\Users\\test.exe".into(),
            file_size: 42,
            has_ads: true,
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
        export_csv(&resolved, Some(&files), None, Some(&events), &mut buf).unwrap();
        let output = String::from_utf8(buf).unwrap();
        assert!(output.contains("test.exe"));
        assert!(output.contains(".\\Users"));
        assert!(output.contains("FILE_CREATE"));
        let mut reader = csv::Reader::from_reader(output.as_bytes());
        let headers = reader.headers().unwrap().clone();
        let row = reader.records().next().unwrap().unwrap();
        let value = |name: &str| {
            row.get(headers.iter().position(|h| h == name).unwrap())
                .unwrap()
        };
        assert_eq!(value("SecurityId"), "0");
        assert_eq!(value("Owner"), "SYSTEM (S-1-5-18)");
        assert_eq!(value("ClustersAllocated"), "all-clusters-free");
        assert_eq!(value("SiBeforeFn"), "yes");
        assert_eq!(value("EntryReused"), "no");
        assert_eq!(value("TimestampConflict"), "yes");
    }
}
