/// TLN (5-field pipe-delimited timeline) format output.
///
/// Format: `timestamp|source|host|user|description`
use std::io::Write;

use anyhow::Result;

use ntfs_core::rewind::ResolvedRecord;

/// Export resolved USN records to TLN (5-field pipe-delimited timeline) format.
pub fn export_tln<W: Write>(
    records: &[ResolvedRecord],
    files: Option<&crate::bodytimes::FileMap>,
    locations: Option<&crate::location::LocationMap>,
    events: Option<&crate::bodytimes::EventMap>,
    writer: &mut W,
) -> Result<()> {
    for resolved in records {
        let r = &resolved.record;
        let ts = r.timestamp.timestamp();
        let mut description = format!("USN: {} {}", r.reason, resolved.full_path);
        let file = files.and_then(|m| m.get(r.mft_entry, r.mft_sequence));
        let flags = events.and_then(|m| m.get(r.mft_entry, r.mft_sequence, r.usn));
        let mut details = Vec::new();
        if let Some(owner) = file.and_then(|f| f.owner.as_deref()) {
            details.push(format!("Owner {owner}"));
        }
        if let Some(status) = file.and_then(|f| f.clusters_allocated.as_deref()) {
            details.push(format!("ClustersAllocated {status}"));
        }
        if let Some(value) = file.and_then(|f| f.si_before_fn) {
            details.push(format!("SiBeforeFn {}", yes_no(value)));
        }
        if let Some(value) = flags.and_then(|f| f.entry_reused) {
            details.push(format!("EntryReused {}", yes_no(value)));
        }
        if let Some(value) = flags.and_then(|f| f.timestamp_conflict) {
            details.push(format!("TimestampConflict {}", yes_no(value)));
        }
        if let Some(location) = locations.and_then(|m| m.get(r.mft_entry, r.mft_sequence)) {
            let mut parts = Vec::new();
            if let Some(lcn) = location.first_lcn {
                parts.push(format!("LCN {lcn}"));
            }
            if let Some(volume) = location.volume_offset(locations.and_then(|m| m.cluster_size)) {
                parts.push(format!("vol {volume}"));
            }
            if let (Some(cluster), Some(partition)) = (
                locations.and_then(|m| m.cluster_size),
                locations.and_then(|m| m.partition_start),
            ) {
                if let Some(disk) = location.disk_offset(Some(cluster), Some(partition)) {
                    parts.push(format!("disk {disk}"));
                }
            }
            if location.size > 0 {
                parts.push(format!("size {}", location.size));
            }
            if !parts.is_empty() {
                description.push_str(&format!(" {}", parts.join(" ")));
            }
        }
        if !details.is_empty() {
            description.push(' ');
            description.push_str(&details.join(" "));
        }
        writeln!(writer, "{}|USN|||{}", ts, description)?;
    }

    fn yes_no(value: bool) -> &'static str {
        if value {
            "yes"
        } else {
            "no"
        }
    }
    writer.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::usn::{FileAttributes, UsnReason, UsnRecord};
    use chrono::{DateTime, TimeZone, Utc};
    use ntfs_core::mft::MftEntry;
    use ntfs_core::rewind::ResolvedRecord;

    fn make_record(
        filename: &str,
        full_path: &str,
        parent_path: &str,
        timestamp_secs: i64,
        reason: UsnReason,
    ) -> ResolvedRecord {
        ResolvedRecord {
            record: UsnRecord {
                mft_entry: 100,
                mft_sequence: 3,
                parent_mft_entry: 50,
                parent_mft_sequence: 1,
                usn: 12345,
                timestamp: DateTime::from_timestamp(timestamp_secs, 0).unwrap(),
                reason,
                filename: filename.into(),
                file_attributes: FileAttributes::ARCHIVE,
                source_info: 0,
                security_id: 0,
                major_version: 2,
            },
            full_path: full_path.into(),
            parent_path: parent_path.into(),
            source: ntfs_core::rewind::RecordSource::Allocated,
        }
    }

    #[test]
    fn test_tln_single_record() {
        let resolved = vec![make_record(
            "test.exe",
            ".\\temp\\test.exe",
            ".\\temp",
            1700000000,
            UsnReason::FILE_CREATE,
        )];
        let mut buf = Vec::new();
        export_tln(&resolved, None, None, None, &mut buf).unwrap();
        let output = String::from_utf8(buf).unwrap();
        let fields: Vec<&str> = output.trim().split('|').collect();
        assert_eq!(fields.len(), 5);
        assert_eq!(fields[0], "1700000000");
        assert_eq!(fields[1], "USN");
        assert_eq!(fields[2], "");
        assert_eq!(fields[3], "");
        assert_eq!(fields[4], "USN: FILE_CREATE .\\temp\\test.exe");
    }

    #[test]
    fn tln_description_includes_available_file_and_event_enrichment() {
        let mut old = make_record(
            "old.txt",
            ".\\old.txt",
            ".",
            1_700_000_000,
            UsnReason::FILE_DELETE,
        );
        old.record.mft_entry = 12;
        old.record.mft_sequence = 1;
        old.record.usn = 10;

        let mut current = make_record(
            "new.txt",
            ".\\new.txt",
            ".",
            1_700_000_100,
            UsnReason::FILE_CREATE,
        );
        current.record.mft_entry = 12;
        current.record.mft_sequence = 2;
        current.record.usn = 20;
        let rows = vec![old, current];
        let entries = vec![MftEntry {
            entry_number: 12,
            sequence_number: 2,
            filename: "new.txt".into(),
            parent_entry: 5,
            parent_sequence: 1,
            is_directory: false,
            is_in_use: true,
            si_created: Some(Utc.timestamp_opt(1_600_000_000, 0).unwrap()),
            si_modified: None,
            si_mft_modified: None,
            si_accessed: None,
            fn_created: Some(Utc.timestamp_opt(1_600_000_001, 0).unwrap()),
            fn_modified: None,
            fn_mft_modified: None,
            fn_accessed: None,
            full_path: ".\\new.txt".into(),
            file_size: 1,
            has_ads: false,
        }];
        let mut files = crate::bodytimes::FileMap::build(&entries);
        let file = files.get_mut(12, 2).unwrap();
        file.owner = Some("SYSTEM (S-1-5-18)".into());
        file.clusters_allocated = Some("all-clusters-free".into());
        let journal_records = rows
            .iter()
            .map(|row| row.record.clone())
            .collect::<Vec<_>>();
        let events = crate::bodytimes::EventMap::build(&rows, &journal_records, Some(&entries));
        let mut output = Vec::new();
        export_tln(&rows, Some(&files), None, Some(&events), &mut output).unwrap();
        let output = String::from_utf8(output).unwrap();
        assert!(output.contains("Owner SYSTEM (S-1-5-18)"));
        assert!(output.contains("ClustersAllocated all-clusters-free"));
        assert!(output.contains("SiBeforeFn yes"));
        assert!(output.contains("EntryReused yes"));
        assert!(output.contains("TimestampConflict yes"));
    }

    #[test]
    fn test_tln_multiple_records() {
        let resolved = vec![
            make_record(
                "a.txt",
                ".\\docs\\a.txt",
                ".\\docs",
                1700000000,
                UsnReason::FILE_CREATE,
            ),
            make_record(
                "b.log",
                ".\\logs\\b.log",
                ".\\logs",
                1700001000,
                UsnReason::DATA_EXTEND,
            ),
        ];
        let mut buf = Vec::new();
        export_tln(&resolved, None, None, None, &mut buf).unwrap();
        let output = String::from_utf8(buf).unwrap();
        let lines: Vec<&str> = output.trim().lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains("USN: FILE_CREATE .\\docs\\a.txt"));
        assert!(lines[1].contains("USN: DATA_EXTEND .\\logs\\b.log"));
    }

    #[test]
    fn test_tln_empty_input() {
        let resolved: Vec<ResolvedRecord> = vec![];
        let mut buf = Vec::new();
        export_tln(&resolved, None, None, None, &mut buf).unwrap();
        let output = String::from_utf8(buf).unwrap();
        assert!(output.is_empty());
    }

    /// A writer that fails after writing a specified number of bytes.
    struct FailWriter {
        remaining: usize,
    }

    impl std::io::Write for FailWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if self.remaining == 0 {
                return Err(std::io::Error::other("write failed"));
            }
            let n = buf.len().min(self.remaining);
            self.remaining -= n;
            Ok(n)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn test_tln_write_error_propagated() {
        let resolved = vec![make_record(
            "test.exe",
            ".\\temp\\test.exe",
            ".\\temp",
            1700000000,
            UsnReason::FILE_CREATE,
        )];
        let mut writer = FailWriter { remaining: 5 };
        let result = export_tln(&resolved, None, None, None, &mut writer);
        assert!(result.is_err());
    }

    #[test]
    fn test_tln_flush_on_success() {
        let resolved = vec![make_record(
            "a.txt",
            ".\\a.txt",
            ".\\",
            1700000000,
            UsnReason::FILE_CREATE,
        )];
        let mut writer = FailWriter { remaining: 1 << 20 };
        assert!(export_tln(&resolved, None, None, None, &mut writer).is_ok());
    }

    #[test]
    fn test_tln_write_error_immediate_fail() {
        // Writer that fails on the very first write attempt, ensuring the
        // writeln! formatting line (line 18) is covered when write_fmt fails
        // immediately without accepting any bytes.
        let resolved = vec![make_record(
            "test.exe",
            ".\\temp\\test.exe",
            ".\\temp",
            1700000000,
            UsnReason::FILE_CREATE,
        )];
        let mut writer = FailWriter { remaining: 0 };
        let result = export_tln(&resolved, None, None, None, &mut writer);
        assert!(result.is_err());
    }

    #[test]
    fn test_tln_verifies_reason_in_description() {
        // Ensure the writeln! line 19 is exercised with multiple reason flags
        let resolved = vec![make_record(
            "data.bin",
            ".\\root\\data.bin",
            ".\\root",
            1234567890,
            UsnReason::DATA_EXTEND | UsnReason::CLOSE,
        )];
        let mut buf = Vec::new();
        export_tln(&resolved, None, None, None, &mut buf).unwrap();
        let output = String::from_utf8(buf).unwrap();
        assert!(output.contains("1234567890|USN|||USN:"));
        assert!(output.contains(".\\root\\data.bin"));
    }

    #[test]
    fn test_tln_writeln_format_exact_line() {
        // Directly exercise the writeln! on line 18 and verify exact output format.
        // Uses a BufWriter to ensure the write path through write_fmt is fully covered.
        let resolved = vec![make_record(
            "payload.dll",
            ".\\Windows\\System32\\payload.dll",
            ".\\Windows\\System32",
            1600000000,
            UsnReason::FILE_DELETE,
        )];
        let mut buf = std::io::BufWriter::new(Vec::new());
        export_tln(&resolved, None, None, None, &mut buf).unwrap();
        let output = String::from_utf8(buf.into_inner().unwrap()).unwrap();
        assert_eq!(
            output.trim(),
            "1600000000|USN|||USN: FILE_DELETE .\\Windows\\System32\\payload.dll"
        );
    }
}
