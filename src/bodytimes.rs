// Copyright 2026 Midg.Inc Forensics. Licensed under the Apache License, Version 2.0.
use std::collections::HashMap;

use chrono::{DateTime, Utc};
use ntfs_core::mft::MftEntry;
use ntfs_core::rewind::ResolvedRecord;
use ntfs_core::usn::UsnRecord;

#[derive(Debug, Clone, Default)]
pub struct BodyTimes {
    pub file_size: u64,
    pub si_created: Option<DateTime<Utc>>,
    pub si_modified: Option<DateTime<Utc>>,
    pub si_mft_modified: Option<DateTime<Utc>>,
    pub si_accessed: Option<DateTime<Utc>>,
    pub si_before_fn: Option<bool>,
    pub has_ads: bool,
    pub in_use: bool,
    pub owner: Option<String>,
    pub clusters_allocated: Option<String>,
}

#[derive(Debug, Default)]
pub struct FileMap {
    rows: HashMap<(u64, u16), BodyTimes>,
}

impl FileMap {
    pub fn build(entries: &[MftEntry]) -> Self {
        let mut rows = HashMap::new();
        for entry in entries {
            rows.insert(
                (entry.entry_number, entry.sequence_number),
                BodyTimes {
                    file_size: entry.file_size,
                    si_created: entry.si_created,
                    si_modified: entry.si_modified,
                    si_mft_modified: entry.si_mft_modified,
                    si_accessed: entry.si_accessed,
                    si_before_fn: entry.fn_created.zip(entry.si_created).map(
                        |(fn_created, si_created)| {
                            si_created < fn_created
                                || entry
                                    .si_modified
                                    .is_some_and(|si_modified| si_modified < fn_created)
                        },
                    ),
                    has_ads: entry.has_ads,
                    in_use: entry.is_in_use,
                    ..BodyTimes::default()
                },
            );
        }
        Self { rows }
    }

    pub fn get(&self, entry: u64, sequence: u16) -> Option<&BodyTimes> {
        self.rows.get(&(entry, sequence))
    }

    pub(crate) fn get_mut(&mut self, entry: u64, sequence: u16) -> Option<&mut BodyTimes> {
        self.rows.get_mut(&(entry, sequence))
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct EventFlags {
    pub entry_reused: Option<bool>,
    pub timestamp_conflict: Option<bool>,
}

#[derive(Debug, Default)]
pub struct EventMap {
    rows: HashMap<(u64, u16, i64), EventFlags>,
}

impl EventMap {
    pub fn build(
        records: &[ResolvedRecord],
        journal_records: &[UsnRecord],
        mft_entries: Option<&[MftEntry]>,
    ) -> Self {
        let mut map = Self::default();
        for resolved in records {
            let record = &resolved.record;
            let timestamp_conflict = mft_entries
                .and_then(|entries| {
                    entries.iter().find(|entry| {
                        entry.entry_number == record.mft_entry
                            && entry.sequence_number == record.mft_sequence
                            && entry.si_created.is_some()
                    })
                })
                .filter(|_| {
                    record
                        .reason
                        .contains(ntfs_core::usn::UsnReason::FILE_CREATE)
                })
                .map(|_| false);
            map.rows.insert(
                (record.mft_entry, record.mft_sequence, record.usn),
                EventFlags {
                    entry_reused: Some(false),
                    timestamp_conflict,
                },
            );
        }

        let correlation = ntfs_forensic::correlation::CorrelationEngine::new();
        for reuse in correlation.detect_entry_reuse(journal_records) {
            for resolved in records.iter().filter(|resolved| {
                resolved.record.mft_entry == reuse.mft_entry
                    && resolved.record.mft_sequence == reuse.new_sequence
                    && resolved.record.timestamp == reuse.reuse_timestamp
            }) {
                if let Some(flags) = map.rows.get_mut(&(
                    resolved.record.mft_entry,
                    resolved.record.mft_sequence,
                    resolved.record.usn,
                )) {
                    flags.entry_reused = Some(true);
                }
            }
        }

        if let Some(entries) = mft_entries {
            for conflict in correlation.find_timestamp_conflicts(journal_records, entries) {
                for resolved in records.iter().filter(|resolved| {
                    let record = &resolved.record;
                    record.mft_entry == conflict.mft_entry
                        && record.timestamp == conflict.usn_timestamp
                        && record
                            .reason
                            .contains(ntfs_core::usn::UsnReason::FILE_CREATE)
                        && entries.iter().any(|entry| {
                            entry.entry_number == record.mft_entry
                                && entry.sequence_number == record.mft_sequence
                                && entry.filename == conflict.filename
                                && entry.si_created == Some(conflict.si_timestamp)
                        })
                }) {
                    if let Some(flags) = map.rows.get_mut(&(
                        resolved.record.mft_entry,
                        resolved.record.mft_sequence,
                        resolved.record.usn,
                    )) {
                        flags.timestamp_conflict = Some(true);
                    }
                }
            }
        }
        map
    }

    pub fn get(&self, entry: u64, sequence: u16, usn: i64) -> Option<&EventFlags> {
        self.rows.get(&(entry, sequence, usn))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::usn::{FileAttributes, UsnReason, UsnRecord};
    use chrono::TimeZone;
    use ntfs_core::mft::MftEntry;
    use ntfs_core::rewind::RecordSource;

    fn event(sequence: u16, usn: i64, timestamp: i64, reason: UsnReason) -> ResolvedRecord {
        ResolvedRecord {
            record: UsnRecord {
                mft_entry: 12,
                mft_sequence: sequence,
                parent_mft_entry: 5,
                parent_mft_sequence: 1,
                usn,
                timestamp: Utc.timestamp_opt(timestamp, 0).unwrap(),
                reason,
                filename: format!("file-{sequence}.txt"),
                file_attributes: FileAttributes::ARCHIVE,
                source_info: 0,
                security_id: 7,
                major_version: 2,
            },
            full_path: format!(".\\file-{sequence}.txt"),
            parent_path: ".".into(),
            source: RecordSource::Allocated,
        }
    }

    #[test]
    fn flags_correlate_reuse_and_timestamp_conflict_to_the_new_event() {
        let rows = vec![
            event(1, 10, 1_700_000_000, UsnReason::FILE_DELETE),
            event(2, 20, 1_700_000_100, UsnReason::FILE_CREATE),
        ];
        let mft = vec![MftEntry {
            entry_number: 12,
            sequence_number: 2,
            filename: "file-2.txt".into(),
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
            full_path: ".\\file-2.txt".into(),
            file_size: 1,
            has_ads: false,
        }];
        let journal_records: Vec<_> = rows.iter().map(|row| row.record.clone()).collect();
        let flags = EventMap::build(&rows, &journal_records, Some(&mft));
        let old = flags.get(12, 1, 10).unwrap();
        assert_eq!(old.entry_reused, Some(false));
        assert_eq!(old.timestamp_conflict, None);
        let new = flags.get(12, 2, 20).unwrap();
        assert_eq!(new.entry_reused, Some(true));
        assert_eq!(new.timestamp_conflict, Some(true));
    }

    #[test]
    fn file_map_marks_si_before_fn_using_the_mft_times() {
        let entry = MftEntry {
            entry_number: 12,
            sequence_number: 2,
            filename: "file.txt".into(),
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
            full_path: ".\\file.txt".into(),
            file_size: 1,
            has_ads: false,
        };
        let files = FileMap::build(&[entry]);
        assert_eq!(files.get(12, 2).unwrap().si_before_fn, Some(true));
    }
}
