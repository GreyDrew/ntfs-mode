//! Real-time USN Journal monitoring via FSCTL_READ_USN_JOURNAL.
//!
//! Provides a cross-platform abstraction layer for monitoring new journal entries.
//! The actual Windows FSCTL implementation lives behind a `cfg(target_os = "windows")` gate.

use std::{
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::Duration,
};

use anyhow::Result;

use crate::usn::{parse_usn_journal, UsnRecord};

// ─── Configuration ──────────────────────────────────────────────────────────

/// Configuration for the journal monitor.
pub struct MonitorConfig {
    /// How often to poll for new journal entries.
    pub poll_interval: Duration,
    /// Size of the read buffer in bytes.
    pub buffer_size: usize,
}

impl Default for MonitorConfig {
    fn default() -> Self {
        Self {
            poll_interval: Duration::from_millis(100),
            buffer_size: 64 * 1024, // 64 KB
        }
    }
}

// ─── Events ─────────────────────────────────────────────────────────────────

/// Events emitted by the journal monitor.
#[derive(Debug)]
pub enum MonitorEvent {
    /// A new USN record was parsed from the journal.
    NewRecord(UsnRecord),
    /// The journal has wrapped: USN went backward, indicating the journal
    /// was recycled or truncated.
    JournalWrap { old_usn: i64, new_usn: i64 },
    /// The journal was deleted and recreated with a different ID.
    JournalRecreated {
        old_journal_id: u64,
        new_journal_id: u64,
    },
    /// An error occurred while reading or parsing journal data.
    Error(String),
}

// ─── Journal data source trait ──────────────────────────────────────────────

/// Current journal identity and the earliest USN that can be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JournalState {
    pub journal_id: u64,
    pub first_readable_usn: i64,
}

/// One journal read and the cursor to use for the following read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JournalRead {
    pub bytes_read: usize,
    pub next_usn: i64,
}

/// Trait abstracting the journal data source. Allows mocking in tests
/// and swapping between live Windows FSCTL and offline replay.
pub trait JournalSource {
    /// Query the current journal identity and oldest readable USN.
    fn journal_state(&mut self) -> Result<JournalState>;

    /// Read journal data from `start_usn` and return the source's next cursor.
    fn read_from_usn(&mut self, start_usn: i64, buffer: &mut [u8]) -> Result<JournalRead>;
}

// ─── Monitor ────────────────────────────────────────────────────────────────

/// Monitors a USN journal for new entries by polling a `JournalSource`.
pub struct JournalMonitor<S: JournalSource> {
    config: MonitorConfig,
    source: S,
    next_usn: i64,
    last_usn: i64,
    journal_id: u64,
}

impl<S: JournalSource> JournalMonitor<S> {
    /// Create a new monitor with the given source and config.
    pub fn new(mut source: S, config: MonitorConfig) -> Result<Self> {
        let state = source.journal_state()?;
        Ok(Self {
            config,
            source,
            next_usn: state.first_readable_usn,
            last_usn: 0,
            journal_id: state.journal_id,
        })
    }

    /// Return the last USN that was processed.
    pub fn last_usn(&self) -> i64 {
        self.last_usn
    }

    /// Return the USN cursor for the next journal read.
    pub fn next_usn(&self) -> i64 {
        self.next_usn
    }

    /// Return a reference to the config.
    pub fn config(&self) -> &MonitorConfig {
        &self.config
    }

    /// Poll once for journal entries from the current cursor and return events.
    pub fn poll_once(&mut self) -> Vec<MonitorEvent> {
        let mut events = Vec::new();
        let state = match self.source.journal_state() {
            Ok(state) => state,
            Err(e) => {
                events.push(MonitorEvent::Error(e.to_string()));
                return events;
            }
        };

        if state.journal_id != self.journal_id {
            events.push(MonitorEvent::JournalRecreated {
                old_journal_id: self.journal_id,
                new_journal_id: state.journal_id,
            });
            self.journal_id = state.journal_id;
            self.next_usn = state.first_readable_usn;
            self.last_usn = 0;
        } else if self.next_usn < state.first_readable_usn {
            events.push(MonitorEvent::JournalWrap {
                old_usn: self.next_usn,
                new_usn: state.first_readable_usn,
            });
            self.next_usn = state.first_readable_usn;
        }

        let mut buffer = vec![0u8; self.config.buffer_size];

        let read = match self.source.read_from_usn(self.next_usn, &mut buffer) {
            Ok(read) => read,
            Err(e) => {
                events.push(MonitorEvent::Error(e.to_string()));
                return events;
            }
        };

        self.next_usn = read.next_usn;
        if read.bytes_read == 0 {
            return events;
        }

        let data = &buffer[..read.bytes_read];
        let records = match parse_usn_journal(data) {
            Ok(r) => r,
            Err(e) => {
                events.push(MonitorEvent::Error(e.to_string()));
                return events;
            }
        };

        for record in records {
            // Detect journal wrap: if a record's USN is less than our last_usn,
            // the journal has wrapped around.
            if record.usn < self.last_usn {
                events.push(MonitorEvent::JournalWrap {
                    old_usn: self.last_usn,
                    new_usn: record.usn,
                });
            }

            // Keep the highest record USN for status and wrap reporting.
            if record.usn > self.last_usn {
                self.last_usn = record.usn;
            }

            events.push(MonitorEvent::NewRecord(record));
        }

        events
    }

    /// Poll until `stop` is set, forwarding every event to `on_event`.
    ///
    /// Each poll is followed by the configured interval. Read and parse errors
    /// are forwarded as events and polling continues.
    pub fn run_until<F>(&mut self, stop: &AtomicBool, mut on_event: F)
    where
        F: FnMut(MonitorEvent),
    {
        while !stop.load(Ordering::Relaxed) {
            for event in self.poll_once() {
                on_event(event);
            }
            if !stop.load(Ordering::Relaxed) {
                thread::sleep(self.config.poll_interval);
            }
        }
    }
}

// ─── Windows implementation ─────────────────────────────────────────────────

#[cfg(target_os = "windows")]
pub mod windows;

// ─── Tests ──────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    // ── Mock journal source ─────────────────────────────────────────────

    /// A mock journal source that returns pre-built USN record bytes.
    struct MockJournalSource {
        /// Data to return on the next read_from_usn call.
        data: Vec<u8>,
        journal_id: u64,
        first_readable_usn: i64,
    }

    impl MockJournalSource {
        fn new(data: Vec<u8>, journal_id: u64) -> Self {
            Self::starting_at(data, journal_id, 0)
        }

        fn starting_at(data: Vec<u8>, journal_id: u64, first_readable_usn: i64) -> Self {
            Self {
                data,
                journal_id,
                first_readable_usn,
            }
        }

        fn empty() -> Self {
            Self::new(Vec::new(), 1)
        }
    }

    impl JournalSource for MockJournalSource {
        fn journal_state(&mut self) -> Result<JournalState> {
            Ok(JournalState {
                journal_id: self.journal_id,
                first_readable_usn: self.first_readable_usn,
            })
        }

        fn read_from_usn(&mut self, start_usn: i64, buffer: &mut [u8]) -> Result<JournalRead> {
            let data = std::mem::take(&mut self.data);
            let bytes_read = data.len().min(buffer.len());
            buffer[..bytes_read].copy_from_slice(&data[..bytes_read]);
            let next_usn = parse_usn_journal(&buffer[..bytes_read])?
                .iter()
                .map(|record| record.usn.saturating_add(1))
                .max()
                .unwrap_or(start_usn);
            Ok(JournalRead {
                bytes_read,
                next_usn,
            })
        }
    }

    // ── Helper: build a V2 record with a specific USN value ─────────────

    fn build_v2_record_with_usn(
        entry: u64,
        seq: u16,
        parent_entry: u64,
        parent_seq: u16,
        usn: i64,
        reason: u32,
        filename: &str,
    ) -> Vec<u8> {
        let name_utf16: Vec<u16> = filename.encode_utf16().collect();
        let name_bytes_len = name_utf16.len() * 2;
        let record_len = 0x3C + name_bytes_len;
        let aligned_len = (record_len + 7) & !7;
        let mut buf = vec![0u8; aligned_len];

        // Record length
        buf[0..4].copy_from_slice(&(record_len as u32).to_le_bytes());
        // Major version = 2
        buf[4..6].copy_from_slice(&2u16.to_le_bytes());
        // Minor version = 0
        buf[6..8].copy_from_slice(&0u16.to_le_bytes());
        // File reference
        let file_ref = entry | ((seq as u64) << 48);
        buf[0x08..0x10].copy_from_slice(&file_ref.to_le_bytes());
        // Parent reference
        let parent_ref = parent_entry | ((parent_seq as u64) << 48);
        buf[0x10..0x18].copy_from_slice(&parent_ref.to_le_bytes());
        // USN
        buf[0x18..0x20].copy_from_slice(&usn.to_le_bytes());
        // Timestamp: 2024-01-15 12:00:00 UTC
        let ts: i64 = 133500480000000000;
        buf[0x20..0x28].copy_from_slice(&ts.to_le_bytes());
        // Reason
        buf[0x28..0x2C].copy_from_slice(&reason.to_le_bytes());
        // Source info
        buf[0x2C..0x30].copy_from_slice(&0u32.to_le_bytes());
        // Security ID
        buf[0x30..0x34].copy_from_slice(&0u32.to_le_bytes());
        // File attributes (ARCHIVE)
        buf[0x34..0x38].copy_from_slice(&0x20u32.to_le_bytes());
        // Filename length
        buf[0x38..0x3A].copy_from_slice(&(name_bytes_len as u16).to_le_bytes());
        // Filename offset
        buf[0x3A..0x3C].copy_from_slice(&0x3Cu16.to_le_bytes());
        // Filename UTF-16LE
        for (i, &ch) in name_utf16.iter().enumerate() {
            let off = 0x3C + i * 2;
            buf[off..off + 2].copy_from_slice(&ch.to_le_bytes());
        }

        buf
    }

    // ── Tests ───────────────────────────────────────────────────────────

    #[test]
    fn test_monitor_config_defaults() {
        let config = MonitorConfig::default();
        assert_eq!(config.poll_interval, Duration::from_millis(100));
        assert_eq!(config.buffer_size, 64 * 1024);
    }

    #[test]
    fn test_monitor_config_custom() {
        let config = MonitorConfig {
            poll_interval: Duration::from_millis(500),
            buffer_size: 128 * 1024,
        };
        assert_eq!(config.poll_interval, Duration::from_millis(500));
        assert_eq!(config.buffer_size, 128 * 1024);
    }

    #[test]
    fn test_monitor_event_callback() {
        // Verify the event variants can be constructed.
        let record_data = build_v2_record_with_usn(100, 1, 5, 5, 1000, 0x100, "test.txt");
        let records = parse_usn_journal(&record_data).unwrap();
        assert_eq!(records.len(), 1);

        let new_record = MonitorEvent::NewRecord(records.into_iter().next().unwrap());
        assert!(matches!(new_record, MonitorEvent::NewRecord(_)));

        let wrap = MonitorEvent::JournalWrap {
            old_usn: 5000,
            new_usn: 100,
        };
        assert!(matches!(
            wrap,
            MonitorEvent::JournalWrap {
                old_usn: 5000,
                new_usn: 100
            }
        ));

        let error = MonitorEvent::Error("test error".to_string());
        assert!(matches!(error, MonitorEvent::Error(_)));

        let recreated = MonitorEvent::JournalRecreated {
            old_journal_id: 1,
            new_journal_id: 2,
        };
        assert!(matches!(recreated, MonitorEvent::JournalRecreated { .. }));
    }

    #[test]
    fn test_monitor_processes_new_data() {
        // Given a mock data source with two records, monitor should parse them.
        let mut data = Vec::new();
        data.extend_from_slice(&build_v2_record_with_usn(
            100,
            1,
            5,
            5,
            1000,
            0x100,
            "file1.txt",
        ));
        data.extend_from_slice(&build_v2_record_with_usn(
            200,
            1,
            5,
            5,
            2000,
            0x200,
            "file2.txt",
        ));

        let source = MockJournalSource::new(data, 1);
        let mut monitor = JournalMonitor::new(source, MonitorConfig::default()).unwrap();

        let events = monitor.poll_once();
        let new_records: Vec<_> = events
            .iter()
            .filter(|e| matches!(e, MonitorEvent::NewRecord(_)))
            .collect();
        assert_eq!(new_records.len(), 2);

        // Verify filenames
        if let MonitorEvent::NewRecord(ref r) = new_records[0] {
            assert_eq!(r.filename, "file1.txt");
        }
        if let MonitorEvent::NewRecord(ref r) = new_records[1] {
            assert_eq!(r.filename, "file2.txt");
        }
    }

    #[test]
    fn test_monitor_tracks_last_usn() {
        // The record high-water mark and next-read cursor are tracked separately.
        let mut data = Vec::new();
        data.extend_from_slice(&build_v2_record_with_usn(
            100, 1, 5, 5, 1000, 0x100, "a.txt",
        ));
        data.extend_from_slice(&build_v2_record_with_usn(
            200, 1, 5, 5, 5000, 0x200, "b.txt",
        ));

        let source = MockJournalSource::new(data, 1);
        let mut monitor = JournalMonitor::new(source, MonitorConfig::default()).unwrap();

        assert_eq!(monitor.last_usn(), 0);
        monitor.poll_once();
        assert_eq!(monitor.last_usn(), 5000);
        assert_eq!(monitor.next_usn(), 5001);
    }

    #[test]
    fn test_monitor_starts_at_oldest_readable_usn() {
        let source = MockJournalSource::starting_at(Vec::new(), 1, 1200);
        let monitor = JournalMonitor::new(source, MonitorConfig::default()).unwrap();

        assert_eq!(monitor.next_usn(), 1200);
    }

    #[test]
    fn test_monitor_restarts_when_journal_is_recreated() {
        let first = build_v2_record_with_usn(100, 1, 5, 5, 5000, 0x100, "before.txt");
        let source = MockJournalSource::new(first, 1);
        let mut monitor = JournalMonitor::new(source, MonitorConfig::default()).unwrap();
        monitor.poll_once();

        monitor.source.journal_id = 2;
        monitor.source.first_readable_usn = 100;
        monitor.source.data = build_v2_record_with_usn(300, 1, 5, 5, 200, 0x100, "after.txt");
        let events = monitor.poll_once();

        assert!(events.iter().any(|event| matches!(
            event,
            MonitorEvent::JournalRecreated {
                old_journal_id: 1,
                new_journal_id: 2
            }
        )));
        assert_eq!(monitor.next_usn(), 201);
        assert_eq!(monitor.last_usn(), 200);
    }

    #[test]
    fn test_monitor_detects_journal_wrap() {
        // When a record has a USN lower than last_usn, it indicates journal wrap.
        // First, set up a monitor that has already processed some records.
        let first_data = build_v2_record_with_usn(100, 1, 5, 5, 5000, 0x100, "before.txt");
        let source = MockJournalSource::new(first_data, 1);
        let mut monitor = JournalMonitor::new(source, MonitorConfig::default()).unwrap();
        monitor.poll_once();
        assert_eq!(monitor.last_usn(), 5000);

        // Now feed data with a lower USN (journal wrapped).
        let wrap_data = build_v2_record_with_usn(300, 1, 5, 5, 100, 0x100, "wrapped.txt");
        monitor.source = MockJournalSource::new(wrap_data, 1);
        let events = monitor.poll_once();

        let wraps: Vec<_> = events
            .iter()
            .filter(|e| matches!(e, MonitorEvent::JournalWrap { .. }))
            .collect();
        assert_eq!(wraps.len(), 1);

        if let MonitorEvent::JournalWrap { old_usn, new_usn } = wraps[0] {
            assert_eq!(*old_usn, 5000);
            assert_eq!(*new_usn, 100);
        } else {
            panic!("Expected JournalWrap event");
        }
    }

    #[test]
    fn test_monitor_handles_empty_read() {
        // No new data means no events.
        let source = MockJournalSource::empty();
        let mut monitor = JournalMonitor::new(source, MonitorConfig::default()).unwrap();

        let events = monitor.poll_once();
        assert!(events.is_empty());
    }

    #[test]
    fn test_monitor_config_accessor() {
        let config = MonitorConfig {
            poll_interval: Duration::from_millis(250),
            buffer_size: 32 * 1024,
        };
        let source = MockJournalSource::empty();
        let monitor = JournalMonitor::new(source, config).unwrap();
        assert_eq!(monitor.config().poll_interval, Duration::from_millis(250));
        assert_eq!(monitor.config().buffer_size, 32 * 1024);
    }

    #[test]
    fn test_run_until_honors_stop_signal() {
        let data = build_v2_record_with_usn(100, 1, 5, 5, 1000, 0x100, "file.txt");
        let source = MockJournalSource::new(data, 1);
        let mut monitor = JournalMonitor::new(source, MonitorConfig::default()).unwrap();
        let stop = AtomicBool::new(false);
        let mut seen = 0;

        monitor.run_until(&stop, |event| {
            if matches!(event, MonitorEvent::NewRecord(_)) {
                seen += 1;
                stop.store(true, Ordering::Relaxed);
            }
        });

        assert_eq!(seen, 1);
    }

    /// A mock journal source that returns an error.
    struct ErrorJournalSource;

    impl JournalSource for ErrorJournalSource {
        fn journal_state(&mut self) -> Result<JournalState> {
            Ok(JournalState {
                journal_id: 42,
                first_readable_usn: 0,
            })
        }

        fn read_from_usn(&mut self, _start_usn: i64, _buffer: &mut [u8]) -> Result<JournalRead> {
            anyhow::bail!("Mock read error")
        }
    }

    #[test]
    fn test_monitor_handles_read_error() {
        let source = ErrorJournalSource;
        let mut monitor = JournalMonitor::new(source, MonitorConfig::default()).unwrap();

        let events = monitor.poll_once();
        assert_eq!(events.len(), 1);
        assert!(matches!(&events[0], MonitorEvent::Error(_)));
    }

    #[test]
    fn test_monitor_skips_unknown_record_versions() {
        let mut garbage = vec![0xFFu8; 128];
        garbage[0..4].copy_from_slice(&(0x40u32).to_le_bytes());
        garbage[4..6].copy_from_slice(&99u16.to_le_bytes());
        let source = MockJournalSource::new(garbage, 42);
        let mut monitor = JournalMonitor::new(source, MonitorConfig::default()).unwrap();

        assert!(monitor.poll_once().is_empty());
    }

    #[test]
    fn test_monitor_last_usn_not_updated_on_wrap() {
        // When journal wraps, the new USN is lower than last_usn
        // last_usn should NOT decrease (it tracks highest seen)
        let first_data = build_v2_record_with_usn(100, 1, 5, 5, 5000, 0x100, "before.txt");
        let source = MockJournalSource::new(first_data, 1);
        let mut monitor = JournalMonitor::new(source, MonitorConfig::default()).unwrap();
        monitor.poll_once();
        assert_eq!(monitor.last_usn(), 5000);

        // Feed wrapped data with USN=100
        let wrap_data = build_v2_record_with_usn(300, 1, 5, 5, 100, 0x100, "wrapped.txt");
        monitor.source = MockJournalSource::new(wrap_data, 1);
        monitor.poll_once();
        // last_usn should remain at 5000 since 100 < 5000
        assert_eq!(monitor.last_usn(), 5000);
    }
}
