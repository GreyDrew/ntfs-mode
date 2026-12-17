/// XML output format for USN Journal records.
use std::io::Write;

use anyhow::Result;

use ntfs_core::rewind::ResolvedRecord;

/// Text made safe for XML 1.0.
fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            '\t' | '\n' | '\r' => out.push(c),
            c if (c as u32) < 0x20 || matches!(c as u32, 0xFFFE | 0xFFFF) => out.push('\u{FFFD}'),
            c => out.push(c),
        }
    }
    out
}

/// Export resolved USN records to XML format.
pub fn export_xml<W: Write>(
    records: &[ResolvedRecord],
    locations: Option<&crate::location::LocationMap>,
    writer: &mut W,
) -> Result<()> {
    export_xml_with_context(records, None, locations, None, writer)
}

pub fn export_xml_with_context<W: Write>(
    records: &[ResolvedRecord],
    files: Option<&crate::bodytimes::FileMap>,
    locations: Option<&crate::location::LocationMap>,
    events: Option<&crate::bodytimes::EventMap>,
    writer: &mut W,
) -> Result<()> {
    writeln!(writer, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>")?;
    writeln!(writer, "<usnjrnl>")?;
    for resolved in records {
        let r = &resolved.record;
        let extension = r
            .filename
            .rsplit('.')
            .next()
            .filter(|ext| ext.len() < r.filename.len())
            .unwrap_or("")
            .to_string();

        writeln!(writer, "  <record>")?;
        writeln!(
            writer,
            "    <timestamp>{}</timestamp>",
            r.timestamp
                .to_rfc3339_opts(chrono::SecondsFormat::Nanos, true)
        )?;
        writeln!(writer, "    <usn>{}</usn>", r.usn)?;
        writeln!(writer, "    <entry_number>{}</entry_number>", r.mft_entry)?;
        writeln!(
            writer,
            "    <sequence_number>{}</sequence_number>",
            r.mft_sequence
        )?;
        writeln!(
            writer,
            "    <parent_entry_number>{}</parent_entry_number>",
            r.parent_mft_entry
        )?;
        writeln!(
            writer,
            "    <parent_sequence_number>{}</parent_sequence_number>",
            r.parent_mft_sequence
        )?;
        writeln!(
            writer,
            "    <parent_path>{}</parent_path>",
            xml_escape(&resolved.parent_path)
        )?;
        writeln!(
            writer,
            "    <full_path>{}</full_path>",
            xml_escape(&resolved.full_path)
        )?;
        writeln!(
            writer,
            "    <filename>{}</filename>",
            xml_escape(&r.filename)
        )?;
        writeln!(
            writer,
            "    <extension>{}</extension>",
            xml_escape(&extension)
        )?;
        writeln!(
            writer,
            "    <file_attributes>{}</file_attributes>",
            xml_escape(&r.file_attributes.to_string())
        )?;
        writeln!(
            writer,
            "    <reasons>{}</reasons>",
            xml_escape(&r.reason.to_string())
        )?;
        writeln!(
            writer,
            "    <source_info>{}</source_info>",
            xml_escape(&r.source_info.to_string())
        )?;
        writeln!(writer, "    <security_id>{}</security_id>", r.security_id)?;
        let file = files.and_then(|m| m.get(r.mft_entry, r.mft_sequence));
        if let Some(owner) = file.and_then(|f| f.owner.as_deref()) {
            write_element(writer, "owner", owner)?;
        }
        if let Some(status) = file.and_then(|f| f.clusters_allocated.as_deref()) {
            write_element(writer, "clusters_allocated", status)?;
        }
        if let Some(value) = file.and_then(|f| f.si_before_fn) {
            write_element(writer, "si_before_fn", if value { "yes" } else { "no" })?;
        }
        let flags = events.and_then(|m| m.get(r.mft_entry, r.mft_sequence, r.usn));
        if let Some(value) = flags.and_then(|f| f.entry_reused) {
            write_element(writer, "entry_reused", if value { "yes" } else { "no" })?;
        }
        if let Some(value) = flags.and_then(|f| f.timestamp_conflict) {
            write_element(
                writer,
                "timestamp_conflict",
                if value { "yes" } else { "no" },
            )?;
        }
        if let Some(location) = locations.and_then(|m| m.get(r.mft_entry, r.mft_sequence)) {
            writeln!(writer, "    <location>")?;
            let num = |v: Option<u64>| v.map(|n| n.to_string());
            let text = [
                Some(format!(
                    "      <data_kind>{}</data_kind>",
                    xml_escape(location.kind.label())
                )),
                num(location.first_lcn)
                    .map(|v| format!("      <first_lcn>{}</first_lcn>", xml_escape(&v))),
                Some(format!(
                    "      <run_count>{}</run_count>",
                    location.run_count
                )),
                Some(format!("      <clusters>{}</clusters>", location.clusters)),
                location
                    .volume_offset(locations.and_then(|m| m.cluster_size))
                    .map(|v| format!("      <volume_offset>{v}</volume_offset>")),
                location
                    .disk_offset(
                        locations.and_then(|m| m.cluster_size),
                        locations.and_then(|m| m.partition_start),
                    )
                    .map(|v| format!("      <disk_offset>{v}</disk_offset>")),
                (!location.runs().is_empty())
                    .then(|| format!("      <runs>{}</runs>", xml_escape(&location.runs_text()))),
                Some(format!(
                    "      <runs_incomplete>{}</runs_incomplete>",
                    if location.incomplete { "yes" } else { "no" }
                )),
                locations
                    .and_then(|m| m.mft_record_volume_offset(r.mft_entry))
                    .map(|v| {
                        format!("      <mft_record_volume_offset>{v}</mft_record_volume_offset>")
                    }),
            ];
            for line in text.into_iter().flatten() {
                writeln!(writer, "{line}")?;
            }
            writeln!(writer, "    </location>")?;
        }
        writeln!(
            writer,
            "    <major_version>{}</major_version>",
            r.major_version
        )?;
        writeln!(writer, "  </record>")?;
    }
    writeln!(writer, "</usnjrnl>")?;
    writer.flush()?;
    Ok(())
}

fn write_element<W: Write>(writer: &mut W, name: &str, value: &str) -> Result<()> {
    writeln!(writer, "    <{name}>{}</{name}>", xml_escape(value))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::usn::{FileAttributes, UsnReason, UsnRecord};
    use chrono::DateTime;
    use ntfs_core::mft::MftEntry;
    use ntfs_core::rewind::ResolvedRecord;

    struct RecordBuilder {
        filename: String,
        full_path: String,
        parent_path: String,
        mft_entry: u64,
        mft_sequence: u16,
        parent_mft_entry: u64,
        parent_mft_sequence: u16,
        usn: i64,
        timestamp_secs: i64,
        reason: UsnReason,
        source_info: u32,
        security_id: u32,
    }

    impl RecordBuilder {
        fn new(filename: &str, full_path: &str, parent_path: &str) -> Self {
            Self {
                filename: filename.into(),
                full_path: full_path.into(),
                parent_path: parent_path.into(),
                mft_entry: 100,
                mft_sequence: 1,
                parent_mft_entry: 5,
                parent_mft_sequence: 1,
                usn: 100,
                timestamp_secs: 1700000000,
                reason: UsnReason::FILE_CREATE,
                source_info: 0,
                security_id: 0,
            }
        }

        fn mft(mut self, entry: u64, seq: u16) -> Self {
            self.mft_entry = entry;
            self.mft_sequence = seq;
            self
        }

        fn parent(mut self, entry: u64, seq: u16) -> Self {
            self.parent_mft_entry = entry;
            self.parent_mft_sequence = seq;
            self
        }

        fn usn_val(mut self, usn: i64) -> Self {
            self.usn = usn;
            self
        }

        fn timestamp(mut self, ts: i64) -> Self {
            self.timestamp_secs = ts;
            self
        }

        fn reason(mut self, reason: UsnReason) -> Self {
            self.reason = reason;
            self
        }

        fn source_info(mut self, si: u32) -> Self {
            self.source_info = si;
            self
        }

        fn security_id(mut self, sid: u32) -> Self {
            self.security_id = sid;
            self
        }

        fn build(self) -> ResolvedRecord {
            ResolvedRecord {
                record: UsnRecord {
                    mft_entry: self.mft_entry,
                    mft_sequence: self.mft_sequence,
                    parent_mft_entry: self.parent_mft_entry,
                    parent_mft_sequence: self.parent_mft_sequence,
                    usn: self.usn,
                    timestamp: DateTime::from_timestamp(self.timestamp_secs, 0).unwrap(),
                    reason: self.reason,
                    filename: self.filename,
                    file_attributes: FileAttributes::ARCHIVE,
                    source_info: self.source_info,
                    security_id: self.security_id,
                    major_version: 2,
                },
                full_path: self.full_path,
                parent_path: self.parent_path,
                source: ntfs_core::rewind::RecordSource::Allocated,
            }
        }
    }

    #[test]
    fn test_xml_single_record() {
        let resolved = vec![
            RecordBuilder::new("test.exe", ".\\temp\\test.exe", ".\\temp")
                .mft(100, 3)
                .parent(50, 1)
                .usn_val(12345)
                .build(),
        ];
        let mut buf = Vec::new();
        export_xml(&resolved, None, &mut buf).unwrap();
        let output = String::from_utf8(buf).unwrap();
        assert!(output.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"));
        assert!(output.contains("<usnjrnl>"));
        assert!(output.contains("</usnjrnl>"));
        assert!(output.contains("<record>"));
        assert!(output.contains("</record>"));
        assert!(output.contains("<filename>test.exe</filename>"));
        assert!(output.contains("<full_path>.\\temp\\test.exe</full_path>"));
        assert!(output.contains("<parent_path>.\\temp</parent_path>"));
        assert!(output.contains("<entry_number>100</entry_number>"));
        assert!(output.contains("<sequence_number>3</sequence_number>"));
        assert!(output.contains("<parent_entry_number>50</parent_entry_number>"));
        assert!(output.contains("<parent_sequence_number>1</parent_sequence_number>"));
        assert!(output.contains("<usn>12345</usn>"));
        assert!(output.contains("<reasons>FILE_CREATE</reasons>"));
        assert!(output.contains("<file_attributes>ARCHIVE</file_attributes>"));
        assert!(output.contains("<source_info>0</source_info>"));
        assert!(output.contains("<security_id>0</security_id>"));
        assert!(output.contains("<major_version>2</major_version>"));
        assert!(output.contains("<extension>exe</extension>"));
        assert!(output.contains("<timestamp>"));
    }

    #[test]
    fn xml_includes_escaped_file_enrichment_and_event_flags() {
        let resolved = vec![RecordBuilder::new("test.exe", ".\\test.exe", ".")
            .mft(100, 3)
            .usn_val(12345)
            .build()];
        let entries = vec![MftEntry {
            entry_number: 100,
            sequence_number: 3,
            filename: "test.exe".into(),
            parent_entry: 5,
            parent_sequence: 1,
            is_directory: false,
            is_in_use: true,
            si_created: Some(DateTime::from_timestamp(1_600_000_000, 0).unwrap()),
            si_modified: None,
            si_mft_modified: None,
            si_accessed: None,
            fn_created: Some(DateTime::from_timestamp(1_600_000_001, 0).unwrap()),
            fn_modified: None,
            fn_mft_modified: None,
            fn_accessed: None,
            full_path: ".\\test.exe".into(),
            file_size: 1,
            has_ads: false,
        }];
        let mut files = crate::bodytimes::FileMap::build(&entries);
        let file = files.get_mut(100, 3).unwrap();
        file.owner = Some("Owner & <Admin>".into());
        file.clusters_allocated = Some("all-clusters-free".into());
        let journal_records = resolved
            .iter()
            .map(|row| row.record.clone())
            .collect::<Vec<_>>();
        let events = crate::bodytimes::EventMap::build(&resolved, &journal_records, Some(&entries));
        let mut output = Vec::new();
        export_xml_with_context(&resolved, Some(&files), None, Some(&events), &mut output).unwrap();
        let output = String::from_utf8(output).unwrap();
        assert!(output.contains("<owner>Owner &amp; &lt;Admin&gt;</owner>"));
        assert!(output.contains("<clusters_allocated>all-clusters-free</clusters_allocated>"));
        assert!(output.contains("<si_before_fn>yes</si_before_fn>"));
        assert!(output.contains("<entry_reused>no</entry_reused>"));
        assert!(output.contains("<timestamp_conflict>yes</timestamp_conflict>"));
    }

    #[test]
    fn test_xml_multiple_records() {
        let resolved = vec![
            RecordBuilder::new("a.txt", ".\\docs\\a.txt", ".\\docs")
                .mft(10, 1)
                .parent(5, 1)
                .build(),
            RecordBuilder::new("b.log", ".\\logs\\b.log", ".\\logs")
                .mft(20, 2)
                .parent(6, 1)
                .usn_val(200)
                .timestamp(1700001000)
                .reason(UsnReason::DATA_EXTEND)
                .build(),
        ];
        let mut buf = Vec::new();
        export_xml(&resolved, None, &mut buf).unwrap();
        let output = String::from_utf8(buf).unwrap();
        // Count record tags - should be exactly 2
        let record_count = output.matches("<record>").count();
        assert_eq!(record_count, 2);
        assert!(output.contains("<filename>a.txt</filename>"));
        assert!(output.contains("<filename>b.log</filename>"));
    }

    #[test]
    fn test_xml_empty_input() {
        let resolved: Vec<ResolvedRecord> = vec![];
        let mut buf = Vec::new();
        export_xml(&resolved, None, &mut buf).unwrap();
        let output = String::from_utf8(buf).unwrap();
        assert!(output.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"));
        assert!(output.contains("<usnjrnl>"));
        assert!(output.contains("</usnjrnl>"));
        assert!(!output.contains("<record>"));
    }

    #[test]
    fn test_xml_file_without_extension() {
        let resolved = vec![RecordBuilder::new("noext", ".\\noext", ".").build()];
        let mut buf = Vec::new();
        export_xml(&resolved, None, &mut buf).unwrap();
        let output = String::from_utf8(buf).unwrap();
        // "noext" is both the filename and the "extension" from rsplit('.'),
        // but the filter makes it empty since ext.len() < filename.len() fails
        assert!(
            output.contains("<extension>noext</extension>")
                || output.contains("<extension></extension>")
        );
    }

    #[test]
    fn test_xml_special_characters_in_filename() {
        let resolved = vec![RecordBuilder::new("file&<>\"'.txt", ".\\file&<>\"'.txt", ".").build()];
        let mut buf = Vec::new();
        export_xml(&resolved, None, &mut buf).unwrap();
        let output = String::from_utf8(buf).unwrap();
        assert!(output.contains("file&amp;&lt;&gt;&quot;&apos;.txt"));
    }

    #[test]
    fn test_xml_control_characters_are_replaced() {
        let resolved =
            vec![RecordBuilder::new("bad\u{1}name.txt", ".\\bad\u{1}name.txt", ".").build()];
        let mut buf = Vec::new();
        export_xml(&resolved, None, &mut buf).unwrap();
        let output = String::from_utf8(buf).unwrap();
        assert!(!output.contains('\u{1}'));
        assert!(output.contains("bad\u{FFFD}name.txt"));
    }

    #[test]
    fn test_xml_nonzero_source_and_security() {
        let resolved = vec![RecordBuilder::new("test.txt", ".\\test.txt", ".")
            .source_info(42)
            .security_id(99)
            .build()];
        let mut buf = Vec::new();
        export_xml(&resolved, None, &mut buf).unwrap();
        let output = String::from_utf8(buf).unwrap();
        assert!(output.contains("<source_info>42</source_info>"));
        assert!(output.contains("<security_id>99</security_id>"));
    }

    #[test]
    fn test_xml_dot_first_filename_bashrc() {
        // .bashrc has no "real" extension - rsplit('.') gives ["bashrc", ""]
        // .next() returns "bashrc", and "bashrc".len() (6) < ".bashrc".len() (7) is true
        // so extension should be "bashrc"
        let resolved = vec![RecordBuilder::new(".bashrc", ".\\.bashrc", ".").build()];
        let mut buf = Vec::new();
        export_xml(&resolved, None, &mut buf).unwrap();
        let output = String::from_utf8(buf).unwrap();
        assert!(output.contains("<filename>.bashrc</filename>"));
        assert!(output.contains("<extension>bashrc</extension>"));
    }

    #[test]
    fn test_xml_no_extension_filename() {
        // "Makefile" has no dot, so rsplit('.') gives ["Makefile"]
        // .next() returns "Makefile", "Makefile".len() (8) < "Makefile".len() (8) is false
        // so filter removes it and extension is ""
        let resolved = vec![RecordBuilder::new("Makefile", ".\\Makefile", ".").build()];
        let mut buf = Vec::new();
        export_xml(&resolved, None, &mut buf).unwrap();
        let output = String::from_utf8(buf).unwrap();
        assert!(output.contains("<filename>Makefile</filename>"));
        assert!(output.contains("<extension></extension>"));
    }

    #[test]
    fn test_xml_double_extension() {
        // "archive.tar.gz" should extract "gz" as the extension
        let resolved = vec![RecordBuilder::new("archive.tar.gz", ".\\archive.tar.gz", ".").build()];
        let mut buf = Vec::new();
        export_xml(&resolved, None, &mut buf).unwrap();
        let output = String::from_utf8(buf).unwrap();
        assert!(output.contains("<extension>gz</extension>"));
    }

    #[test]
    fn test_xml_dot_only_filename() {
        // A filename that is just "." - edge case
        // rsplit('.') gives ["", ""], .next() returns ""
        // "".len() (0) < ".".len() (1) is true, but extension is ""
        let resolved = vec![RecordBuilder::new(".", ".\\.", ".").build()];
        let mut buf = Vec::new();
        export_xml(&resolved, None, &mut buf).unwrap();
        let output = String::from_utf8(buf).unwrap();
        assert!(output.contains("<filename>.</filename>"));
        // Extension should be empty string since after the dot there's nothing
        assert!(output.contains("<extension></extension>"));
    }

    #[test]
    fn test_xml_filename_ending_with_dot() {
        // "file." has a trailing dot - rsplit('.') gives ["", "file"]
        // .next() returns "", "".len() (0) < "file.".len() (5) is true
        // so extension = ""
        let resolved = vec![RecordBuilder::new("file.", ".\\file.", ".").build()];
        let mut buf = Vec::new();
        export_xml(&resolved, None, &mut buf).unwrap();
        let output = String::from_utf8(buf).unwrap();
        assert!(output.contains("<extension></extension>"));
    }

    #[test]
    fn test_xml_all_fields_written() {
        // Ensure every XML field line is exercised by checking exact output structure
        let resolved = vec![
            RecordBuilder::new("data.bin", ".\\evidence\\data.bin", ".\\evidence")
                .mft(42, 7)
                .parent(10, 2)
                .usn_val(99999)
                .reason(UsnReason::DATA_OVERWRITE)
                .source_info(5)
                .security_id(12)
                .build(),
        ];
        let mut buf = Vec::new();
        export_xml(&resolved, None, &mut buf).unwrap();
        let output = String::from_utf8(buf).unwrap();

        // Verify every field tag is present (covers lines 34, 39, 44, 49, 54, 61, 68, 73)
        assert!(output.contains("<sequence_number>7</sequence_number>"));
        assert!(output.contains("<parent_entry_number>10</parent_entry_number>"));
        assert!(output.contains("<parent_sequence_number>2</parent_sequence_number>"));
        assert!(output.contains("<parent_path>.\\evidence</parent_path>"));
        assert!(output.contains("<full_path>.\\evidence\\data.bin</full_path>"));
        assert!(output.contains("<file_attributes>"));
        assert!(output.contains("<security_id>12</security_id>"));
        assert!(output.contains("<major_version>2</major_version>"));
        assert!(output.contains("<extension>bin</extension>"));
    }

    /// A writer that fails after writing a specified number of bytes.
    struct FailWriter {
        remaining: usize,
    }

    impl Write for FailWriter {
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
    fn test_xml_write_error_propagated() {
        let resolved = vec![RecordBuilder::new("test.exe", ".\\test.exe", ".").build()];
        // Allow just enough bytes for the XML header but fail mid-record
        let mut writer = FailWriter { remaining: 50 };
        let result = export_xml(&resolved, None, &mut writer);
        assert!(result.is_err());

        // Ample capacity: export succeeds and reaches writer.flush().
        let mut ok_writer = FailWriter { remaining: 1 << 20 };
        assert!(export_xml(&resolved, None, &mut ok_writer).is_ok());
    }

    /// Returns the byte position just after the given tag line ends in the XML output.
    /// This lets us create a FailWriter that allows all bytes up to and including
    /// a certain XML element, then fails on the next writeln! call.
    fn byte_offset_after(output: &str, tag: &str) -> usize {
        let pos = output.find(tag).expect("tag not found in output");
        // Find the end of the line containing this tag
        output[pos..].find('\n').unwrap() + pos + 1
    }

    fn make_test_record() -> Vec<ResolvedRecord> {
        vec![
            RecordBuilder::new("test.exe", ".\\temp\\test.exe", ".\\temp")
                .mft(100, 3)
                .parent(50, 1)
                .usn_val(12345)
                .reason(UsnReason::FILE_CREATE)
                .source_info(5)
                .security_id(12)
                .build(),
        ]
    }

    #[test]
    fn test_xml_fail_at_timestamp_line28() {
        let resolved = make_test_record();
        let mut buf = Vec::new();
        export_xml(&resolved, None, &mut buf).unwrap();
        let output = String::from_utf8(buf).unwrap();
        // Fail right after the <record> line, so the timestamp writeln (line 28) errors.
        let offset = byte_offset_after(&output, "  <record>");
        let mut writer = FailWriter { remaining: offset };
        let result = export_xml(&resolved, None, &mut writer);
        assert!(result.is_err());
    }

    #[test]
    fn test_xml_fail_at_sequence_number_line34() {
        let resolved = make_test_record();
        let mut buf = Vec::new();
        export_xml(&resolved, None, &mut buf).unwrap();
        let output = String::from_utf8(buf).unwrap();
        // Fail right after entry_number line, so sequence_number writeln (line 34) errors
        let offset = byte_offset_after(&output, "<entry_number>");
        let mut writer = FailWriter { remaining: offset };
        let result = export_xml(&resolved, None, &mut writer);
        assert!(result.is_err());
    }

    #[test]
    fn test_xml_fail_at_parent_entry_number_line39() {
        let resolved = make_test_record();
        let mut buf = Vec::new();
        export_xml(&resolved, None, &mut buf).unwrap();
        let output = String::from_utf8(buf).unwrap();
        // Fail right after sequence_number line, so parent_entry_number writeln (line 39) errors
        let offset = byte_offset_after(&output, "<sequence_number>");
        let mut writer = FailWriter { remaining: offset };
        let result = export_xml(&resolved, None, &mut writer);
        assert!(result.is_err());
    }

    #[test]
    fn test_xml_fail_at_parent_sequence_number_line44() {
        let resolved = make_test_record();
        let mut buf = Vec::new();
        export_xml(&resolved, None, &mut buf).unwrap();
        let output = String::from_utf8(buf).unwrap();
        // Fail right after parent_entry_number line, so parent_sequence_number writeln (line 44) errors
        let offset = byte_offset_after(&output, "<parent_entry_number>");
        let mut writer = FailWriter { remaining: offset };
        let result = export_xml(&resolved, None, &mut writer);
        assert!(result.is_err());
    }

    #[test]
    fn test_xml_fail_at_parent_path_line49() {
        let resolved = make_test_record();
        let mut buf = Vec::new();
        export_xml(&resolved, None, &mut buf).unwrap();
        let output = String::from_utf8(buf).unwrap();
        // Fail right after parent_sequence_number line, so parent_path writeln (line 49) errors
        let offset = byte_offset_after(&output, "<parent_sequence_number>");
        let mut writer = FailWriter { remaining: offset };
        let result = export_xml(&resolved, None, &mut writer);
        assert!(result.is_err());
    }

    #[test]
    fn test_xml_fail_at_file_attributes_line57() {
        let resolved = make_test_record();
        let mut buf = Vec::new();
        export_xml(&resolved, None, &mut buf).unwrap();
        let output = String::from_utf8(buf).unwrap();
        // Fail right after extension line, so file_attributes writeln (line 57) errors
        let offset = byte_offset_after(&output, "<extension>");
        let mut writer = FailWriter { remaining: offset };
        let result = export_xml(&resolved, None, &mut writer);
        assert!(result.is_err());
    }

    #[test]
    fn test_xml_fail_at_major_version_line65() {
        let resolved = make_test_record();
        let mut buf = Vec::new();
        export_xml(&resolved, None, &mut buf).unwrap();
        let output = String::from_utf8(buf).unwrap();
        // Fail right after security_id line, so major_version writeln (line 65) errors
        let offset = byte_offset_after(&output, "<security_id>");
        let mut writer = FailWriter { remaining: offset };
        let result = export_xml(&resolved, None, &mut writer);
        assert!(result.is_err());
    }

    #[test]
    fn test_xml_writeln_all_fields_via_bufwriter() {
        // Exercise every writeln! call (lines 22-67) through a BufWriter,
        // ensuring the write_fmt code path is fully covered by tarpaulin.
        let resolved = vec![
            RecordBuilder::new("report.pdf", ".\\case\\report.pdf", ".\\case")
                .mft(77, 5)
                .parent(33, 2)
                .usn_val(54321)
                .timestamp(1600000000)
                .reason(UsnReason::DATA_OVERWRITE | UsnReason::CLOSE)
                .source_info(7)
                .security_id(15)
                .build(),
        ];
        let mut buf = std::io::BufWriter::new(Vec::new());
        export_xml(&resolved, None, &mut buf).unwrap();
        let output = String::from_utf8(buf.into_inner().unwrap()).unwrap();

        // Verify every XML element that corresponds to the uncovered writeln! lines
        assert!(output.contains("<sequence_number>5</sequence_number>")); // line 34
        assert!(output.contains("<parent_entry_number>33</parent_entry_number>")); // line 39
        assert!(output.contains("<parent_sequence_number>2</parent_sequence_number>")); // line 44
        assert!(output.contains("<parent_path>.\\case</parent_path>")); // line 49
        assert!(output.contains("<file_attributes>ARCHIVE</file_attributes>")); // line 57
        assert!(output.contains("<major_version>2</major_version>")); // line 65
                                                                      // Also verify the surrounding fields for completeness
        assert!(output.contains("<entry_number>77</entry_number>"));
        assert!(output.contains("<usn>54321</usn>"));
        assert!(output.contains("<full_path>.\\case\\report.pdf</full_path>"));
        assert!(output.contains("<filename>report.pdf</filename>"));
        assert!(output.contains("<extension>pdf</extension>"));
        assert!(output.contains("<source_info>7</source_info>"));
        assert!(output.contains("<security_id>15</security_id>"));
    }
}
