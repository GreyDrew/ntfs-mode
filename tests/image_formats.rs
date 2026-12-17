// Copyright 2026 Midg.Inc Forensics. Licensed under the Apache License, Version 2.0.
//! Container-format and partition-selection checks against images you supply.
//!
//! Point `USNJRNL_TEST_IMAGES` at one or more images (E01, Ex01, raw, split raw
//! `.001`, multi-partition disks…), separated like `PATH` (`:` on Unix, `;` on
//! Windows), then run:
//!
//! ```bash
//! USNJRNL_TEST_IMAGES=/cases/a.E01:/cases/b.raw:/cases/c.Ex01 \
//!   cargo test --features image --test image_formats -- --ignored --nocapture
//! ```
//!
//! Every test is `#[ignore]`d and returns immediately when the variable is unset.
#![cfg(feature = "image")]

use ntfs_mode::image::{
    extract_artifacts, extract_artifacts_with, inspect_image, PartitionSelect, PartitionStatus,
};
use std::path::PathBuf;

fn images() -> Vec<PathBuf> {
    match std::env::var_os("USNJRNL_TEST_IMAGES") {
        Some(v) => std::env::split_paths(&v)
            .filter(|p| !p.as_os_str().is_empty())
            .collect(),
        None => Vec::new(),
    }
}

fn non_empty(path: &std::path::Path, what: &str) {
    let len = std::fs::metadata(path)
        .unwrap_or_else(|e| panic!("{what} missing at {}: {e}", path.display()))
        .len();
    assert!(len > 0, "{what} is empty ({})", path.display());
}

/// Every supplied image must yield all four artifacts with automatic partition choice.
#[test]
#[ignore = "requires USNJRNL_TEST_IMAGES"]
fn every_image_extracts_with_auto_partition() {
    for image in images() {
        let out = tempfile::tempdir().unwrap();
        let arts = extract_artifacts(&image, out.path())
            .unwrap_or_else(|e| panic!("{}: extraction failed: {e:#}", image.display()));

        non_empty(&arts.mft, "$MFT");
        non_empty(&arts.mftmirr, "$MFTMirr");
        non_empty(&arts.logfile, "$LogFile");
        non_empty(&arts.usnjrnl, "$UsnJrnl:$J");

        eprintln!(
            "{}: NTFS partition #{} of {} (offset {}), {} skipped",
            image.display(),
            arts.partition_index,
            arts.ntfs_partition_count,
            arts.partition.offset,
            arts.skipped.len()
        );
        for s in &arts.skipped {
            eprintln!(
                "    skipped #{} (offset {}): {}",
                s.index, s.offset, s.reason
            );
        }
    }
}

/// Forcing the partition that auto-selection chose must give byte-identical artifacts.
#[test]
#[ignore = "requires USNJRNL_TEST_IMAGES"]
fn auto_selection_matches_explicit_index() {
    for image in images() {
        let auto_dir = tempfile::tempdir().unwrap();
        let auto = extract_artifacts(&image, auto_dir.path())
            .unwrap_or_else(|e| panic!("{}: auto extraction failed: {e:#}", image.display()));

        let forced_dir = tempfile::tempdir().unwrap();
        let forced = extract_artifacts_with(
            &image,
            forced_dir.path(),
            PartitionSelect::Index(auto.partition_index),
        )
        .unwrap_or_else(|e| panic!("{}: explicit extraction failed: {e:#}", image.display()));

        assert_eq!(auto.partition, forced.partition, "{}", image.display());
        assert!(
            forced.skipped.is_empty(),
            "explicit selection must not fall back"
        );
        for (name, a, f) in [
            ("$UsnJrnl:$J", &auto.usnjrnl, &forced.usnjrnl),
            ("$MFT", &auto.mft, &forced.mft),
            ("$LogFile", &auto.logfile, &forced.logfile),
            ("$MFTMirr", &auto.mftmirr, &forced.mftmirr),
        ] {
            assert_eq!(
                std::fs::read(a).unwrap(),
                std::fs::read(f).unwrap(),
                "{}: {name} differs between auto and explicit selection",
                image.display()
            );
        }
    }
}

/// `--list-partitions` and extraction must agree on which partition holds the journal.
#[test]
#[ignore = "requires USNJRNL_TEST_IMAGES"]
fn inspection_agrees_with_extraction() {
    for image in images() {
        let reports = inspect_image(&image)
            .unwrap_or_else(|e| panic!("{}: inspection failed: {e:#}", image.display()));
        for r in &reports {
            eprintln!(
                "{}: slot {} {:?} offset {} -> {}",
                image.display(),
                r.info.slot,
                r.info.scheme,
                r.info.entry.offset,
                r.status.summary()
            );
        }

        let expected = reports
            .iter()
            .find(|r| matches!(r.status, PartitionStatus::UsnJournal { .. }))
            .and_then(|r| r.info.ntfs_index)
            .unwrap_or_else(|| panic!("{}: no partition with a readable $J", image.display()));

        let out = tempfile::tempdir().unwrap();
        let arts = extract_artifacts(&image, out.path()).unwrap();
        assert_eq!(arts.partition_index, expected, "{}", image.display());
    }
}
