// Modified by Midg.Inc Forensics (ntfs-mode), 2026. Originally part of
// usnjrnl-forensic, Copyright 2024 Security Ronin, licensed under the Apache
// License 2.0. See NOTICE for the list of changes.
//! Extract NTFS artifacts from a disk image (E01/S01, raw, split raw) to a directory.
//!
//! Usage:
//!   cargo run --features image --example extract -- <image> <output_dir> [ntfs_partition_index]
//!
//! Without an index, every NTFS partition is tried in partition-table order and
//! the first one with a readable `$UsnJrnl:$J` is used.

fn main() {
    #[cfg(feature = "image")]
    {
        use ntfs_mode::image::{extract_artifacts_with, PartitionSelect};
        use std::path::Path;

        let args: Vec<String> = std::env::args().collect();
        if args.len() != 3 && args.len() != 4 {
            eprintln!(
                "Usage: {} <image> <output_dir> [ntfs_partition_index]",
                args[0]
            );
            std::process::exit(1);
        }
        let index = match args.get(3) {
            Some(s) => match s.parse::<usize>() {
                Ok(n) => Some(n),
                Err(_) => {
                    eprintln!("Invalid partition index '{s}': expected a non-negative integer");
                    std::process::exit(1);
                }
            },
            None => None,
        };
        let artifacts = extract_artifacts_with(
            Path::new(&args[1]),
            Path::new(&args[2]),
            PartitionSelect::from_option(index),
        )
        .expect("extraction failed");
        eprintln!(
            "NTFS partition #{} of {}",
            artifacts.partition_index, artifacts.ntfs_partition_count
        );
        eprintln!("$MFT:        {}", artifacts.mft.display());
        eprintln!("$UsnJrnl:$J: {}", artifacts.usnjrnl.display());
        eprintln!("$LogFile:    {}", artifacts.logfile.display());
        eprintln!("$MFTMirr:    {}", artifacts.mftmirr.display());
    }

    #[cfg(not(feature = "image"))]
    {
        eprintln!("This example requires the 'image' feature:");
        eprintln!(
            "  cargo run --features image --example extract -- <image> <output_dir> [ntfs_partition_index]"
        );
        std::process::exit(1);
    }
}
