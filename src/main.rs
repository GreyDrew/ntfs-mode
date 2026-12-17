// Modified by Midg.Inc Forensics (ntfs-mode), 2026. Originally part of
// usnjrnl-forensic, Copyright 2024 Security Ronin, licensed under the Apache
// License 2.0. See NOTICE for the list of changes.
//! The `ntfs-mode` binary. The command line itself lives in `ntfs_mode::cli`.

fn main() -> anyhow::Result<()> {
    env_logger::init();
    ntfs_mode::cli::run_from_env()
}
