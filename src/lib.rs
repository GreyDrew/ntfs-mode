// Modified by Midg.Inc Forensics (ntfs-mode), 2026. Originally part of
// usnjrnl-forensic, Copyright 2024 Security Ronin, licensed under the Apache
// License 2.0. See NOTICE for the list of changes.
//! NTFS forensic triage engine behind the `ntfs-mode` command and its viewer.
//!
//! Reads $UsnJrnl:$J (V2/V3/V4), $MFT, $MFTMirr, $LogFile, $Secure and $Bitmap
//! from disk images or extracted artifacts. Paths are rebuilt with the CyberCX
//! "Rewind" algorithm even when MFT entries have been reallocated, and the
//! evidence is correlated into records and findings for examiner review.

/// Enable `log` macro argument evaluation for the whole test binary.
///
/// `warn!`/`debug!`/etc. skip evaluating their arguments unless the global max
/// level permits the record, so under test (no logger installed → level `Off`)
/// the format arguments — real code on real lines — never run. We install a
/// discarding sink logger at `Trace` once, before any test. Claiming the global
/// logger also makes the stray `env_logger::try_init()` calls in tests fail
/// silently (they are `let _ =`-ignored) instead of resetting the level back to
/// `Error`, so the diagnostic branches stay exercised.
#[cfg(test)]
mod test_log_setup {
    struct Sink;
    impl log::Log for Sink {
        fn enabled(&self, _: &log::Metadata) -> bool {
            true
        }
        fn log(&self, _: &log::Record) {}
        fn flush(&self) {}
    }
    static SINK: Sink = Sink;

    #[ctor::ctor]
    fn init() {
        let _ = log::set_logger(&SINK);
        log::set_max_level(log::LevelFilter::Trace);
    }

    #[test]
    fn sink_logger_implements_all_trait_methods() {
        use log::Log;
        let meta = log::MetadataBuilder::new().level(log::Level::Trace).build();
        assert!(SINK.enabled(&meta));
        SINK.log(&log::Record::builder().args(format_args!("x")).build());
        SINK.flush();
    }
}

/// Version of this crate, for callers that report it.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub mod bitmap;
pub mod bodytimes;
pub mod cli;
pub mod findings;
pub mod i30;
pub mod image;
pub mod location;
pub mod logfile;
pub mod mftscan;
pub mod monitor;
pub mod output;
pub mod scansummary;
pub mod secure;
pub mod usn;
