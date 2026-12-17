// Copyright 2026 Midg.Inc Forensics. Licensed under the Apache License 2.0.
//! Python bindings for the ntfs-mode engine.
//!
//! The analysis runs in this process through `ntfs_mode::cli::run_with_hooks`,
//! the same code path as the `ntfs-mode` command, so there is no subprocess, no
//! `PATH` lookup and no second binary to keep in step. The GIL is released for
//! the whole run; callbacks take it only for the moment they are called.
//!
//! Every function that returns structured data returns a JSON string, so the
//! Python side has one decoding path and the contract lives in one place.

use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use md5::Md5;
use pyo3::create_exception;
use pyo3::exceptions::PyException;
use pyo3::prelude::*;
use sha1::{Digest, Sha1};
use sha2::Sha256;

use ntfs_mode::cli::{Cancelled, Hooks};
use ntfs_mode::image::{
    inspect_image, ImageFormat, PartitionReport, PartitionScheme, PartitionStatus,
};

create_exception!(
    ntfs_mode_engine,
    EngineError,
    PyException,
    "The engine could not do what was asked; the message says why."
);
create_exception!(
    ntfs_mode_engine,
    AnalysisCancelled,
    PyException,
    "The analysis was stopped through its CancelToken."
);

fn engine_err(e: impl std::fmt::Display) -> PyErr {
    EngineError::new_err(format!("{e:#}"))
}

/// A flag the caller can set from any thread to stop a running analysis or hash.
#[pyclass(frozen)]
#[derive(Default)]
struct CancelToken {
    flag: Arc<AtomicBool>,
}

#[pymethods]
impl CancelToken {
    #[new]
    fn new() -> Self {
        Self::default()
    }

    /// Ask the work using this token to stop at its next checkpoint.
    fn cancel(&self) {
        self.flag.store(true, Ordering::Relaxed);
    }

    /// Whether [`cancel`](Self::cancel) has been called.
    fn is_cancelled(&self) -> bool {
        self.flag.load(Ordering::Relaxed)
    }
}

fn scheme_label(s: PartitionScheme) -> &'static str {
    match s {
        PartitionScheme::Bare => "bare",
        PartitionScheme::Mbr => "mbr",
        PartitionScheme::MbrLogical => "mbr-logical",
        PartitionScheme::Gpt => "gpt",
    }
}

fn report_json(r: &PartitionReport) -> serde_json::Value {
    let (status, detail, journal_bytes) = match &r.status {
        PartitionStatus::NotNtfs => ("not_ntfs", String::new(), None),
        PartitionStatus::VolumeOpenFailed(e) => ("volume_open_failed", e.clone(), None),
        PartitionStatus::NoUsnJournal(e) => ("no_usn_journal", e.clone(), None),
        PartitionStatus::UsnJournal { bytes } => ("usn_journal", String::new(), Some(*bytes)),
    };
    serde_json::json!({
        "slot": r.info.slot,
        "scheme": scheme_label(r.info.scheme),
        "partition_type": r.info.entry.partition_type,
        "offset_bytes": r.info.entry.offset,
        "size_bytes": r.info.entry.size,
        "is_ntfs": r.info.is_ntfs,
        // The value `--partition` takes; null for slots that are not NTFS.
        "ntfs_index": r.info.ntfs_index,
        "status": status,
        "detail": detail,
        "journal_bytes": journal_bytes,
        "summary": r.status.summary(),
    })
}

/// The engine version.
#[pyfunction]
fn version() -> &'static str {
    ntfs_mode::VERSION
}

/// Detect an image container from its signature: `{"format", "description"}` as JSON.
#[pyfunction]
fn detect_format(py: Python<'_>, path: String) -> PyResult<String> {
    py.allow_threads(|| {
        let fmt = ImageFormat::detect(Path::new(&path)).map_err(engine_err)?;
        Ok(serde_json::json!({
            "format": format!("{fmt:?}"),
            "description": fmt.description(),
        })
        .to_string())
    })
}

/// List every partition and what each holds, as a JSON array.
///
/// Probes each NTFS volume for a readable `$UsnJrnl:$J`, which reads the whole
/// journal, so this can take a while on large volumes.
#[pyfunction]
fn list_partitions(py: Python<'_>, path: String) -> PyResult<String> {
    py.allow_threads(|| {
        let reports = inspect_image(Path::new(&path)).map_err(engine_err)?;
        let rows: Vec<_> = reports.iter().map(report_json).collect();
        Ok(serde_json::Value::Array(rows).to_string())
    })
}

/// MD5, SHA-1 and SHA-256 of a file in one pass, as JSON.
///
/// Reads in 1 MiB blocks, checks `cancel` between blocks and reports bytes
/// processed through `progress(done, total)` when given.
#[pyfunction]
#[pyo3(signature = (path, cancel=None, progress=None))]
fn compute_hashes(
    py: Python<'_>,
    path: String,
    cancel: Option<Py<CancelToken>>,
    progress: Option<PyObject>,
) -> PyResult<String> {
    let flag = cancel.map(|c| Arc::clone(&c.get().flag));
    let outcome = py.allow_threads(|| -> Result<Option<String>, String> {
        let mut file = File::open(&path).map_err(|e| format!("cannot open {path}: {e}"))?;
        let total = file.metadata().map(|m| m.len()).unwrap_or(0);
        let (mut md5, mut sha1, mut sha256) = (Md5::new(), Sha1::new(), Sha256::new());
        let mut buf = vec![0u8; 1 << 20];
        let mut done = 0u64;
        loop {
            if flag.as_ref().is_some_and(|f| f.load(Ordering::Relaxed)) {
                return Ok(None);
            }
            let n = file
                .read(&mut buf)
                .map_err(|e| format!("cannot read {path}: {e}"))?;
            if n == 0 {
                break;
            }
            md5.update(&buf[..n]);
            sha1.update(&buf[..n]);
            sha256.update(&buf[..n]);
            done += n as u64;
            if let Some(cb) = &progress {
                Python::with_gil(|py| {
                    if let Err(e) = cb.call1(py, (done, total)) {
                        e.print(py);
                    }
                });
            }
        }
        Ok(Some(
            serde_json::json!({
                "md5": format!("{:x}", md5.finalize()),
                "sha1": format!("{:x}", sha1.finalize()),
                "sha256": format!("{:x}", sha256.finalize()),
                "bytes": done,
            })
            .to_string(),
        ))
    });
    match outcome {
        Ok(Some(json)) => Ok(json),
        Ok(None) => Err(AnalysisCancelled::new_err("hashing cancelled")),
        Err(e) => Err(EngineError::new_err(e)),
    }
}

/// Run `ntfs-mode <args>` in this process.
///
/// `args` are the command-line arguments without the program name, built by the
/// caller. `on_event(dict)` receives each phase start/finish; `on_log(str)`
/// receives each progress line. Raises `AnalysisCancelled` when `cancel` was set
/// and `EngineError` for anything else that goes wrong, including bad arguments.
#[pyfunction]
#[pyo3(signature = (args, on_event=None, on_log=None, cancel=None))]
fn run(
    py: Python<'_>,
    args: Vec<String>,
    on_event: Option<PyObject>,
    on_log: Option<PyObject>,
    cancel: Option<Py<CancelToken>>,
) -> PyResult<()> {
    let flag = cancel.map_or_else(
        || Arc::new(AtomicBool::new(false)),
        |c| Arc::clone(&c.get().flag),
    );
    let result = py.allow_threads(move || {
        let hooks = Hooks {
            on_event: Box::new(move |event| {
                if let Some(cb) = &on_event {
                    Python::with_gil(|py| {
                        if let Err(e) = cb.call1(py, (event.to_string(),)) {
                            e.print(py);
                        }
                    });
                }
            }),
            on_log: Box::new(move |line| {
                if let Some(cb) = &on_log {
                    Python::with_gil(|py| {
                        if let Err(e) = cb.call1(py, (line,)) {
                            e.print(py);
                        }
                    });
                }
            }),
            cancel: flag,
        };
        ntfs_mode::cli::run_with_hooks(&args, hooks)
    });
    result.map_err(|e| {
        if e.downcast_ref::<Cancelled>().is_some() {
            AnalysisCancelled::new_err("analysis cancelled")
        } else {
            engine_err(e)
        }
    })
}

#[pymodule]
fn ntfs_mode_engine(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("EngineError", m.py().get_type::<EngineError>())?;
    m.add("AnalysisCancelled", m.py().get_type::<AnalysisCancelled>())?;
    m.add_class::<CancelToken>()?;
    m.add_function(wrap_pyfunction!(version, m)?)?;
    m.add_function(wrap_pyfunction!(detect_format, m)?)?;
    m.add_function(wrap_pyfunction!(list_partitions, m)?)?;
    m.add_function(wrap_pyfunction!(compute_hashes, m)?)?;
    m.add_function(wrap_pyfunction!(run, m)?)?;
    Ok(())
}
