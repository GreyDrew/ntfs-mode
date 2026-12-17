# ntfs-mode viewer

Desktop viewer for [ntfs-mode](../README.md). It runs the engine in-process and
can load a disk image or standalone NTFS artefacts, including `$I30`. Review
findings and records, explore the timeline, and open the HTML triage report.
Image hashing and optional case details are available for reports.

## Build and run

```bash
# 1. the viewer environment
cd viewer
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -e ".[test]"
pip install maturin

# 2. the engine (needs Rust)
cd ../engine-bridge
maturin develop --release
cd ../viewer

# 3. run the viewer
ntfs-mode-viewer
```

For a Windows MSI containing both the viewer and the command-line executable,
build the CLI and engine first, then run the cx_Freeze packaging script from the
repository root:

```bash
cargo build --release --features image
python -m pip install -e "viewer[freeze]"
python -m pip install maturin
python -m maturin develop --release --manifest-path engine-bridge/Cargo.toml
python viewer/setup_cxfreeze.py bdist_msi
```

The MSI is written to the repository root and installs `ntfs-mode.exe` and
`ntfs-mode-viewer.exe` together.

## Tests

From `viewer/`, run the suite with:

```bash
python -m pytest
```

Tests require PySide6/Qt, but not the native engine; service tests use a fake
engine. They cover models, timeline logic, UI layering, and selected Qt
dialogs/actions. They do not replace end-to-end testing of the main window and
analysis flow; record manual results in `../tests/RESULTS.md`.

## Layout

| Package | Role |
|---|---|
| `core_api` | Qt-free models, file readers, timeline maths and the service the UI calls |
| `bridge` | The only code that imports the native engine |
| `ui` | PySide6 windows; imports `core_api` only |

Evidence strings (paths, file names) are shown as plain text everywhere. Nothing
from an image is ever interpreted as HTML.
