Contributing to ntfs-mode

Thanks for your interest in improving ntfs-mode. This tool parses
forensic disk artifacts that may be attacker-controlled, so correctness and
discipline matter more than speed. Please read this guide before opening a PR.

Tests come with the change

Add or update tests with every change. Where it is practical, write the failing
test first, run it to see it fail, then make it pass. Say in the pull request
what you ran.

Quality gates

Before opening a PR, run these quality gates:

```bash
cargo fmt --check                          # formatting
cargo clippy --all-targets --features image -- -D warnings  # lints for the shipped image build
cargo test --all-targets --features image  # unit and integration tests
cargo deny check                           # licenses, advisories, bans (deny.toml)
```


Running tests

Run the full suite, including integration-test targets:

```bash
cargo test --all-targets
```

Disk-image support is optional in the default build. Also test the image-enabled
build used for releases:

```bash
cargo test --all-targets --features image
```

While iterating, prefer targeted runs over the full suite, and run test
processes one at a time (heavy parallel runs can saturate the machine):

```bash
cargo test --lib cli::tests::                 # a single unit-test module
cargo test --features image --test image_formats  # a single integration-test target
```


The viewer and the engine bridge

engine-bridge/ builds the engine into a Python module, and viewer/ is the
desktop application. Their gates:

```bash
cargo check --release --manifest-path engine-bridge/Cargo.toml
cd viewer && python -m pytest
```

The viewer tests require PySide6/Qt but not the native engine; service tests use
a fake engine. They cover the core models, timeline, layering, and selected Qt
dialogs/actions. They do not replace end-to-end testing of the main window and
analysis flow; record manual results in `tests/RESULTS.md`.

Rules that keep the viewer honest:

• ui/ imports core_api only. Only bridge/engine.py imports the native
module. A test enforces both.
• Text that comes from an image is shown as plain text (ui/widgets.plain_label),
never as markup.
• Colours live in ui/theme.py tokens, not in individual widgets.
• Every new source file starts with the copyright and licence line the other
files carry.
• A control that is not wired up does not ship. Remove it or leave it out.

Code conventions

• Match the surrounding style. Read two or three neighbouring files before
writing in an unfamiliar module and mirror their naming, error handling, and
layout.
• Comments explain why, not what. Delete narration; keep rationale.
• Keep diffs minimal: change only what the task requires; no drive-by
reformatting of unrelated code.
• Distrust the input. These parsers consume untrusted, possibly malicious disk
artifacts: fail loud with context, never silently produce a wrong path or
swallow an error.

Reporting security issues

Do not open a public issue for a vulnerability. See SECURITY.md
for the private disclosure process.

Licensing of contributions

Unless you explicitly state otherwise, any contribution you submit for inclusion
in this project, as defined in the Apache-2.0 license, shall be licensed under
the same terms as the project (see LICENSE), without any additional
terms or conditions.