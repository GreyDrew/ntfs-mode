# Security Policy

## Threat model

`ntfs-mode` is a forensic parser. By design, it consumes **untrusted and
potentially malicious input**: disk images, `$UsnJrnl:$J`, `$MFT`, `$LogFile`,
`$MFTMirr`, `$Secure:$SDS`, `$Bitmap` and `$i30` artifacts pulled from suspect or compromised systems. An attacker
who controls the analysed system controls the bytes this tool parses.

The security-relevant goals are therefore:

- A malformed, truncated, or adversarially crafted artifact must **never** cause
  memory unsafety, and must not silently produce a wrong path, timestamp, or
  record without surfacing the problem.
- Parsing failures must **fail loud** with enough context to diagnose them, not
  degrade into plausible-looking but incorrect forensic output.
- The tool must remain safe to run against evidence on an analyst workstation;
  it reads artifacts and writes reports, and does not execute extracted content.

If you find a way to violate any of these — a crash, a panic on hostile input
that should be a recoverable error, a path/timestamp that can be silently
forged, or any memory-safety issue — please report it privately.

## The viewer and the engine bridge

The viewer (`viewer/`) and the engine bridge (`engine-bridge/`) handle the same
untrusted input as the command-line tool, so the same goals apply. In addition:

- Anything that comes from an image, such as paths and file names, is shown as
  plain text and never interpreted as markup. A file name that looks like HTML
  or a format string must stay inert.
- The HTML triage report is opened in the default browser and is not rendered
  inside the viewer.
- The engine runs inside the viewer's process. An engine panic is reported as
  an error, but a harder fault (memory unsafety, an abort) would take the viewer
  down with it. Please report either as a vulnerability.
- Hashes shown by the viewer are of the image file as stored. They are not a
  verification against your acquisition record.


## Reporting a vulnerability

**Do not open a public GitHub issue for security vulnerabilities.**

Report privately through GitHub's private vulnerability reporting: open the
Security tab of this repository and choose "Report a vulnerability".

Please include:

- the affected version (or commit), platform, and feature flags (e.g. `image`);
- a description of the issue and its impact;
- a minimal reproducing artifact or steps. A sample input that triggers the bug
  is the fastest path to a fix — note that it may be attacker-controlled, so we
  will handle it accordingly.

We aim to acknowledge a report within 5 business days and to agree a
coordinated disclosure timeline with you. Please give us a reasonable window to
release a fix before any public disclosure.

Hopefully sooner. This is a target, not a guarantee.

## Supported versions

Security fixes are applied to the latest released lines and to `main`.
Older releases are not maintained.

| Component | Version | Supported |
|-----------|---------|:---------:|
| ntfs-mode (command line) | 0.1.x | Yes |
| ntfs-mode viewer | 1.0.x | Yes |
| anything older | | No |

## Hardening and fuzzing posture

- Before release, run `cargo clippy --all-targets -- -D warnings` and
  `cargo deny check` (configured by `deny.toml`) to check lints, dependency
  advisories, licenses, and bans. This repository does not include CI
  configuration, so these checks are not run automatically here.
- The binary parsers — `usn` (USN_RECORD V2/V3/V4), `mft`, `logfile`, and the
  unallocated carver — are the primary attack surface for hostile input and are
  the intended targets for differential and fuzz testing.
- Coverage-guided fuzz harnesses using
  [`cargo-fuzz`](https://github.com/rust-fuzz/cargo-fuzz) (libFuzzer) live under
  `fuzz/` for `usn_record`, `usn_carve`, `logfile`, `logfile_usn_extract`,
  `mft_parse`, `mft_carve`, and `mftmirr`. They should not panic on arbitrary
  input; a parse error is the correct outcome. This repository does not
  automatically build or run the harnesses. Contributions of new fuzz targets
  are welcome — open a PR following [CONTRIBUTING.md](CONTRIBUTING.md).

The `$Secure:$SDS`, `$Bitmap`, `$MFT` run-list and `$LogFile` fixup parsers added
in ntfs-mode are covered by unit tests but do not have fuzz harnesses yet. The viewer's readers for the findings and records files are covered by unit tests and are not fuzzed.

If you would like to run the existing harnesses or contribute one:

```bash
cargo install cargo-fuzz
cargo fuzz list          # show available targets
cargo fuzz run <target>  # run a target
```
