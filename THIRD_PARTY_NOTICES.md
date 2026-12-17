# Third-party notices

ntfs-mode and its viewer are maintained by Theophelus Chirambiwa (GreyDrew)
of Midg.Inc Forensics.
Their source is licensed under Apache-2.0; see [LICENSE](LICENSE) and
[NOTICE](NOTICE). Third-party components keep their own licences.

## Authors and credits

Maintainer: Theophelus Chirambiwa (GreyDrew), Midg.Inc Forensics. The viewer
(`viewer/`) and the engine bridge (`engine-bridge/`) are original work by
Theophelus Chirambiwa, Midg.Inc Forensics. Some of the code was prepared with the
help of automated coding tools, and was built and tested by the maintainer.

The command-line engine is a modified version of
[usnjrnl-forensic](https://github.com/SecurityRonin/usnjrnl-forensic) by
Security Ronin (Albert Hui, as listed in the original `Cargo.toml`), licensed
under the Apache License, Version 2.0. See [NOTICE](NOTICE) for the list of
changes and [CONTRIBUTING.md](CONTRIBUTING.md) for how to contribute.

## Rust dependencies

`ntfs-core` and `ntfs-forensic` by Security Ronin are used unmodified under
Apache-2.0. The command-line tool and engine bridge also use the Rust crates
listed by `Cargo.lock` and `engine-bridge/Cargo.lock`; their published licence
metadata shows that the set is **not exclusively Apache-2.0 and MIT**. It
includes Apache-only and MIT-only crates, crates offering either Apache-2.0 or
MIT, Zlib-licensed crates, and `unicode-ident`, whose declaration also
requires Unicode-3.0. Some crates publish additional alternatives, including
0BSD, BSD-2-Clause, BSL-1.0, Unlicense and LGPL-2.1-or-later. `target-lexicon`
uses Apache-2.0 with the LLVM exception. PyO3 offers Apache-2.0 or MIT.

## Python and Qt

The viewer uses PySide6 and Qt. PySide6 and Shiboken6 publish LGPL-3.0, GPL-2.0
and GPL-3.0 licence options; this project uses the LGPL-3.0 option. The
corresponding texts currently in this repository are
[`licenses/LGPL-3.0.txt`](licenses/LGPL-3.0.txt) and
[`licenses/GPL-3.0.txt`](licenses/GPL-3.0.txt); both were checked against the
GNU-published texts. Qt for Python's current
[licensing page](https://doc.qt.io/qtforpython-6/licenses.html) lists its
third-party components; check the components included in a particular build.

`pytest` is used for tests and is MIT-licensed. Test and build tools are not
viewer runtime dependencies.

The exact dependencies and licence metadata can change between builds. Check
the lockfiles and the metadata of the versions actually distributed, and retain
their applicable licence texts and notices. This summary is an acknowledgement,
not a substitute for those notices.
