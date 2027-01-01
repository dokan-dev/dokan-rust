# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- bindgen also makes the constants from the C headers. Their names, types and values are the same.

## [0.5.0] - 2026-12-31

This is a breaking release, and the first one after 0.3.1. The changes of
[0.4.0](#040---not-published) are also part of it. The
[migration guide](https://github.com/dokan-dev/dokan-rust/blob/master/MIGRATION.md#dokan-sys) lists what differs
from 0.3.1.

### Added

- Support for `aarch64-pc-windows-msvc`.
- Documentation for each constant of the `win32` module.

### Changed

- Upgrade to **Dokan 2.3.1**. The C interface is the same as in 2.3.0, so the declarations do not
  change.
- The build script reads the version from `dokan.h`. It no longer runs a program for the target, so a
  build for another architecture works.

### Fixed

- The crate builds for x86 again. The checks of the layout were only valid for 64 bits.
- A program for `i686-pc-windows-gnu` starts with the DLL of the Dokany setup program, also if
  `dokan-sys` built the library. Before, it looked for names such as `DokanInit@0`.
- docs.rs can build the documentation. The build script does not need a C toolchain there.
- The build script runs again if the DLL in `DOKAN_DLL_OUTPUT_PATH` is missing
  ([#21](https://github.com/dokan-dev/dokan-rust/issues/21)).

## 0.4.0 - not published

This version was never published to crates.io. Version 0.5.0 is the first release after 0.3.1, and it
contains these changes.

### Added

- Checked-in bindgen output generated directly from the vendored Dokany and
  Windows headers.
- Crate-local Win32 ABI declarations needed by the high-level wrapper.

### Changed

- Upgrade to **Dokan 2.3.0**.
- Adopt Rust 2024 and set Rust 1.85 as the minimum supported version.
- Remove all runtime Rust dependencies; only `cc` remains as a build
  dependency.
- Limit the published crate to the Rust sources, required Dokany user-mode
  sources, headers, and license files.

### Fixed

- Generate documented version constants with checked build-script execution.
- Preserve the exact Dokany source version in package metadata and reject
  mismatched crate/source builds.

## [0.3.1] - 2022-10-04

### Added

- Various `FILE_*` constants.
- `VOLUME_SECURITY_DESCRIPTOR_MAX_SIZE`

### Changed

- Upgrade to **Dokan 2.0.6**.

[unreleased]: https://github.com/dokan-dev/dokan-rust/compare/dokan-sys@0.5.0...HEAD
[0.5.0]: https://github.com/dokan-dev/dokan-rust/compare/dokan-sys@0.3.1...dokan-sys@0.5.0
[0.3.1]: https://github.com/dokan-dev/dokan-rust/releases/tag/dokan-sys@0.3.1
