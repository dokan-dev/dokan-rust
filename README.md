# dokan-rust

[![CI](https://github.com/dokan-dev/dokan-rust/actions/workflows/ci.yml/badge.svg)](https://github.com/dokan-dev/dokan-rust/actions/workflows/ci.yml)
[![Build status](https://ci.appveyor.com/api/projects/status/github/dokan-dev/dokan-rust?svg=true)](https://ci.appveyor.com/project/Liryna/dokan-rust)

Write a file system for Windows in Rust. [Dokany](https://github.com/dokan-dev/dokany) is a driver
and a library that pass the requests for a drive to a program. This repository holds the Rust
crates for the library:

| Crate | Content |
|---|---|
| [`dokan`](crates/dokan) [![crates.io](https://img.shields.io/crates/v/dokan)](https://crates.io/crates/dokan) | The safe API. Use this one. |
| [`dokan-sys`](crates/dokan-sys) [![crates.io](https://img.shields.io/crates/v/dokan-sys)](https://crates.io/crates/dokan-sys) | The raw declarations of the C headers, and the build of the native library. |

The [documentation of `dokan`](https://docs.rs/dokan) starts with a complete file system. The
[site of the Dokan project](https://dokan-dev.github.io/dokan-rust-doc/html/dokan/) holds a copy.
[`memfs`](crates/dokan/examples/memfs) is a larger example: a file system in memory with writes,
alternate streams and security descriptors.

```text
cargo run --example memfs -- --mount-point M:
```

To update from version 0.3 or 0.4, read [MIGRATION.md](MIGRATION.md).

## Requirements

- Windows with the [Dokany driver](https://github.com/dokan-dev/dokany/releases), version 2. The
  crates are made for version 2.3.1.
- Rust 1.85 or newer.
- A C toolchain for the target.

| Target | State |
|---|---|
| `x86_64-pc-windows-msvc`, `i686-pc-windows-msvc` | tested |
| `x86_64-pc-windows-gnu`, `i686-pc-windows-gnu` | tested |
| `aarch64-pc-windows-msvc` | tested |

## The native library

A program loads `dokan2.dll` when it starts. `dokan-sys` finds the import library in one of two
ways:

- If the environment variable `DokanLibrary2_LibraryPath_<x64|x86|ARM64>` for the target names a
  directory, `dokan-sys` links the library there. `DokanSetup.exe` sets it with the development
  files. The MSI packages set it only with the property `INSTALLDEVFILES=1`.
- Otherwise it builds the library from the Dokany sources that the crate contains. Set
  `DOKAN_DLL_OUTPUT_PATH` to a directory to get a copy of the DLL.

The versions of `dokan-sys`, the import library and the loaded DLL must match. Dokany describes
[how to ship a program](https://github.com/dokan-dev/dokany/wiki/How-to-package-your-application-with-Dokan).

## Development

```text
git clone --recurse-submodules https://github.com/dokan-dev/dokan-rust
mise install     # Rust, prek, nextest, cargo-deny, cargo-fuzz and Python
prek install     # the hooks before a push
mise run ci      # each check
```

[AGENTS.md](AGENTS.md) holds the rules for a change, and [RELEASING.md](RELEASING.md) the steps of
a release. The driver tests mount the drives `Y:` and `Z:`. Without a driver, they print a message
and pass. Set
`DOKAN_REQUIRE_DRIVER=1` to make them fail instead.

## License

[MIT](LICENSE). The Dokany sources in `dokan-sys` have their own licenses: LGPL for the library and
MIT for some files. See `license.lgpl.txt` and `license.mit.txt` there.
