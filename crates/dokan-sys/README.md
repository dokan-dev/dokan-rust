# dokan-sys

The raw declarations of [Dokany](https://github.com/dokan-dev/dokany), a driver and a library for
file systems on Windows. bindgen makes them from the C headers. Most programs use the safe
[`dokan`](https://crates.io/crates/dokan) crate instead.

```toml
[dependencies]
dokan-sys = "0.5"
```

The crate needs Rust 1.85 and a C toolchain for the target. A program loads `dokan2.dll` when it
starts. The build script finds the import library in one of two ways:

- If the environment variable `DokanLibrary2_LibraryPath_<x64|x86|ARM64>` for the target names a
  directory, the script links the library there. `DokanSetup.exe` sets it with the development
  files. The MSI packages set it only with the property `INSTALLDEVFILES=1`.
- Otherwise the script builds the library from the sources in this crate. Set
  `DOKAN_DLL_OUTPUT_PATH` to a directory to get a copy of the DLL.

The versions of the crate, the import library and the loaded DLL must match. The build metadata of
the crate version names the Dokany version: `+dokan231` stands for 2.3.1.

- [Documentation](https://docs.rs/dokan-sys), with a copy on the
  [site of the Dokan project](https://dokan-dev.github.io/dokan-rust-doc/html/dokan_sys/)
- [Documentation of Dokany](https://dokan-dev.github.io/dokany-doc/html/)
- [Changelog](https://github.com/dokan-dev/dokan-rust/blob/master/crates/dokan-sys/CHANGELOG.md)

The crate has the MIT license. The Dokany sources in `src/dokany` have the LGPL and the MIT license.
