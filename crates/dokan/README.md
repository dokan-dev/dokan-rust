# dokan

Write a file system for Windows in safe Rust. The crate wraps
[Dokany](https://github.com/dokan-dev/dokany), a driver and a library that pass the requests for a
drive to a program.

```toml
[dependencies]
dokan = "0.5"
```

- Implement `FileSystemHandler`, and mount it with `MountOptions`.
- Return an `NtStatus` as the error. An `io::Error` converts to it, so `?` works.
- A panic of a callback becomes an error for the caller. It does not stop the volume.

The [documentation](https://docs.rs/dokan) starts with a complete file system. The
[site of the Dokan project](https://dokan-dev.github.io/dokan-rust-doc/html/dokan/) holds a copy. The
[`memfs` example](https://github.com/dokan-dev/dokan-rust/tree/master/crates/dokan/examples/memfs)
adds writes, alternate streams and security descriptors.

The crate needs Rust 1.85, a C toolchain and an installed
[Dokany driver](https://github.com/dokan-dev/dokany/releases) of version 2. The build metadata of
the crate version names the Dokany version: `+dokan231` stands for 2.3.1.
[`dokan-sys`](https://crates.io/crates/dokan-sys) describes how the native library is found or built.

- [Migration from 0.3 and 0.4](https://github.com/dokan-dev/dokan-rust/blob/master/MIGRATION.md)
- [Changelog](https://github.com/dokan-dev/dokan-rust/blob/master/crates/dokan/CHANGELOG.md)
