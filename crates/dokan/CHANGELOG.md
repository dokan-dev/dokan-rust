# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.5.0] - unreleased

This is a breaking release, and the first one after 0.3.1. The API changes in many places. The
[migration guide](https://github.com/dokan-dev/dokan-rust/blob/master/MIGRATION.md) maps the items of 0.3.1,
and of the unpublished 0.4.0, to the new ones. The changes of [0.4.0](#040---not-published) are also
part of this release.

### Added

- `MountedVolume::wait`, `wait_timeout`, `unmount`, `is_mounted` and `mount_point`, and
  `VolumeHandle::unmount`, `is_mounted` and `mount_point`.
- `OpenFile`, which holds the path, the context and the request of a callback.
- `From<std::io::Error>` for `NtStatus`, so `?` works in a callback, and more constants.
- `CreateFileRequest::to_win32`, and `check_existing` and `check_missing` for the usual checks of an
  open request.
- Default values for `FileInfo`, and `FindData::new`.
- `RequestError`, and more values of `MountError`.
- A `Debug` implementation for each public type, and a new export of the `widestring` crate.
- Support for `aarch64-pc-windows-msvc`.

### Changed

- Upgrade to **Dokan 2.3.1** through `dokan-sys`.
- **The drop of a mounted volume unmounts it.** Before, the drop waited until someone else did. Call
  `MountedVolume::wait` for that. The type has a new name, so old code fails to compile.
- `MountOptions` is a builder with a `mount` function. `FileSystemMounter` is gone.
- Each callback gets one `OpenFile` in place of three arguments.
- `check_delete` takes the place of `delete_file` and `delete_directory`. As before, `cleanup` removes
  the file.
- `read_file` gets a `ReadBuffer`. It counts the bytes, and it does not set the buffer to zero first
  for data that is in memory.
- `FileTimes` holds the three times of a file.
- Mount points and the paths of notifications can be `&str`.
- The crate sets the attributes `NORMAL` and `DIRECTORY` where Windows needs them.
- The fillers ignore entries that do not fit, so a handler does not have to check each call.
- Offsets and sizes are `u64`, and numbers of bytes are `usize`. `WritePosition` states a write at
  the end of the file.
- `NtStatus` holds the constants of the `status` module.
- The notifications are methods of `VolumeHandle`. Their paths start at the root of the volume, and
  they also work if the mount point is a directory.
- `mount_points` returns a vector of owned values.
- Functions return a typed error in place of `false` or `None`.
- The dependencies are only for Windows. On other systems, the crate is empty.

### Removed

- The feature `windows-interop`. Use `NtStatus::from_raw(status.0)` and `NTSTATUS(status.into_raw())`.
- `init` and `shutdown`. The crate starts and ends the native library itself.
- `win32_ensure`, the aliases `STATUS_*` and the conversions between `NtStatus` and `i32`.

### Fixed

- Pass `replace_if_existing = true` to `FileSystemHandler::move_file` for each nonzero value of the
  driver. A POSIX rename that replaces a file sends 3, so programs such as Git got "file exists". The
  other `BOOL` results of Dokany also count as true for each nonzero value.
- Soundness: `read_file` got a reference to uninitialized memory. A handler that reported too many
  bytes also sent old memory of the process to the caller.
- `ACCESS_DENIED` from `create_file` refuses each request. If the caller asked for the right to remove
  the file, Dokany asked the parent directory, and could then remove the file
  ([#14](https://github.com/dokan-dev/dokan-rust/issues/14)). This is a workaround for
  [dokany#1725](https://github.com/dokan-dev/dokany/issues/1725).
- Soundness: a call of `shutdown` without its `init` freed the native library below a mounted volume.
- Soundness: a move of the mounted state ended the validity of the pointers that Dokany holds, under
  the aliasing rules of Rust.
- A drop of the volume did not return while a callback sent a notification.
- A time before 1601 or after the range of Windows from a program is `INVALID_PARAMETER`, not a panic.
- `list_mount_points(true)` returned empty entries for the volumes without a UNC name.
- The crate builds for x86 again.

## 0.4.0 - not published

This version was never published to crates.io. Version 0.5.0 is the first release after 0.3.1, and it
contains these changes.

### Added

- Crate-owned `NtStatus`, typed access/attribute/create/share/security/volume
  flags, and common NT status constants.
- Optional `windows-interop` conversions for the projected `windows` crate.
- Safe, bounded security-descriptor views and an owned volume security
  descriptor.
- Property-fuzz and libFuzzer harnesses for public boundary conversions and
  Dokany name-expression matching.

### Changed

- Upgrade to **Dokan 2.3.0** through `dokan-sys`.
- Adopt Rust 2024 and set Rust 1.85 as the minimum supported version.
- Make filesystem handlers and per-open contexts owned, thread-safe, and
  independent of callback lifetimes.
- Make `FileSystemMounter` own all native callback state and automatically
  reference-count Dokany runtime initialization.
- Make `FileSystemHandle` cloneable rather than `Copy`; notification functions
  now borrow it and safely reject calls after native handle closure.
- Replace public `winapi` and generated-binding types with stable,
  crate-owned API types.
- **Library breaking change:** rename `DOKAN_FILE_INFO.DeleteOnClose` to
  `DOKAN_FILE_INFO.DeletePending`. It retains the same removal semantics, but
  is set when the last handle for the object is closed
  ([dokan-dev/dokany#883](https://github.com/dokan-dev/dokany/issues/883)).

### Fixed

- Prevent unwinding across native callbacks and return an internal-error status
  after a handler panic.
- Preserve high/low words and extreme values in file sizes, identifiers,
  `FILETIME` values, status codes, and timeout conversions.
- Guarantee native alignment for security and notification buffers in the
  example and integration harness.
- Parse directory-change records using their explicit UTF-16 length before
  issuing the next asynchronous read.
- Route Dokany debug output to the requested standard stream.

## [0.3.1] - 2022-10-04

### Added

- `FileSystemHandle` to send a `DOKAN_HANDLE` across threads.
- `map_win32_error_to_ntstatus`
- `win32_ensure`
- In `memfs` example: add status messages and show how another thread can unmount the file system.

### Changed

- Upgrade to **Dokan 2.0.6** through `dokan-sys`.
- Split the code into multiple files.
- Replace `Drive` builder by `FileSystemMounter` and `MountOptions`.
- Operations errors are simply `NTSTATUS`.  
  To return errors from `GetLastError`, use `win32_ensure` or `map_win32_error_to_ntstatus`.
- Access mount point list through an iterator.

### Fixed

- Access to dangling pointer caused panic when the file system handle was used.  
  It's the reason for `FileSystemMounter`, which keeps needed variables onto the stack.

[unreleased]: https://github.com/dokan-dev/dokan-rust/compare/dokan@0.5.0...HEAD
[0.5.0]: https://github.com/dokan-dev/dokan-rust/compare/dokan@0.3.1...dokan@0.5.0
[0.3.1]: https://github.com/dokan-dev/dokan-rust/releases/tag/dokan@0.3.1
