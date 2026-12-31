//! Write a file system for Windows in safe Rust.
//!
//! [Dokany] is a driver and a library that pass the requests for a drive to a
//! program. This crate wraps the library. A program implements
//! [`FileSystemHandler`] and mounts it with [`MountOptions`]. The driver must be
//! installed on the system.
//!
//! # Example
//!
//! This volume has one file, `hello.txt`:
//!
//! ```no_run
//! use dokan::{
//!     CreateFileRequest, CreatedFile, DirectoryFiller, EntryKind, FileInfo, FileSystemHandler,
//!     FindData, MountFlags, MountOptions, NtStatus, OpenFile, OperationResult, ReadBuffer,
//! };
//!
//! const CONTENT: &[u8] = b"Hello from Rust!";
//!
//! struct HelloFs;
//!
//! fn info(kind: EntryKind) -> FileInfo {
//!     let size = if kind.is_dir() { 0 } else { CONTENT.len() as u64 };
//!     FileInfo { size, ..FileInfo::default() }
//! }
//!
//! impl FileSystemHandler for HelloFs {
//!     // The state of an open file. This file system needs only its kind.
//!     type Context = EntryKind;
//!
//!     fn create_file(
//!         &self,
//!         request: &CreateFileRequest<'_>,
//!     ) -> OperationResult<CreatedFile<EntryKind>> {
//!         let kind = match request.path.to_string_lossy().as_str() {
//!             "\\" => EntryKind::Directory,
//!             "\\hello.txt" => EntryKind::File,
//!             _ => return Err(NtStatus::OBJECT_NAME_NOT_FOUND),
//!         };
//!         request.check_existing(kind)?;
//!         Ok(CreatedFile::existing(kind, kind))
//!     }
//!
//!     fn file_information(&self, file: &OpenFile<'_, EntryKind>) -> OperationResult<FileInfo> {
//!         Ok(info(*file.context()))
//!     }
//!
//!     fn find_files(
//!         &self,
//!         _directory: &OpenFile<'_, EntryKind>,
//!         filler: &mut DirectoryFiller<'_>,
//!     ) -> OperationResult<()> {
//!         filler.push(&FindData::new("hello.txt", &info(EntryKind::File)))?;
//!         Ok(())
//!     }
//!
//!     fn read_file(
//!         &self,
//!         _file: &OpenFile<'_, EntryKind>,
//!         offset: u64,
//!         buffer: &mut ReadBuffer<'_>,
//!     ) -> OperationResult<()> {
//!         buffer.copy_from(CONTENT, offset);
//!         Ok(())
//!     }
//! }
//!
//! fn main() -> Result<(), dokan::MountError> {
//!     let volume = MountOptions::new()
//!         .flags(MountFlags::WRITE_PROTECT)
//!         .mount(HelloFs, "M:")?;
//!     println!("Run `dokanctl /u M` to stop.");
//!     volume.wait();
//!     Ok(())
//! }
//! ```
//!
//! The [`memfs`] example is a complete file system in memory with writes,
//! alternate streams and security descriptors.
//!
//! # The life of a volume
//!
//! [`MountOptions::mount`] returns a [`MountedVolume`]. A drop of this value
//! unmounts the volume, and [`MountedVolume::wait`] serves it until someone else
//! does. Another thread can unmount the volume and report changes through a
//! [`VolumeHandle`]. The function [`unmount`] also ends a volume of another
//! process.
//!
//! The crate starts the native library for the first volume and ends it after
//! the last one. Dokany counts both calls. If a program also uses [`dokan-sys`],
//! it can call `DokanInit` and `DokanShutdown` itself, but each `DokanShutdown`
//! must follow its own `DokanInit`. One call too many frees the resources of the
//! mounted volumes, which is undefined behavior. The first `DokanInit` must also
//! return before another thread mounts a volume.
//!
//! # Text
//!
//! Windows uses UTF-16. The paths and names of requests are [`U16CStr`] of the
//! [`widestring`] crate, which this crate exports again. For its own names, a
//! handler can also use UTF-8, see [`WideStringRef`].
//!
//! # The native library
//!
//! The program loads `dokan2.dll` when it starts. `dokan-sys` links the library
//! of an installed Dokany or builds it from source. Its documentation gives the
//! details.
//!
//! # Features
//!
//! - `windows-interop`: conversions between [`NtStatus`] and `NTSTATUS` of the
//!   [`windows`](https://crates.io/crates/windows) crate.
//!
//! [Dokany]: https://github.com/dokan-dev/dokany
//! [`dokan-sys`]: https://crates.io/crates/dokan-sys
//! [`memfs`]: https://github.com/dokan-dev/dokan-rust/tree/master/crates/dokan/examples/memfs
//! [`U16CStr`]: widestring::U16CStr
#![cfg(windows)]

mod callbacks;
mod error;
mod file;
mod filler;
mod handler;
mod mount;
mod operation;
mod pattern;
mod read;
mod request;
mod runtime;
mod security;
mod status;
mod text;
mod volume;

pub use widestring;

pub use dokan_sys::{
    DOKAN_DRIVER_NAME as DRIVER_NAME, DOKAN_MAJOR_API_VERSION as MAJOR_API_VERSION,
    DOKAN_NP_NAME as NP_NAME, DOKAN_VERSION as WRAPPER_VERSION,
};

pub use crate::{
    error::RequestError,
    file::{EntryKind, FileAttributes, FileInfo, FileTimeOperation, FileTimes},
    filler::{DirectoryFiller, FillDataError, FindData, FindStreamData, StreamFiller},
    handler::{FileSystemHandler, WritePosition},
    mount::{DeviceType, MountError, MountFlags, MountOptions, MountPoint, mount_points},
    operation::{OpenFile, OperationInfo},
    pattern::is_name_in_expression,
    read::ReadBuffer,
    request::{
        AccessRights, CreateDisposition, CreateFileRequest, CreateOptions, CreatedFile,
        ShareAccess, Win32CreateFlags,
    },
    runtime::{
        DebugStream, driver_version, library_version, set_debug_stream, set_driver_debug,
        set_library_debug,
    },
    security::{SecurityContext, SecurityDescriptorRef, SecurityInformation},
    status::{NtStatus, OperationResult},
    text::WideStringRef,
    volume::{DiskSpace, MountedVolume, VolumeFeatures, VolumeHandle, VolumeInfo, unmount},
};
