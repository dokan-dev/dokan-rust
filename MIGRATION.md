# Migration

This guide leads to version 0.5 of `dokan` and `dokan-sys`. Version 0.5 is the first release after
0.3.1 on crates.io. The guide also covers 0.4.0, which was only in the repository. If you come from
0.3.1, ignore the parts that name only 0.4.

## A drop unmounts the volume

This is the most important change. In the old versions, the drop of a `FileSystem` waited until
someone unmounted the volume. In 0.5, the drop of a `MountedVolume` unmounts it at once. Call `wait`
to serve the volume:

```rust
// 0.3 and 0.4
let file_system = mounter.mount()?;
drop(file_system); // Blocks until the unmount.

// 0.5
let volume = MountOptions::new().mount(handler, mount_point)?;
volume.wait(); // Blocks until the unmount.
```

## Mount

Options are a builder. The mount takes the handler and the mount point. It owns both.

```rust
// 0.4. In 0.3, `new` borrowed each argument, and `mount` took `&mut self`.
dokan::init();
let options = MountOptions {
    flags: MountFlags::ALT_STREAM,
    timeout: Duration::from_secs(60),
    ..Default::default()
};
let file_system = FileSystemMounter::new(handler, &mount_point, options).mount()?;
drop(file_system);
dokan::shutdown();

// 0.5
MountOptions::new()
    .flags(MountFlags::ALT_STREAM)
    .timeout(Duration::from_secs(60))
    .mount(handler, &mount_point)?
    .wait();
```

`init` and `shutdown` have no replacement. The crate starts the native library with the first
volume and ends it after the last one. No other function needs it.

| 0.3.1 and 0.4.0 | 0.5 |
|---|---|
| `init`, `shutdown` | remove the calls |
| `FileSystemMounter::new(…).mount()` | `MountOptions::mount(handler, mount_point)` |
| fields of `MountOptions` | functions of the same name |
| `MountOptions::volume_security_descriptor` as `[SCHAR; 16384]` (0.3) or `Option<Vec<u8>>` (0.4) | `.volume_security_descriptor(bytes)`. Too many bytes are `MountError::SecurityDescriptorTooLarge`, not a panic. |
| `FileSystem` | `MountedVolume` |
| `FileSystem::instance()` | `MountedVolume::handle()` |
| `FileSystem: PartialEq` | removed |
| `FileSystemHandle` | `VolumeHandle` |
| `FileSystemMountError` | `MountError` |
| `FileSystemMountError::from(i32)` | removed. An unknown code is `MountError::Unknown(code)`. |
| `unmount(…) -> bool` | `unmount(…) -> Result<(), RequestError>` |

`mount`, `unmount` and the notifications take `&str` or UTF-16 text, so `"M:"` works. To stop a volume,
for example for Ctrl+C, call `unmount` of its handle:

```rust
let volume = MountOptions::new().mount(handler, "M:")?;
let handle = volume.handle();
ctrlc::set_handler(move || drop(handle.unmount()))?;
volume.wait();
```

`MountedVolume::wait_timeout` waits for a limited time, and `mount_point` returns the drive letter that
Windows chose.

## Handler

The trait has no lifetime parameters (they went away in 0.4), and the handler and its `Context` are
`Send + Sync + 'static`. Each callback for an open file gets one `OpenFile` in place of the path, the
`OperationInfo` and the context:

```rust
// 0.4
fn read_file(
    &self,
    file_name: &U16CStr,
    offset: u64,
    buffer: &mut [u8],
    info: &OperationInfo<'_, Self>,
    context: &Self::Context,
) -> OperationResult<u32>;

// 0.5
fn read_file(
    &self,
    file: &OpenFile<'_, Self::Context>, // file.path(), file.context(), file.info()
    offset: u64,
    buffer: &mut ReadBuffer<'_>,
) -> OperationResult<()>;
```

| 0.3.1 and 0.4.0 | 0.5 |
|---|---|
| `create_file` with eight arguments (0.3) | `create_file(&CreateFileRequest<'_>)` |
| `CreateFileRequest<'_, Self>`, field `operation` (0.4) | `CreateFileRequest<'_>`, field `info` |
| `CreateFileInfo { context, is_dir, new_file_created }` | `CreatedFile::new(context, kind)` or `CreatedFile::existing(context, kind)` |
| `delete_file`, `delete_directory` | `check_delete(file)` |
| `write_file` with `offset: i64` and `info.write_to_eof()` | `write_file` with a `WritePosition` |
| `read_file` fills a slice and returns `u32` | fills a `ReadBuffer` |
| `write_file` returns `u32` | returns `usize` |
| `set_file_time` with three times | `set_file_time(file, &FileTimes<FileTimeOperation>)` |
| `creation_time`, `last_access_time`, `last_write_time` of `FileInfo` and `FindData` | `times: FileTimes` |
| `set_end_of_file`, `set_allocation_size`, `lock_file`, `unlock_file` with `i64` | with `u64` |
| `get_file_information` | `file_information` |
| `get_disk_free_space`, `DiskSpaceInfo { byte_count, free_byte_count, available_byte_count }` | `disk_space`, `DiskSpace { total, free, available }` |
| `get_volume_information` | `volume_information` |
| `get_file_security` with a pointer and a length (0.3) or a slice (0.4) | `file_security(file, parts, buffer)` |
| `mounted` and `unmounted` return a result, which Dokany ignored | return nothing |
| `OperationInfo<'_, Self>` | `OperationInfo<'_>` |

### Removal of a file

`delete_file` and `delete_directory` never removed a file. They checked that the removal is
possible, and `cleanup` removed the file. One callback with a clear name takes their place:

```rust
// 0.4
fn delete_directory(
    &self,
    _file_name: &U16CStr,
    info: &OperationInfo<'_, Self>,
    context: &Self::Context,
) -> OperationResult<()> {
    if info.delete_pending() && !context.is_empty() {
        return Err(STATUS_DIRECTORY_NOT_EMPTY);
    }
    Ok(())
}

// 0.5. `file.is_dir()` tells a directory from a file. The crate handles the
// cancellation of a request.
fn check_delete(&self, file: &OpenFile<'_, Self::Context>) -> OperationResult<()> {
    if !file.context().is_empty() {
        return Err(NtStatus::DIRECTORY_NOT_EMPTY);
    }
    Ok(())
}

// The removal is still in `cleanup`.
fn cleanup(&self, file: &OpenFile<'_, Self::Context>) {
    if file.info().delete_pending() {
        file.context().remove();
    }
}
```

### Read a file

`ReadBuffer` counts the bytes, and it does not set the buffer to zero for data that is in memory:

```rust
// Content in memory.
buffer.copy_from(&self.content, offset);
// A function that reads to a slice, here `FileExt::seek_read`.
buffer.fill_with(|bytes| self.file.seek_read(bytes, offset))?;
```

### Open a file

`CreateFileRequest::check_existing(kind)` and `check_missing()` do the checks that each file system
needs, with the status that Windows expects. A handler can now return `NtStatus::ACCESS_DENIED` for
each request. Before, if the caller asked for the right to remove the file, Dokany opened the parent
directory after this status, and could then remove the file
([dokany#1725](https://github.com/dokan-dev/dokany/issues/1725)). The crate now has a workaround. If
your handler has one, remove it.

### Attributes

Return only the attributes that you know. The crate adds `FileAttributes::NORMAL` where Windows needs
it, and `FileAttributes::DIRECTORY` for an open directory. `FileInfo` has a default value, and
`FindData::new(name, &info)` uses the same information for a list.

### Information about a request

| 0.3.1 and 0.4.0 | 0.5 |
|---|---|
| `OperationInfo::delete_on_close` (0.3), `delete_pending` (0.4) | `delete_pending` |
| `pid` | `process_id` |
| `paging_io`, `synchronous_io` | `is_paging_io`, `is_synchronous_io` |
| `no_cache` | `is_uncached` |
| `single_thread` | `is_single_threaded` |
| `write_to_eof` | `WritePosition::End` |
| `reset_timeout(…) -> bool` | `reset_timeout(…) -> Result<(), RequestError>` |
| `requester_token() -> Option<OwnedHandle>` | `requester_token() -> io::Result<OwnedHandle>` |
| `new`, `file_info`, `mount_options`, `handler`, `context`, `drop_context` (0.3) | not public. Use `OpenFile::context`. |

### Lists of files and streams

In 0.3, `find_files`, `find_files_with_pattern` and `find_streams` got a closure. Since 0.4, they get
a `DirectoryFiller` or a `StreamFiller`:

```rust
// 0.3
fill_find_data(&FindData { attributes, file_name: name.to_ucstring(), .. })?;

// 0.5
filler.push(&FindData { attributes, name: name.into(), .. })?;
```

| 0.3.1 and 0.4.0 | 0.5 |
|---|---|
| `FindData::file_name: U16CString` (0.3) | `FindData::name: WideStringRef`, from UTF-8 or UTF-16 |
| `FindData::file_size`, `FileInfo::file_size` | `size`, as in `FindStreamData` |
| `FindStreamData::size: i64` | `u64` |
| `FindStreamData::name: U16CString` (0.3) | `WideStringRef` |
| `FillDataError::BufferFull` (0.3), `FillDataStatus` (0.4) | removed. The filler ignores entries that do not fit. Use `is_full` to stop early. |
| `FillDataError::EmbeddedNull` (0.4) | `FillDataError::EmbeddedNul` |
| `FillDataResult` | `Result<(), FillDataError>` |

## Errors

`NtStatus` is the error of each callback. In 0.3, it was the `NTSTATUS` of `winapi`.

```rust
// 0.3
return Err(winapi::shared::ntstatus::STATUS_ACCESS_DENIED);
// 0.4
return Err(dokan::status::STATUS_ACCESS_DENIED);
// 0.5
return Err(NtStatus::ACCESS_DENIED);
```

| 0.3.1 and 0.4.0 | 0.5 |
|---|---|
| `status::ACCESS_DENIED`, `status::STATUS_ACCESS_DENIED` (0.4) | `NtStatus::ACCESS_DENIED` |
| `NtStatus::from(i32)`, `i32::from(NtStatus)` (0.4) | `NtStatus::from_raw`, `NtStatus::into_raw` |
| the feature `windows-interop` (0.4) | `NtStatus::from_raw(status.0)`, `NTSTATUS(status.into_raw())` |
| `map_win32_error_to_ntstatus(code)` | `NtStatus::from_win32_error(code)` |
| `win32_ensure(condition)?` | `if !condition { return Err(io::Error::last_os_error().into()) }` |

An `io::Error` converts to an `NtStatus`, so `?` works on the functions of `std`. An `Err` with a
status of success, such as `NtStatus::SUCCESS`, becomes `NtStatus::INTERNAL_ERROR`.

## Notifications

The functions are now methods of `VolumeHandle`. A path starts at the root, as in the callbacks. The
drive letter goes away, and a volume that is mounted on a directory works too.

```rust
// 0.3 and 0.4
notify_rename(&instance, u16cstr!("M:\\a"), u16cstr!("M:\\b"), false, true);

// 0.5
handle.notify_renamed("\\a", "\\b", EntryKind::File)?;
```

| 0.3.1 and 0.4.0 | 0.5 |
|---|---|
| `notify_create(instance, path, is_dir)` | `handle.notify_created(path, kind)` |
| `notify_delete(instance, path, is_dir)` | `handle.notify_removed(path, kind)` |
| `notify_update(instance, path)` | `handle.notify_updated(path)` |
| `notify_xattr_update(instance, path)` | `handle.notify_xattr_updated(path)` |
| `notify_rename(instance, old, new, is_dir, is_same_dir)` | `handle.notify_renamed(old, new, kind)` |

## Flags and other functions

In 0.3, flags were integers of `winapi`. Since 0.4, they are the types `AccessRights`,
`FileAttributes`, `ShareAccess`, `CreateDisposition`, `CreateOptions`, `SecurityInformation` and
`VolumeFeatures`. Convert an integer with `from_bits_retain`, and get it with `bits`.

| 0.3.1 and 0.4.0 | 0.5 |
|---|---|
| `VolumeInfo::fs_flags` (0.3) | `VolumeInfo::features` |
| `IO_SECURITY_CONTEXT` (0.3) | `SecurityContext` |
| `AccessMask` (0.4) | `u32` |
| `map_kernel_to_user_create_file_flags(…)` | `request.to_win32()` or `Win32CreateFlags::from_kernel(…)` |
| `UserCreateFileFlags` | `Win32CreateFlags` |
| `list_mount_points(unc_only) -> Option<MountPointList>` | `mount_points() -> Vec<MountPoint>`. Select those with a `unc_name` yourself. |
| `MountPointInfo<'_>` | `MountPoint`, which owns its texts |
| `MountPointInfo::session_id` with `u32::MAX` | `None` |
| `get_lib_version` | `library_version` |
| `get_driver_version`, 0 without a driver | `driver_version`, `None` without a driver |
| `set_lib_debug_mode` | `set_library_debug` |
| `set_driver_debug_mode(…) -> bool` | `set_driver_debug(…) -> Result<(), RequestError>` |
| `DebugStream::Stdout` | `DebugStream::Debugger`. Dokany never used the standard output. |

`WRAPPER_VERSION`, `DRIVER_NAME`, `NP_NAME`, `MAJOR_API_VERSION` and `is_name_in_expression` did not
change. `DeviceType`, `MountError`, `FillDataError`, `RequestError`, `CreateFileRequest`,
`Win32CreateFlags` and `MountPoint` are `#[non_exhaustive]`.

## dokan-sys

From 0.4.0 to 0.5, only `DOKAN_VERSION` changed, from 230 to 231. From 0.3.1:

- The types come from the C headers, not from `winapi` and `libc`. The crate exports aliases such as
  `BOOL`, `HANDLE` and `NTSTATUS`.
- The functions have the ABI `extern "system"`, and the callbacks are `unsafe`.
- Some fields of `DOKAN_OPERATIONS` have the suffix `W`, for example `MoveFileW` and
  `GetFileSecurityW`.
- `DOKAN_FILE_INFO::DeleteOnClose` is `DeletePending`.
