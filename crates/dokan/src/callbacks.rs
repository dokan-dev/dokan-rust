//! The C functions that Dokany calls, and the table that names them.
//!
//! # Contract of Dokany
//!
//! Each `SAFETY` comment of this module relies on these facts for the time of
//! one call:
//!
//! - Each string is NUL-terminated and does not change.
//! - Each output pointer is valid for a write, or null where the C interface
//!   permits it. No other thread uses it.
//! - Each buffer has the length that the call states. The content of an output
//!   buffer can be uninitialized.
//! - `info` points to a record that only this call uses. `DokanOptions` points
//!   to the options of the mount, so `GlobalContext` is the handler.
//! - `Context` is zero, or the value that `create_file` stored for this file.
//!   `close_file` is the last call that gets it.

mod guard;

use std::{marker::PhantomData, slice};

use dokan_sys::{
    ACCESS_MASK, BOOL, DOKAN_OPERATIONS, DWORD, FILETIME, LONGLONG, LPBY_HANDLE_FILE_INFORMATION,
    LPCVOID, LPCWSTR, LPDWORD, LPVOID, LPWSTR, NTSTATUS, PDOKAN_FILE_INFO,
    PDOKAN_IO_SECURITY_CONTEXT, PFillFindData, PFillFindStreamData, PSECURITY_DESCRIPTOR,
    PSECURITY_INFORMATION, PULONG, PULONGLONG, PVOID, ULONG,
};
use widestring::U16CStr;

use crate::{
    AccessRights, CreateDisposition, CreateFileRequest, CreateOptions, DirectoryFiller,
    FileAttributes, FileSystemHandler, FileTimeOperation, NtStatus, OpenFile, OperationInfo,
    OperationResult, SecurityContext, SecurityInformation, ShareAccess, StreamFiller,
    WritePosition,
};

/// The C functions for one type of handler.
pub(crate) struct Callbacks<H>(PhantomData<H>);

#[expect(unsafe_code, reason = "Dokany calls these functions with raw pointers")]
impl<H: FileSystemHandler> Callbacks<H> {
    /// The table for `DokanCreateFileSystem`.
    pub(crate) const TABLE: DOKAN_OPERATIONS = DOKAN_OPERATIONS {
        ZwCreateFile: Some(Self::create_file),
        Cleanup: Some(Self::cleanup),
        CloseFile: Some(Self::close_file),
        ReadFile: Some(Self::read_file),
        WriteFile: Some(Self::write_file),
        FlushFileBuffers: Some(Self::flush_file_buffers),
        GetFileInformation: Some(Self::get_file_information),
        FindFiles: Some(Self::find_files),
        FindFilesWithPattern: Some(Self::find_files_with_pattern),
        SetFileAttributesW: Some(Self::set_file_attributes),
        SetFileTime: Some(Self::set_file_time),
        DeleteFileW: Some(Self::delete_file),
        DeleteDirectory: Some(Self::delete_directory),
        MoveFileW: Some(Self::move_file),
        SetEndOfFile: Some(Self::set_end_of_file),
        SetAllocationSize: Some(Self::set_allocation_size),
        LockFile: Some(Self::lock_file),
        UnlockFile: Some(Self::unlock_file),
        GetDiskFreeSpaceW: Some(Self::get_disk_free_space),
        GetVolumeInformationW: Some(Self::get_volume_information),
        Mounted: Some(Self::mounted),
        Unmounted: Some(Self::unmounted),
        GetFileSecurityW: Some(Self::get_file_security),
        SetFileSecurityW: Some(Self::set_file_security),
        FindStreams: Some(Self::find_streams),
    };

    /// Run `operation` for an open file, and return its status.
    ///
    /// # Safety
    ///
    /// `path` and `info` are arguments of the current call of Dokany.
    unsafe fn on_file(
        path: LPCWSTR,
        info: PDOKAN_FILE_INFO,
        operation: impl FnOnce(&H, &OpenFile<'_, H::Context>) -> OperationResult<()>,
    ) -> NTSTATUS {
        guard::status(|| {
            // SAFETY: The caller passes the arguments of the current call.
            let (path, info) = unsafe { (U16CStr::from_ptr_str(path), OperationInfo::new(info)) };
            // SAFETY: The table of `H` is only in a mount with a handler of
            // this type.
            let (handler, context) = unsafe { (info.handler::<H>(), info.context()?) };
            operation(handler, &OpenFile::new(path, context, &info))
        })
    }

    /// Run `operation` for the volume, and return its status.
    ///
    /// # Safety
    ///
    /// `info` is an argument of the current call of Dokany.
    unsafe fn on_volume(
        info: PDOKAN_FILE_INFO,
        operation: impl FnOnce(&H, &OperationInfo<'_>) -> OperationResult<()>,
    ) -> NTSTATUS {
        guard::status(|| {
            // SAFETY: The caller passes the argument of the current call.
            let info = unsafe { OperationInfo::new(info) };
            // SAFETY: The table of `H` is only in a mount with a handler of
            // this type.
            operation(unsafe { info.handler::<H>() }, &info)
        })
    }

    unsafe extern "system" fn create_file(
        path: LPCWSTR,
        security: PDOKAN_IO_SECURITY_CONTEXT,
        desired_access: ACCESS_MASK,
        file_attributes: ULONG,
        share_access: ULONG,
        disposition: ULONG,
        options: ULONG,
        info: PDOKAN_FILE_INFO,
    ) -> NTSTATUS {
        guard::status(|| {
            // SAFETY: The arguments are those of the current call. Dokany
            // fills the security context before it calls.
            let (path, security, mut info) = unsafe {
                (
                    U16CStr::from_ptr_str(path),
                    SecurityContext::new(&*security),
                    OperationInfo::new(info),
                )
            };
            // SAFETY: The table of `H` is only in a mount with a handler of
            // this type. Windows can use a file object again without a close.
            unsafe { info.drop_context::<H::Context>() };
            let disposition = CreateDisposition::try_from(disposition)
                .map_err(|_| NtStatus::INVALID_PARAMETER)?;
            // SAFETY: As above.
            let handler = unsafe { info.handler::<H>() };
            let created = handler.create_file(&CreateFileRequest {
                path,
                security,
                desired_access: AccessRights::from_bits_retain(desired_access),
                file_attributes: FileAttributes::from_bits_retain(file_attributes),
                share_access: ShareAccess::from_bits_retain(share_access),
                disposition,
                options: CreateOptions::from_bits_retain(options),
                info: &info,
            })?;
            // SAFETY: As above.
            unsafe { info.set_context(created.context, created.kind.is_dir()) };
            // Dokany takes this status as a success for these dispositions. It
            // then reports to the caller that the file existed.
            let reports_existing = matches!(
                disposition,
                CreateDisposition::OpenIf
                    | CreateDisposition::OverwriteIf
                    | CreateDisposition::Supersede
            );
            if reports_existing && !created.is_new {
                Err(NtStatus::OBJECT_NAME_COLLISION)
            } else {
                Ok(())
            }
        })
    }

    unsafe extern "system" fn cleanup(path: LPCWSTR, info: PDOKAN_FILE_INFO) {
        // SAFETY: The arguments are those of the current call. The function
        // has no status to return.
        unsafe {
            Self::on_file(path, info, |handler, file| {
                handler.cleanup(file);
                Ok(())
            });
        }
    }

    unsafe extern "system" fn close_file(path: LPCWSTR, info: PDOKAN_FILE_INFO) {
        // SAFETY: The arguments are those of the current call. The function
        // has no status to return.
        unsafe {
            Self::on_file(path, info, |handler, file| {
                handler.close_file(file);
                Ok(())
            });
        }
        // This runs also after a panic of the handler.
        guard::status(|| {
            // SAFETY: `info` is the argument of the current call, and the
            // references of `on_file` are gone. The table of `H` is only in a
            // mount with a handler of this type.
            unsafe { OperationInfo::new(info).drop_context::<H::Context>() };
            Ok(())
        });
    }

    unsafe extern "system" fn read_file(
        path: LPCWSTR,
        buffer: LPVOID,
        buffer_length: DWORD,
        read_length: LPDWORD,
        offset: LONGLONG,
        info: PDOKAN_FILE_INFO,
    ) -> NTSTATUS {
        let operation = |handler: &H, file: &OpenFile<'_, H::Context>| {
            let offset = unsigned(offset)?;
            // SAFETY: Dokany gives the buffer and its length to this call.
            let buffer = unsafe { output(buffer.cast::<u8>(), buffer_length) }?;
            let count = handler.read_file(file, offset, buffer)?;
            let count = check_count(count, buffer_length)?;
            // SAFETY: Dokany passes a valid pointer for the count.
            unsafe { read_length.write(count) };
            Ok(())
        };
        // SAFETY: The arguments are those of the current call.
        unsafe { Self::on_file(path, info, operation) }
    }

    unsafe extern "system" fn write_file(
        path: LPCWSTR,
        buffer: LPCVOID,
        buffer_length: DWORD,
        written_length: LPDWORD,
        offset: LONGLONG,
        info: PDOKAN_FILE_INFO,
    ) -> NTSTATUS {
        let operation = |handler: &H, file: &OpenFile<'_, H::Context>| {
            // SAFETY: Dokany gives the buffer and its length to this call.
            let buffer = unsafe { input(buffer.cast::<u8>(), buffer_length) }?;
            let position = if file.info().writes_to_end() {
                WritePosition::End
            } else {
                WritePosition::At(unsigned(offset)?)
            };
            let count = handler.write_file(file, position, buffer)?;
            let count = check_count(count, buffer_length)?;
            // SAFETY: Dokany passes a valid pointer for the count.
            unsafe { written_length.write(count) };
            Ok(())
        };
        // SAFETY: The arguments are those of the current call.
        unsafe { Self::on_file(path, info, operation) }
    }

    unsafe extern "system" fn flush_file_buffers(
        path: LPCWSTR,
        info: PDOKAN_FILE_INFO,
    ) -> NTSTATUS {
        // SAFETY: The arguments are those of the current call.
        unsafe { Self::on_file(path, info, H::flush_file_buffers) }
    }

    unsafe extern "system" fn get_file_information(
        path: LPCWSTR,
        buffer: LPBY_HANDLE_FILE_INFORMATION,
        info: PDOKAN_FILE_INFO,
    ) -> NTSTATUS {
        let operation = |handler: &H, file: &OpenFile<'_, H::Context>| {
            let file = handler.file_information(file)?;
            // SAFETY: Dokany passes a valid pointer for the record.
            unsafe { buffer.write(file.to_raw_struct()) };
            Ok(())
        };
        // SAFETY: The arguments are those of the current call.
        unsafe { Self::on_file(path, info, operation) }
    }

    unsafe extern "system" fn find_files(
        path: LPCWSTR,
        fill: PFillFindData,
        info: PDOKAN_FILE_INFO,
    ) -> NTSTATUS {
        // SAFETY: `fill` and `info` belong to the current call, and the filler
        // does not outlive it.
        let filler = unsafe { DirectoryFiller::new(fill, info) };
        let operation = |handler: &H, file: &OpenFile<'_, H::Context>| {
            let mut filler = filler.ok_or(NtStatus::INVALID_PARAMETER)?;
            handler.find_files(file, &mut filler)?;
            check_filled(filler.is_full())
        };
        // SAFETY: The arguments are those of the current call.
        unsafe { Self::on_file(path, info, operation) }
    }

    unsafe extern "system" fn find_files_with_pattern(
        path: LPCWSTR,
        pattern: LPCWSTR,
        fill: PFillFindData,
        info: PDOKAN_FILE_INFO,
    ) -> NTSTATUS {
        // SAFETY: `fill` and `info` belong to the current call, and the filler
        // does not outlive it.
        let filler = unsafe { DirectoryFiller::new(fill, info) };
        let operation = |handler: &H, file: &OpenFile<'_, H::Context>| {
            let mut filler = filler.ok_or(NtStatus::INVALID_PARAMETER)?;
            // SAFETY: Dokany passes a NUL-terminated pattern.
            let pattern = unsafe { U16CStr::from_ptr_str(pattern) };
            handler.find_files_with_pattern(file, pattern, &mut filler)?;
            check_filled(filler.is_full())
        };
        // SAFETY: The arguments are those of the current call.
        unsafe { Self::on_file(path, info, operation) }
    }

    unsafe extern "system" fn set_file_attributes(
        path: LPCWSTR,
        attributes: DWORD,
        info: PDOKAN_FILE_INFO,
    ) -> NTSTATUS {
        let attributes = FileAttributes::from_bits_retain(attributes);
        // SAFETY: The arguments are those of the current call.
        unsafe {
            Self::on_file(path, info, |handler, file| {
                handler.set_file_attributes(file, attributes)
            })
        }
    }

    unsafe extern "system" fn set_file_time(
        path: LPCWSTR,
        creation: *const FILETIME,
        last_access: *const FILETIME,
        last_write: *const FILETIME,
        info: PDOKAN_FILE_INFO,
    ) -> NTSTATUS {
        let operation = |handler: &H, file: &OpenFile<'_, H::Context>| {
            // SAFETY: Dokany passes null or a valid pointer for each time.
            let times = unsafe { [creation.as_ref(), last_access.as_ref(), last_write.as_ref()] };
            let [creation, last_access, last_write] = times.map(FileTimeOperation::from_raw);
            handler.set_file_time(
                file,
                creation.ok_or(NtStatus::INVALID_PARAMETER)?,
                last_access.ok_or(NtStatus::INVALID_PARAMETER)?,
                last_write.ok_or(NtStatus::INVALID_PARAMETER)?,
            )
        };
        // SAFETY: The arguments are those of the current call.
        unsafe { Self::on_file(path, info, operation) }
    }

    unsafe extern "system" fn delete_file(path: LPCWSTR, info: PDOKAN_FILE_INFO) -> NTSTATUS {
        // SAFETY: The arguments are those of the current call.
        unsafe { Self::on_file(path, info, set_delete_pending) }
    }

    unsafe extern "system" fn delete_directory(path: LPCWSTR, info: PDOKAN_FILE_INFO) -> NTSTATUS {
        // SAFETY: The arguments are those of the current call.
        unsafe { Self::on_file(path, info, set_delete_pending) }
    }

    unsafe extern "system" fn move_file(
        path: LPCWSTR,
        new_path: LPCWSTR,
        replace_if_existing: BOOL,
        info: PDOKAN_FILE_INFO,
    ) -> NTSTATUS {
        let operation = |handler: &H, file: &OpenFile<'_, H::Context>| {
            // SAFETY: Dokany passes a NUL-terminated path.
            let new_path = unsafe { U16CStr::from_ptr_str(new_path) };
            // The driver copies the flags of `FileRenameInformationEx` to this
            // value. A POSIX rename that replaces a file sends 3, not 1.
            handler.move_file(file, new_path, replace_if_existing != 0)
        };
        // SAFETY: The arguments are those of the current call.
        unsafe { Self::on_file(path, info, operation) }
    }

    unsafe extern "system" fn set_end_of_file(
        path: LPCWSTR,
        offset: LONGLONG,
        info: PDOKAN_FILE_INFO,
    ) -> NTSTATUS {
        // SAFETY: The arguments are those of the current call.
        unsafe {
            Self::on_file(path, info, |handler, file| {
                handler.set_end_of_file(file, unsigned(offset)?)
            })
        }
    }

    unsafe extern "system" fn set_allocation_size(
        path: LPCWSTR,
        size: LONGLONG,
        info: PDOKAN_FILE_INFO,
    ) -> NTSTATUS {
        // SAFETY: The arguments are those of the current call.
        unsafe {
            Self::on_file(path, info, |handler, file| {
                handler.set_allocation_size(file, unsigned(size)?)
            })
        }
    }

    unsafe extern "system" fn lock_file(
        path: LPCWSTR,
        offset: LONGLONG,
        length: LONGLONG,
        info: PDOKAN_FILE_INFO,
    ) -> NTSTATUS {
        // SAFETY: The arguments are those of the current call.
        unsafe {
            Self::on_file(path, info, |handler, file| {
                handler.lock_file(file, bits(offset), bits(length))
            })
        }
    }

    unsafe extern "system" fn unlock_file(
        path: LPCWSTR,
        offset: LONGLONG,
        length: LONGLONG,
        info: PDOKAN_FILE_INFO,
    ) -> NTSTATUS {
        // SAFETY: The arguments are those of the current call.
        unsafe {
            Self::on_file(path, info, |handler, file| {
                handler.unlock_file(file, bits(offset), bits(length))
            })
        }
    }

    unsafe extern "system" fn get_disk_free_space(
        available: PULONGLONG,
        total: PULONGLONG,
        free: PULONGLONG,
        info: PDOKAN_FILE_INFO,
    ) -> NTSTATUS {
        let operation = |handler: &H, info: &OperationInfo<'_>| {
            let space = handler.disk_space(info)?;
            // SAFETY: Dokany passes null or a valid pointer for each value.
            unsafe {
                store(available, space.available);
                store(total, space.total);
                store(free, space.free);
            }
            Ok(())
        };
        // SAFETY: `info` is the argument of the current call.
        unsafe { Self::on_volume(info, operation) }
    }

    unsafe extern "system" fn get_volume_information(
        name: LPWSTR,
        name_length: DWORD,
        serial_number: LPDWORD,
        max_component_length: LPDWORD,
        features: LPDWORD,
        fs_name: LPWSTR,
        fs_name_length: DWORD,
        info: PDOKAN_FILE_INFO,
    ) -> NTSTATUS {
        let operation = |handler: &H, info: &OperationInfo<'_>| {
            let volume = handler.volume_information(info)?;
            for (text, buffer, length) in [
                (volume.name, name, name_length),
                (volume.fs_name, fs_name, fs_name_length),
            ] {
                if !buffer.is_null() {
                    // SAFETY: Dokany gives the buffer and its length in UTF-16
                    // units to this call.
                    let buffer = unsafe { output(buffer, length) }?;
                    text.copy_truncated(buffer)
                        .map_err(|_| NtStatus::INVALID_PARAMETER)?;
                }
            }
            // SAFETY: Dokany passes null or a valid pointer for each value.
            unsafe {
                store(serial_number, volume.serial_number);
                store(max_component_length, volume.max_component_length);
                store(features, volume.features.bits());
            }
            Ok(())
        };
        // SAFETY: `info` is the argument of the current call.
        unsafe { Self::on_volume(info, operation) }
    }

    unsafe extern "system" fn mounted(mount_point: LPCWSTR, info: PDOKAN_FILE_INFO) -> NTSTATUS {
        let operation = |handler: &H, info: &OperationInfo<'_>| {
            // SAFETY: Dokany passes a NUL-terminated mount point.
            let mount_point = unsafe { U16CStr::from_ptr_str(mount_point) };
            handler.mounted(mount_point, info);
            Ok(())
        };
        // SAFETY: `info` is the argument of the current call.
        unsafe { Self::on_volume(info, operation) }
    }

    unsafe extern "system" fn unmounted(info: PDOKAN_FILE_INFO) -> NTSTATUS {
        // SAFETY: `info` is the argument of the current call.
        unsafe {
            Self::on_volume(info, |handler, info| {
                handler.unmounted(info);
                Ok(())
            })
        }
    }

    unsafe extern "system" fn get_file_security(
        path: LPCWSTR,
        security_information: PSECURITY_INFORMATION,
        descriptor: PSECURITY_DESCRIPTOR,
        descriptor_length: ULONG,
        length_needed: PULONG,
        info: PDOKAN_FILE_INFO,
    ) -> NTSTATUS {
        let operation = |handler: &H, file: &OpenFile<'_, H::Context>| {
            // SAFETY: Dokany passes a valid pointer to the requested parts, and
            // gives the buffer and its length to this call.
            let (parts, buffer) = unsafe {
                (
                    SecurityInformation::from_bits_retain(security_information.read()),
                    output(descriptor.cast::<u8>(), descriptor_length)?,
                )
            };
            let needed = handler.file_security(file, parts, buffer)?;
            let needed = u32::try_from(needed).map_err(|_| NtStatus::INVALID_PARAMETER)?;
            // SAFETY: Dokany passes a valid pointer for the length.
            unsafe { length_needed.write(needed) };
            check_filled(needed > descriptor_length)
        };
        // SAFETY: The arguments are those of the current call.
        unsafe { Self::on_file(path, info, operation) }
    }

    unsafe extern "system" fn set_file_security(
        path: LPCWSTR,
        security_information: PSECURITY_INFORMATION,
        descriptor: PSECURITY_DESCRIPTOR,
        descriptor_length: ULONG,
        info: PDOKAN_FILE_INFO,
    ) -> NTSTATUS {
        let operation = |handler: &H, file: &OpenFile<'_, H::Context>| {
            // SAFETY: Dokany passes a valid pointer to the changed parts, and
            // gives the descriptor and its length to this call.
            let (parts, descriptor) = unsafe {
                (
                    SecurityInformation::from_bits_retain(security_information.read()),
                    input(descriptor.cast::<u8>(), descriptor_length)?,
                )
            };
            handler.set_file_security(file, parts, descriptor)
        };
        // SAFETY: The arguments are those of the current call.
        unsafe { Self::on_file(path, info, operation) }
    }

    unsafe extern "system" fn find_streams(
        path: LPCWSTR,
        fill: PFillFindStreamData,
        fill_context: PVOID,
        info: PDOKAN_FILE_INFO,
    ) -> NTSTATUS {
        // SAFETY: `fill` and `fill_context` belong to the current call, and the
        // filler does not outlive it.
        let filler = unsafe { StreamFiller::new(fill, fill_context) };
        let operation = |handler: &H, file: &OpenFile<'_, H::Context>| {
            let mut filler = filler.ok_or(NtStatus::INVALID_PARAMETER)?;
            handler.find_streams(file, &mut filler)?;
            check_filled(filler.is_full())
        };
        // SAFETY: The arguments are those of the current call.
        unsafe { Self::on_file(path, info, operation) }
    }
}

/// Handle both functions of Dokany that request or cancel a removal.
fn set_delete_pending<H: FileSystemHandler>(
    handler: &H,
    file: &OpenFile<'_, H::Context>,
) -> OperationResult<()> {
    handler.set_delete_pending(file, file.info().delete_pending())
}

/// Convert an offset or a size, which cannot be negative.
fn unsigned(value: i64) -> OperationResult<u64> {
    u64::try_from(value).map_err(|_| NtStatus::INVALID_PARAMETER)
}

/// Convert a part of a lock range. Windows permits each value of 64 bits.
fn bits(value: i64) -> u64 {
    u64::from_ne_bytes(value.to_ne_bytes())
}

/// Check the number of bytes that a handler reports.
fn check_count(count: usize, buffer_length: u32) -> OperationResult<u32> {
    u32::try_from(count)
        .ok()
        .filter(|count| *count <= buffer_length)
        .ok_or(NtStatus::INTERNAL_ERROR)
}

/// Return the status that tells Windows whether the output is complete.
fn check_filled(is_full: bool) -> OperationResult<()> {
    if is_full {
        Err(NtStatus::BUFFER_OVERFLOW)
    } else {
        Ok(())
    }
}

/// Take a buffer that Dokany filled.
///
/// # Safety
///
/// If `length` is not zero and `buffer` is not null, `buffer` is valid for
/// reads of `length` bytes. The bytes do not change during `'a`.
#[expect(unsafe_code, reason = "the C interface passes a pointer and a length")]
unsafe fn input<'a>(buffer: *const u8, length: u32) -> OperationResult<&'a [u8]> {
    if length == 0 {
        return Ok(&[]);
    }
    if buffer.is_null() {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    // SAFETY: The pointer is not null, and the caller ensures the rest.
    Ok(unsafe { slice::from_raw_parts(buffer, length as usize) })
}

/// Take a buffer that the handler fills. The function sets it to zero.
///
/// Dokany does not initialize the buffer of a read. A reference to
/// uninitialized memory is undefined behavior. The zeros also keep the old
/// content of the heap from a caller when a handler reports too many bytes.
///
/// # Safety
///
/// If `length` is not zero and `buffer` is not null, `buffer` is valid for
/// reads and writes of `length` elements. Nothing else uses it during `'a`. A
/// `T` of zero bytes is valid.
#[expect(unsafe_code, reason = "the C interface passes a pointer and a length")]
unsafe fn output<'a, T>(buffer: *mut T, length: u32) -> OperationResult<&'a mut [T]> {
    if length == 0 {
        return Ok(&mut []);
    }
    if buffer.is_null() {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    // SAFETY: The pointer is not null, and the caller ensures the rest. The
    // elements are initialized before the slice exists.
    Ok(unsafe {
        buffer.write_bytes(0, length as usize);
        slice::from_raw_parts_mut(buffer, length as usize)
    })
}

/// Write an optional output value.
///
/// # Safety
///
/// `target` is null or valid for a write.
#[expect(unsafe_code, reason = "the C interface passes a pointer")]
unsafe fn store<T>(target: *mut T, value: T) {
    if !target.is_null() {
        // SAFETY: The pointer is not null, so the caller ensures that it is
        // valid.
        unsafe { target.write(value) };
    }
}

#[cfg(test)]
mod tests;
