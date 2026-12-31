//! The trait that a file system implements.

use widestring::U16CStr;

use crate::{
    CreateFileRequest, CreatedFile, DirectoryFiller, DiskSpace, FileAttributes, FileInfo,
    FileTimeOperation, NtStatus, OpenFile, OperationInfo, OperationResult, SecurityInformation,
    StreamFiller, VolumeInfo,
};

/// Where a write starts.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub enum WritePosition {
    /// At this offset in bytes.
    At(u64),
    /// At the end of the file, wherever that is now.
    End,
}

/// Handles the requests for a volume.
///
/// Implement [`create_file`](Self::create_file) and the callbacks for the
/// operations that the file system supports. Each other callback returns
/// [`NtStatus::NOT_IMPLEMENTED`].
///
/// # The life of an open file
///
/// 1. [`create_file`](Self::create_file) opens or creates the file and returns
///    a [`Context`](Self::Context).
/// 2. The other callbacks get this context in an [`OpenFile`].
/// 3. [`cleanup`](Self::cleanup) runs when the caller closes the last handle. If
///    the removal is requested, the handler removes the file here.
/// 4. The memory manager can still read and write a mapped file.
/// 5. [`close_file`](Self::close_file) is the last callback. This crate then
///    drops the context.
///
/// # Threads
///
/// Dokany calls the handler from more than one thread at the same time, also
/// for one open file. [`MountOptions::single_thread`] prevents that.
///
/// [`MountOptions::single_thread`]: crate::MountOptions::single_thread
///
/// # Errors
///
/// Windows gets the [`NtStatus`] that a callback returns. An `Err` with a status
/// for which [`NtStatus::is_success`] is true becomes
/// [`NtStatus::INTERNAL_ERROR`], because there is no result for the caller.
///
/// # Panics
///
/// A panic of a callback does not stop the volume. The caller gets
/// [`NtStatus::INTERNAL_ERROR`].
#[expect(
    unused_variables,
    reason = "the names of the parameters are a part of the documentation"
)]
pub trait FileSystemHandler: Send + Sync + Sized + 'static {
    /// The state of an open file.
    ///
    /// More than one thread can use the context at the same time, and any
    /// thread can drop it.
    type Context: Send + Sync + 'static;

    /// Open or create a file or a directory.
    ///
    /// The [`disposition`](CreateFileRequest::disposition) states what to do if
    /// the object exists or does not exist. For the option
    /// [`DIRECTORY_FILE`](crate::CreateOptions::DIRECTORY_FILE), a file is an
    /// error, and for
    /// [`NON_DIRECTORY_FILE`](crate::CreateOptions::NON_DIRECTORY_FILE), a
    /// directory is one.
    ///
    /// The driver checks the share access. The handler checks the access rights.
    /// The option [`DELETE_ON_CLOSE`](crate::CreateOptions::DELETE_ON_CLOSE)
    /// needs no work here, except a check that the file can be removed.
    ///
    /// # Errors
    ///
    /// The usual values are [`NtStatus::OBJECT_NAME_NOT_FOUND`],
    /// [`NtStatus::OBJECT_PATH_NOT_FOUND`], [`NtStatus::OBJECT_NAME_COLLISION`],
    /// [`NtStatus::ACCESS_DENIED`], [`NtStatus::NOT_A_DIRECTORY`] and
    /// [`NtStatus::FILE_IS_A_DIRECTORY`].
    ///
    /// Take care with [`NtStatus::ACCESS_DENIED`] for a request with
    /// [`AccessRights::DELETE`](crate::AccessRights::DELETE). Dokany then asks
    /// for the parent directory with
    /// [`AccessRights::DELETE_CHILD`](crate::AccessRights::DELETE_CHILD). If the
    /// handler opens it, each later callback for the file gets the context of
    /// the directory, and a removal hits the directory. To refuse the request,
    /// return [`NtStatus::CANNOT_DELETE`].
    fn create_file(
        &self,
        request: &CreateFileRequest<'_>,
    ) -> OperationResult<CreatedFile<Self::Context>> {
        Err(NtStatus::NOT_IMPLEMENTED)
    }

    /// Finish the work for the last handle of an open file.
    ///
    /// If [`OperationInfo::delete_pending`] is true, remove the file or the
    /// directory now. This is the only place where a removal happens. The
    /// callback cannot report an error, so
    /// [`set_delete_pending`](Self::set_delete_pending) must check before that
    /// the removal is possible.
    ///
    /// Also release each lock that [`lock_file`](Self::lock_file) took for this
    /// file and that is left.
    fn cleanup(&self, file: &OpenFile<'_, Self::Context>) {}

    /// Release the resources of an open file.
    ///
    /// This is the last callback for the file. This crate drops the context
    /// after it, so most handlers do not need this callback.
    fn close_file(&self, file: &OpenFile<'_, Self::Context>) {}

    /// Read from a file, and return the number of bytes.
    ///
    /// The buffer holds zeros. A result of zero means the end of the file.
    ///
    /// # Errors
    ///
    /// A count that is larger than the buffer becomes
    /// [`NtStatus::INTERNAL_ERROR`].
    fn read_file(
        &self,
        file: &OpenFile<'_, Self::Context>,
        offset: u64,
        buffer: &mut [u8],
    ) -> OperationResult<usize> {
        Err(NtStatus::NOT_IMPLEMENTED)
    }

    /// Write to a file, and return the number of bytes.
    ///
    /// The write extends the file, except when
    /// [`OperationInfo::is_paging_io`] is true. Then write only the part before
    /// the end of the file.
    ///
    /// # Errors
    ///
    /// A count that is larger than `data` becomes [`NtStatus::INTERNAL_ERROR`].
    fn write_file(
        &self,
        file: &OpenFile<'_, Self::Context>,
        position: WritePosition,
        data: &[u8],
    ) -> OperationResult<usize> {
        Err(NtStatus::NOT_IMPLEMENTED)
    }

    /// Write the cached data of a file to the storage.
    ///
    /// # Errors
    ///
    /// Return the error of the storage.
    fn flush_file_buffers(&self, file: &OpenFile<'_, Self::Context>) -> OperationResult<()> {
        Err(NtStatus::NOT_IMPLEMENTED)
    }

    /// Return the attributes, the times and the size of a file.
    ///
    /// Windows needs this callback for almost each operation.
    ///
    /// # Errors
    ///
    /// Dokany replaces each error with [`NtStatus::INVALID_PARAMETER`].
    fn file_information(&self, file: &OpenFile<'_, Self::Context>) -> OperationResult<FileInfo> {
        Err(NtStatus::NOT_IMPLEMENTED)
    }

    /// List the entries of a directory.
    ///
    /// Pass each entry to `filler`. Dokany selects those that match the
    /// pattern of the caller, and adds `.` and `..`. It calls this function
    /// only if [`find_files_with_pattern`](Self::find_files_with_pattern)
    /// returns [`NtStatus::NOT_IMPLEMENTED`].
    ///
    /// # Errors
    ///
    /// Return the error of the file system.
    fn find_files(
        &self,
        directory: &OpenFile<'_, Self::Context>,
        filler: &mut DirectoryFiller<'_>,
    ) -> OperationResult<()> {
        Err(NtStatus::NOT_IMPLEMENTED)
    }

    /// List the entries of a directory that match a pattern.
    ///
    /// Implement this function only if the file system can select the entries
    /// itself. [`is_name_in_expression`](crate::is_name_in_expression) compares
    /// a name with the pattern.
    ///
    /// # Errors
    ///
    /// For [`NtStatus::NOT_IMPLEMENTED`], Dokany calls
    /// [`find_files`](Self::find_files) now and for the later requests of the
    /// same open directory.
    fn find_files_with_pattern(
        &self,
        directory: &OpenFile<'_, Self::Context>,
        pattern: &U16CStr,
        filler: &mut DirectoryFiller<'_>,
    ) -> OperationResult<()> {
        Err(NtStatus::NOT_IMPLEMENTED)
    }

    /// Replace the attributes of a file.
    ///
    /// Empty attributes mean that the caller does not change them. Dokany also
    /// calls this function before [`set_file_time`](Self::set_file_time).
    ///
    /// # Errors
    ///
    /// Return the error of the file system.
    fn set_file_attributes(
        &self,
        file: &OpenFile<'_, Self::Context>,
        attributes: FileAttributes,
    ) -> OperationResult<()> {
        Err(NtStatus::NOT_IMPLEMENTED)
    }

    /// Change the times of a file.
    ///
    /// # Errors
    ///
    /// Return the error of the file system.
    fn set_file_time(
        &self,
        file: &OpenFile<'_, Self::Context>,
        creation_time: FileTimeOperation,
        last_access_time: FileTimeOperation,
        last_write_time: FileTimeOperation,
    ) -> OperationResult<()> {
        Err(NtStatus::NOT_IMPLEMENTED)
    }

    /// Request the removal of a file or directory, or cancel the request.
    ///
    /// Do not remove the object here. Only check that the removal is possible,
    /// for example that a directory is empty. [`cleanup`](Self::cleanup)
    /// removes the object when the last handle closes and
    /// [`OperationInfo::delete_pending`] is true.
    ///
    /// The driver keeps the request, so a handler does not have to store it. It
    /// refuses new opens of the object itself.
    ///
    /// If `delete` is false, the caller cancels the request. Return `Ok(())`.
    ///
    /// # Errors
    ///
    /// The usual values are [`NtStatus::DIRECTORY_NOT_EMPTY`] and
    /// [`NtStatus::CANNOT_DELETE`].
    fn set_delete_pending(
        &self,
        file: &OpenFile<'_, Self::Context>,
        delete: bool,
    ) -> OperationResult<()> {
        Err(NtStatus::NOT_IMPLEMENTED)
    }

    /// Move a file or directory to another path of the volume.
    ///
    /// Replace an object at `new_path` only if `replace_if_existing` is true.
    ///
    /// # Errors
    ///
    /// Return [`NtStatus::OBJECT_NAME_COLLISION`] if an object exists and the
    /// caller does not replace it.
    fn move_file(
        &self,
        file: &OpenFile<'_, Self::Context>,
        new_path: &U16CStr,
        replace_if_existing: bool,
    ) -> OperationResult<()> {
        Err(NtStatus::NOT_IMPLEMENTED)
    }

    /// Set the size of a file. New bytes are zero.
    ///
    /// # Errors
    ///
    /// Return the error of the file system.
    fn set_end_of_file(
        &self,
        file: &OpenFile<'_, Self::Context>,
        size: u64,
    ) -> OperationResult<()> {
        Err(NtStatus::NOT_IMPLEMENTED)
    }

    /// Set the space that the storage reserves for a file.
    ///
    /// If `size` is less than the size of the file, cut the file. Otherwise the
    /// value is only a hint, and the size of the file does not change.
    ///
    /// # Errors
    ///
    /// Return the error of the file system.
    fn set_allocation_size(
        &self,
        file: &OpenFile<'_, Self::Context>,
        size: u64,
    ) -> OperationResult<()> {
        Err(NtStatus::NOT_IMPLEMENTED)
    }

    /// Lock a range of a file.
    ///
    /// Dokany calls this function only with
    /// [`MountFlags::FILELOCK_USER_MODE`](crate::MountFlags::FILELOCK_USER_MODE).
    ///
    /// # Errors
    ///
    /// The caller gets the same error for each value, except for
    /// [`NtStatus::NOT_IMPLEMENTED`].
    fn lock_file(
        &self,
        file: &OpenFile<'_, Self::Context>,
        offset: u64,
        length: u64,
    ) -> OperationResult<()> {
        Err(NtStatus::NOT_IMPLEMENTED)
    }

    /// Unlock a range of a file.
    ///
    /// Dokany calls this function only with
    /// [`MountFlags::FILELOCK_USER_MODE`](crate::MountFlags::FILELOCK_USER_MODE).
    /// It does not call the function for the locks that are left at the end.
    /// Release them in [`cleanup`](Self::cleanup).
    ///
    /// # Errors
    ///
    /// Dokany ignores each error, except for [`NtStatus::NOT_IMPLEMENTED`].
    fn unlock_file(
        &self,
        file: &OpenFile<'_, Self::Context>,
        offset: u64,
        length: u64,
    ) -> OperationResult<()> {
        Err(NtStatus::NOT_IMPLEMENTED)
    }

    /// Return the size and the free space of the volume.
    ///
    /// # Errors
    ///
    /// For [`NtStatus::NOT_IMPLEMENTED`], Dokany reports 1 GiB with 512 MiB of
    /// free space.
    fn disk_space(&self, info: &OperationInfo<'_>) -> OperationResult<DiskSpace> {
        Err(NtStatus::NOT_IMPLEMENTED)
    }

    /// Return the names and the properties of the volume.
    ///
    /// # Errors
    ///
    /// For [`NtStatus::NOT_IMPLEMENTED`], Dokany reports a volume with the name
    /// `DOKAN`.
    fn volume_information(&self, info: &OperationInfo<'_>) -> OperationResult<VolumeInfo<'_>> {
        Err(NtStatus::NOT_IMPLEMENTED)
    }

    /// Learn that the volume is mounted.
    ///
    /// [`MountOptions::mount`](crate::MountOptions::mount) returns after this
    /// callback. `mount_point` can differ from the requested one if the mount
    /// manager of Windows selects it.
    fn mounted(&self, mount_point: &U16CStr, info: &OperationInfo<'_>) {}

    /// Learn that the volume is no longer mounted.
    fn unmounted(&self, info: &OperationInfo<'_>) {}

    /// Copy the requested parts of the security descriptor to `buffer`, and
    /// return their length.
    ///
    /// The descriptor is self-relative. If the buffer is too small, do not
    /// write to it and return the length that it needs. Windows then asks again.
    ///
    /// # Errors
    ///
    /// For [`NtStatus::NOT_IMPLEMENTED`], Dokany makes a descriptor that gives
    /// each authenticated user all rights.
    fn file_security(
        &self,
        file: &OpenFile<'_, Self::Context>,
        parts: SecurityInformation,
        buffer: &mut [u8],
    ) -> OperationResult<usize> {
        Err(NtStatus::NOT_IMPLEMENTED)
    }

    /// Replace parts of the security descriptor of a file.
    ///
    /// `descriptor` holds the bytes of a self-relative descriptor.
    ///
    /// # Errors
    ///
    /// Return the error of the file system.
    fn set_file_security(
        &self,
        file: &OpenFile<'_, Self::Context>,
        parts: SecurityInformation,
        descriptor: &[u8],
    ) -> OperationResult<()> {
        Err(NtStatus::NOT_IMPLEMENTED)
    }

    /// List the streams of a file.
    ///
    /// Pass each stream to `filler`. The first one of a file is usually
    /// `::$DATA`, the normal content.
    ///
    /// # Errors
    ///
    /// Return the error of the file system.
    fn find_streams(
        &self,
        file: &OpenFile<'_, Self::Context>,
        filler: &mut StreamFiller<'_>,
    ) -> OperationResult<()> {
        Err(NtStatus::NOT_IMPLEMENTED)
    }
}
