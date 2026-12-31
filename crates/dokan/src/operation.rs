//! What a callback knows about the request.

use std::{
    ffi::c_void,
    fmt, io,
    marker::PhantomData,
    os::windows::io::{FromRawHandle, OwnedHandle},
    ptr::{self, NonNull},
    time::Duration,
};

use dokan_sys::{
    DOKAN_FILE_INFO, DOKAN_OPTIONS, DokanOpenRequestorToken, DokanResetTimeout, LPCWSTR,
    PDOKAN_FILE_INFO,
};
use widestring::U16CStr;

use crate::{
    MountFlags, NtStatus, OperationResult, RequestError, callbacks::Shared, mount::duration_millis,
};

/// `INVALID_HANDLE_VALUE` of Windows.
const INVALID_HANDLE: *mut c_void = ptr::without_provenance_mut(usize::MAX);

/// Information about the request that a callback handles.
///
/// The value is valid only during the callback.
pub struct OperationInfo<'a> {
    record: NonNull<DOKAN_FILE_INFO>,
    _callback: PhantomData<&'a DOKAN_FILE_INFO>,
}

#[expect(
    unsafe_code,
    reason = "Dokany passes a record with raw pointers and integers that are pointers"
)]
impl OperationInfo<'_> {
    /// Take the record of a call.
    ///
    /// # Safety
    ///
    /// `record` is the record of the current call of Dokany. Only this call
    /// uses it, and the value does not outlive the call.
    pub(crate) unsafe fn new(record: PDOKAN_FILE_INFO) -> Self {
        Self {
            record: NonNull::new(record).expect("Dokany passes a record to each callback"),
            _callback: PhantomData,
        }
    }

    fn record(&self) -> &DOKAN_FILE_INFO {
        // SAFETY: See `new`. A change of the record needs `&mut self`.
        unsafe { self.record.as_ref() }
    }

    fn options(&self) -> &DOKAN_OPTIONS {
        // SAFETY: The state of the mount holds the options until the last
        // callback returns, and they do not change after the start.
        unsafe { &*self.record().DokanOptions }
    }

    /// Return what the callbacks of the volume share.
    ///
    /// # Safety
    ///
    /// `H` is the type of the handler of the volume.
    pub(crate) unsafe fn shared<H>(&self) -> &Shared<H> {
        // SAFETY: `GlobalContext` holds the address of this value, which the
        // state of the mount owns. The caller ensures the type.
        unsafe { &*(self.options().GlobalContext as *const Shared<H>) }
    }

    /// Return the context that the handler gave for the open file.
    ///
    /// # Safety
    ///
    /// `C` is the type of the contexts of the volume.
    pub(crate) unsafe fn context<C>(&self) -> OperationResult<&C> {
        NonNull::new(self.record().Context as *mut C)
            // SAFETY: The value comes from `set_context`, and the caller
            // ensures the type. `CloseFile` is the last call that gets it.
            .map(|context| unsafe { context.as_ref() })
            .ok_or(NtStatus::INVALID_HANDLE)
    }

    /// Store the context of a new open file, and drop the one before.
    ///
    /// # Safety
    ///
    /// `C` is the type of the contexts of the volume.
    pub(crate) unsafe fn set_context<C>(&mut self, context: C, is_dir: bool) {
        // SAFETY: The caller ensures the type. The exclusive borrow ends each
        // reference to the record.
        let record = unsafe {
            self.drop_context::<C>();
            self.record.as_mut()
        };
        record.Context = Box::into_raw(Box::new(context)) as u64;
        record.IsDirectory = is_dir.into();
    }

    /// Drop the context of the open file, if it has one.
    ///
    /// # Safety
    ///
    /// `C` is the type of the contexts of the volume.
    pub(crate) unsafe fn drop_context<C>(&mut self) {
        // SAFETY: The exclusive borrow ends each reference to the record.
        let record = unsafe { self.record.as_mut() };
        // Clear the value before the drop, which can panic.
        let context = std::mem::take(&mut record.Context) as *mut C;
        if !context.is_null() {
            // SAFETY: The value comes from `Box::into_raw` in `set_context`.
            // The record no longer holds it, so this drop is the only one.
            drop(unsafe { Box::from_raw(context) });
        }
    }

    /// Return the ID of the process that sent the request.
    ///
    /// The ID is that of the system process for a request of the memory
    /// manager, such as a write of a mapped file.
    #[must_use]
    pub fn process_id(&self) -> u32 {
        self.record().ProcessId
    }

    /// Return whether the open file is a directory.
    ///
    /// In [`create_file`](crate::FileSystemHandler::create_file), the value is
    /// that of [`CreateOptions::DIRECTORY_FILE`](crate::CreateOptions).
    #[must_use]
    pub fn is_dir(&self) -> bool {
        self.record().IsDirectory != 0
    }

    /// Return whether the removal of the file is requested.
    ///
    /// In [`cleanup`](crate::FileSystemHandler::cleanup), `true` means that the
    /// handler removes the file now.
    #[must_use]
    pub fn delete_pending(&self) -> bool {
        self.record().DeletePending != 0
    }

    /// Return whether the memory manager of Windows sent the request.
    ///
    /// A paging write must not extend the file. It can arrive after
    /// [`cleanup`](crate::FileSystemHandler::cleanup).
    #[must_use]
    pub fn is_paging_io(&self) -> bool {
        self.record().PagingIo != 0
    }

    /// Return whether the request is synchronous.
    #[must_use]
    pub fn is_synchronous_io(&self) -> bool {
        self.record().SynchronousIo != 0
    }

    /// Return whether the request must not use a cache.
    #[must_use]
    pub fn is_uncached(&self) -> bool {
        self.record().Nocache != 0
    }

    pub(crate) fn writes_to_end(&self) -> bool {
        self.record().WriteToEndOfFile != 0
    }

    /// Return the flags of the mount.
    ///
    /// Dokany can change them at the start. For example, it removes
    /// [`MountFlags::NETWORK`] for a mount point that is a directory.
    #[must_use]
    pub fn mount_flags(&self) -> MountFlags {
        MountFlags::from_bits_truncate(self.options().Options)
    }

    /// Return whether the volume uses one thread.
    #[must_use]
    pub fn is_single_threaded(&self) -> bool {
        self.options().SingleThread != 0
    }

    /// Return the mount point that the program asked for.
    #[must_use]
    pub fn mount_point(&self) -> Option<&U16CStr> {
        let text = self.options().MountPoint;
        // SAFETY: The state of the mount owns the terminated text.
        (!text.is_null()).then(|| unsafe { U16CStr::from_ptr_str(text) })
    }

    /// Return the UNC name of a network volume.
    #[must_use]
    pub fn unc_name(&self) -> Option<&U16CStr> {
        let text = self.options().UNCName;
        // SAFETY: The state of the mount owns the terminated text.
        (!text.is_null()).then(|| unsafe { U16CStr::from_ptr_str(text) })
    }

    /// Return the time after which the driver gives up a request.
    ///
    /// Zero stands for the default of the driver.
    #[must_use]
    pub fn timeout(&self) -> Duration {
        Duration::from_millis(self.options().Timeout.into())
    }

    /// Return the size of an allocation unit in bytes.
    #[must_use]
    pub fn allocation_unit_size(&self) -> u32 {
        self.options().AllocationUnitSize
    }

    /// Return the size of a sector in bytes.
    #[must_use]
    pub fn sector_size(&self) -> u32 {
        self.options().SectorSize
    }

    /// Give this request more time. The time starts now.
    ///
    /// A time of more than `u32::MAX` milliseconds counts as this limit.
    ///
    /// # Errors
    ///
    /// Returns [`RequestError::Refused`] if the driver does not take the time.
    pub fn reset_timeout(&self, timeout: Duration) -> Result<(), RequestError> {
        // SAFETY: The record is valid during the callback, and the function
        // only reads it.
        RequestError::check(unsafe {
            DokanResetTimeout(duration_millis(timeout), self.record.as_ptr())
        })
    }

    /// Open the access token of the caller.
    ///
    /// Use it to compute the security descriptor of a new file. Only
    /// [`create_file`](crate::FileSystemHandler::create_file) can call this
    /// function.
    ///
    /// # Errors
    ///
    /// Returns the error of Windows. The error is `ERROR_INVALID_PARAMETER` in
    /// another callback.
    pub fn requester_token(&self) -> io::Result<OwnedHandle> {
        // SAFETY: The record is valid during the callback, and the function
        // only reads it.
        let token = unsafe { DokanOpenRequestorToken(self.record.as_ptr()) };
        if token.is_null() || token == INVALID_HANDLE {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: The function opened the handle for this caller, who must
        // close it.
        Ok(unsafe { OwnedHandle::from_raw_handle(token) })
    }
}

impl fmt::Debug for OperationInfo<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OperationInfo")
            .field("process_id", &self.process_id())
            .field("is_dir", &self.is_dir())
            .field("delete_pending", &self.delete_pending())
            .field("is_paging_io", &self.is_paging_io())
            .field("is_synchronous_io", &self.is_synchronous_io())
            .field("is_uncached", &self.is_uncached())
            .finish_non_exhaustive()
    }
}

/// An open file that a request names.
///
/// `C` is the [`Context`](crate::FileSystemHandler::Context) that the handler
/// returned for the file.
pub struct OpenFile<'a, C> {
    // The length is unknown until a handler asks for the path. Most requests
    // to read and write do not need it.
    path: LPCWSTR,
    context: &'a C,
    info: &'a OperationInfo<'a>,
}

impl<'a, C> OpenFile<'a, C> {
    /// Take the arguments of a call.
    ///
    /// # Safety
    ///
    /// `path` is a terminated text that does not change during `'a`.
    #[expect(unsafe_code, reason = "Dokany passes the path as a pointer")]
    pub(crate) unsafe fn new(path: LPCWSTR, context: &'a C, info: &'a OperationInfo<'a>) -> Self {
        Self {
            path,
            context,
            info,
        }
    }

    /// Return the path with which the caller opened the file.
    ///
    /// The path starts at the root of the volume with a backslash. It does not
    /// change after a rename, so prefer the [`context`](Self::context).
    #[must_use]
    #[expect(unsafe_code, reason = "Dokany passes the path as a pointer")]
    pub fn path(&self) -> &'a U16CStr {
        // SAFETY: See `new`.
        unsafe { U16CStr::from_ptr_str(self.path) }
    }

    /// Return the value that
    /// [`create_file`](crate::FileSystemHandler::create_file) returned.
    #[must_use]
    pub const fn context(&self) -> &'a C {
        self.context
    }

    /// Return the information about the request.
    #[must_use]
    pub const fn info(&self) -> &'a OperationInfo<'a> {
        self.info
    }

    /// Return whether the file is a directory.
    #[must_use]
    pub fn is_dir(&self) -> bool {
        self.info.is_dir()
    }
}

impl<C> fmt::Debug for OpenFile<'_, C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenFile")
            .field("path", &self.path())
            .field("info", &self.info)
            .finish_non_exhaustive()
    }
}
