//! NT status values, the errors of a file system.

use std::{error::Error, fmt, io};

use dokan_sys::DokanNtStatusFromWin32;

/// The result of a callback of a [`FileSystemHandler`](crate::FileSystemHandler).
pub type OperationResult<T> = Result<T, NtStatus>;

/// The error that a file system reports to Windows.
///
/// The associated constants name the usual values. For another value, use
/// [`from_raw`](Self::from_raw) with a constant of any Windows binding crate.
///
/// An [`io::Error`] converts to a status, so `?` works on the functions of
/// `std` in a callback:
///
/// ```
/// use dokan::{NtStatus, OperationResult};
///
/// fn size(path: &str) -> OperationResult<u64> {
///     Ok(std::fs::metadata(path)?.len())
/// }
///
/// assert_eq!(size("missing file"), Err(NtStatus::OBJECT_NAME_NOT_FOUND));
/// ```
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Hash)]
pub struct NtStatus(i32);

const fn status(bits: u32) -> NtStatus {
    NtStatus(i32::from_ne_bytes(bits.to_ne_bytes()))
}

impl NtStatus {
    /// The operation completed.
    pub const SUCCESS: Self = status(0);
    /// The buffer holds only a part of the data.
    pub const BUFFER_OVERFLOW: Self = status(0x8000_0005);
    /// The operation failed for an unknown reason.
    pub const UNSUCCESSFUL: Self = status(0xC000_0001);
    /// The file system does not have this operation.
    ///
    /// Dokany uses its default for some operations with this status.
    pub const NOT_IMPLEMENTED: Self = status(0xC000_0002);
    /// The handle is not valid.
    pub const INVALID_HANDLE: Self = status(0xC000_0008);
    /// A parameter is not valid.
    pub const INVALID_PARAMETER: Self = status(0xC000_000D);
    /// The object does not support the request.
    pub const INVALID_DEVICE_REQUEST: Self = status(0xC000_0010);
    /// The offset is after the end of the file.
    pub const END_OF_FILE: Self = status(0xC000_0011);
    /// The caller has no permission.
    pub const ACCESS_DENIED: Self = status(0xC000_0022);
    /// The name is not valid.
    pub const OBJECT_NAME_INVALID: Self = status(0xC000_0033);
    /// The name does not exist in its directory.
    pub const OBJECT_NAME_NOT_FOUND: Self = status(0xC000_0034);
    /// The name exists.
    pub const OBJECT_NAME_COLLISION: Self = status(0xC000_0035);
    /// A directory of the path does not exist.
    pub const OBJECT_PATH_NOT_FOUND: Self = status(0xC000_003A);
    /// Another handle does not share the requested access.
    pub const SHARING_VIOLATION: Self = status(0xC000_0043);
    /// Another handle has a lock on the range.
    pub const FILE_LOCK_CONFLICT: Self = status(0xC000_0054);
    /// The last close of the object removes it.
    pub const DELETE_PENDING: Self = status(0xC000_0056);
    /// The volume is full.
    pub const DISK_FULL: Self = status(0xC000_007F);
    /// The system has not enough memory or other resources.
    pub const INSUFFICIENT_RESOURCES: Self = status(0xC000_009A);
    /// The volume is read-only.
    pub const MEDIA_WRITE_PROTECTED: Self = status(0xC000_00A2);
    /// The time for the operation is over.
    pub const IO_TIMEOUT: Self = status(0xC000_00B5);
    /// The object is a directory, but the request needs a file.
    pub const FILE_IS_A_DIRECTORY: Self = status(0xC000_00BA);
    /// The file system does not support the request.
    pub const NOT_SUPPORTED: Self = status(0xC000_00BB);
    /// The two paths are on different volumes.
    pub const NOT_SAME_DEVICE: Self = status(0xC000_00D4);
    /// The file system has a defect.
    pub const INTERNAL_ERROR: Self = status(0xC000_00E5);
    /// The directory has entries.
    pub const DIRECTORY_NOT_EMPTY: Self = status(0xC000_0101);
    /// The structures of the file system are damaged.
    pub const FILE_CORRUPT_ERROR: Self = status(0xC000_0102);
    /// The object is a file, but the request needs a directory.
    pub const NOT_A_DIRECTORY: Self = status(0xC000_0103);
    /// The name is too long.
    pub const NAME_TOO_LONG: Self = status(0xC000_0106);
    /// The object cannot be removed.
    pub const CANNOT_DELETE: Self = status(0xC000_0121);

    /// Take a value of a Windows binding crate.
    #[must_use]
    pub const fn from_raw(value: i32) -> Self {
        Self(value)
    }

    /// Return the value for a Windows binding crate.
    #[must_use]
    pub const fn into_raw(self) -> i32 {
        self.0
    }

    /// Convert an error code of the Win32 API, such as `ERROR_FILE_NOT_FOUND`.
    ///
    /// Dokany holds the table. An unknown code becomes
    /// [`ACCESS_DENIED`](Self::ACCESS_DENIED).
    #[must_use]
    #[expect(unsafe_code, reason = "the table is a function of the C library")]
    pub fn from_win32_error(code: u32) -> Self {
        // SAFETY: The function reads a constant table.
        Self(unsafe { DokanNtStatusFromWin32(code) })
    }

    /// Return whether the value states success or information, not an error or a
    /// warning.
    #[must_use]
    pub const fn is_success(self) -> bool {
        self.0 >= 0
    }

    const fn bits(self) -> u32 {
        u32::from_ne_bytes(self.0.to_ne_bytes())
    }
}

/// Convert the code of the operating system, or else the kind of the error.
impl From<io::Error> for NtStatus {
    fn from(error: io::Error) -> Self {
        if let Some(code) = error.raw_os_error() {
            return Self::from_win32_error(u32::from_ne_bytes(code.to_ne_bytes()));
        }
        match error.kind() {
            io::ErrorKind::NotFound => Self::OBJECT_NAME_NOT_FOUND,
            io::ErrorKind::PermissionDenied => Self::ACCESS_DENIED,
            io::ErrorKind::AlreadyExists => Self::OBJECT_NAME_COLLISION,
            io::ErrorKind::NotADirectory => Self::NOT_A_DIRECTORY,
            io::ErrorKind::IsADirectory => Self::FILE_IS_A_DIRECTORY,
            io::ErrorKind::DirectoryNotEmpty => Self::DIRECTORY_NOT_EMPTY,
            io::ErrorKind::ReadOnlyFilesystem => Self::MEDIA_WRITE_PROTECTED,
            io::ErrorKind::InvalidInput => Self::INVALID_PARAMETER,
            io::ErrorKind::InvalidData => Self::FILE_CORRUPT_ERROR,
            io::ErrorKind::TimedOut => Self::IO_TIMEOUT,
            io::ErrorKind::StorageFull => Self::DISK_FULL,
            io::ErrorKind::CrossesDevices => Self::NOT_SAME_DEVICE,
            io::ErrorKind::Unsupported => Self::NOT_SUPPORTED,
            io::ErrorKind::OutOfMemory => Self::INSUFFICIENT_RESOURCES,
            _ => Self::UNSUCCESSFUL,
        }
    }
}

#[cfg(feature = "windows-interop")]
impl From<windows::Win32::Foundation::NTSTATUS> for NtStatus {
    fn from(value: windows::Win32::Foundation::NTSTATUS) -> Self {
        Self(value.0)
    }
}

#[cfg(feature = "windows-interop")]
impl From<NtStatus> for windows::Win32::Foundation::NTSTATUS {
    fn from(value: NtStatus) -> Self {
        Self(value.0)
    }
}

impl fmt::Debug for NtStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NtStatus({:#010X})", self.bits())
    }
}

impl fmt::Display for NtStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NT status {:#010X}", self.bits())
    }
}

impl Error for NtStatus {}

#[cfg(test)]
mod tests {
    use windows_sys::Win32::Foundation::{
        ERROR_INTERNAL_ERROR, STATUS_ACCESS_DENIED, STATUS_INTERNAL_ERROR,
    };

    use super::*;

    #[test]
    fn a_status_keeps_its_bits() {
        let status = NtStatus::from_raw(STATUS_ACCESS_DENIED);
        assert_eq!(status, NtStatus::ACCESS_DENIED);
        assert_eq!(status.into_raw(), STATUS_ACCESS_DENIED);
        assert!(!status.is_success());
        assert!(NtStatus::SUCCESS.is_success());
        assert_eq!(format!("{status}"), "NT status 0xC0000022");
        assert_eq!(format!("{status:?}"), "NtStatus(0xC0000022)");
    }

    #[test]
    fn an_error_of_the_system_uses_its_code() {
        assert_eq!(
            NtStatus::from_win32_error(ERROR_INTERNAL_ERROR).into_raw(),
            STATUS_INTERNAL_ERROR
        );
        let error = io::Error::from_raw_os_error(5);
        assert_eq!(NtStatus::from(error), NtStatus::ACCESS_DENIED);
    }

    #[test]
    fn an_error_without_a_code_uses_its_kind() {
        for (kind, status) in [
            (io::ErrorKind::NotFound, NtStatus::OBJECT_NAME_NOT_FOUND),
            (io::ErrorKind::StorageFull, NtStatus::DISK_FULL),
            (io::ErrorKind::BrokenPipe, NtStatus::UNSUCCESSFUL),
        ] {
            assert_eq!(NtStatus::from(io::Error::from(kind)), status);
        }
    }

    #[cfg(feature = "windows-interop")]
    #[test]
    fn a_status_converts_to_the_windows_crate() {
        let status: windows::Win32::Foundation::NTSTATUS = NtStatus::ACCESS_DENIED.into();
        assert_eq!(NtStatus::from(status), NtStatus::ACCESS_DENIED);
    }
}
