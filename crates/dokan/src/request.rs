//! The request that opens or creates a file.

mod flags;

use dokan_sys::DokanMapKernelToUserCreateFileFlags;
use widestring::U16CStr;

pub use flags::{AccessRights, CreateDisposition, CreateOptions, ShareAccess};

use crate::{EntryKind, FileAttributes, NtStatus, OperationInfo, OperationResult, SecurityContext};

/// The parameters of [`FileSystemHandler::create_file`].
///
/// They are those of `ZwCreateFile` of the kernel, not those of `CreateFileW`.
/// [`to_win32`](Self::to_win32) converts them.
///
/// [`FileSystemHandler::create_file`]: crate::FileSystemHandler::create_file
#[derive(Debug)]
#[non_exhaustive]
pub struct CreateFileRequest<'a> {
    /// Path from the root of the volume. It starts with a backslash.
    pub path: &'a U16CStr,
    /// Security information of the caller and of a new object.
    pub security: SecurityContext<'a>,
    /// Access rights that the caller asks for.
    pub desired_access: AccessRights,
    /// Attributes of a new file.
    pub file_attributes: FileAttributes,
    /// Access that the caller shares with other handles.
    pub share_access: ShareAccess,
    /// What to do if the object exists or does not exist.
    pub disposition: CreateDisposition,
    /// More options of the kernel.
    pub options: CreateOptions,
    /// Information about the request.
    pub info: &'a OperationInfo<'a>,
}

impl CreateFileRequest<'_> {
    /// Check that the request can open an object that exists.
    ///
    /// The function checks the [`disposition`](Self::disposition) and whether
    /// the caller wants a file or a directory. The handler still checks the
    /// access rights and attributes of the object. If
    /// [`CreateDisposition::replaces_existing`] is true, the handler then
    /// removes the content.
    ///
    /// For an alternate stream, pass [`EntryKind::File`].
    ///
    /// # Errors
    ///
    /// Returns [`NtStatus::OBJECT_NAME_COLLISION`],
    /// [`NtStatus::NOT_A_DIRECTORY`] or [`NtStatus::FILE_IS_A_DIRECTORY`] as
    /// Windows expects, and [`NtStatus::INVALID_PARAMETER`] for the replacement
    /// of a directory.
    pub fn check_existing(&self, kind: EntryKind) -> OperationResult<()> {
        let wants = |option| self.options.contains(option);
        if self.disposition == CreateDisposition::Create {
            Err(NtStatus::OBJECT_NAME_COLLISION)
        } else if kind.is_dir() && wants(CreateOptions::NON_DIRECTORY_FILE) {
            Err(NtStatus::FILE_IS_A_DIRECTORY)
        } else if !kind.is_dir() && wants(CreateOptions::DIRECTORY_FILE) {
            Err(NtStatus::NOT_A_DIRECTORY)
        } else if kind.is_dir() && self.disposition.replaces_existing() {
            Err(NtStatus::INVALID_PARAMETER)
        } else {
            Ok(())
        }
    }

    /// Return the kind of the object to create, if no object exists.
    ///
    /// # Errors
    ///
    /// Returns [`NtStatus::OBJECT_NAME_NOT_FOUND`] if the request only opens
    /// objects that exist, and [`NtStatus::INVALID_PARAMETER`] for a directory
    /// with a disposition that is only valid for files.
    pub fn check_missing(&self) -> OperationResult<EntryKind> {
        if !self.disposition.creates_missing() {
            Err(NtStatus::OBJECT_NAME_NOT_FOUND)
        } else if !self.options.contains(CreateOptions::DIRECTORY_FILE) {
            Ok(EntryKind::File)
        } else if self.disposition.replaces_existing() {
            Err(NtStatus::INVALID_PARAMETER)
        } else {
            Ok(EntryKind::Directory)
        }
    }

    /// Convert the parameters to those of `CreateFileW`.
    #[must_use]
    pub fn to_win32(&self) -> Win32CreateFlags {
        Win32CreateFlags::from_kernel(
            self.desired_access,
            self.file_attributes,
            self.options,
            self.disposition,
        )
    }
}

/// The parameters of `CreateFileW` for a request.
///
/// See [`CreateFileRequest::to_win32`].
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub struct Win32CreateFlags {
    /// The parameter `dwDesiredAccess`.
    pub desired_access: AccessRights,
    /// The parameter `dwFlagsAndAttributes`.
    pub flags_and_attributes: u32,
    /// The parameter `dwCreationDisposition`.
    pub creation_disposition: u32,
}

impl Win32CreateFlags {
    /// Convert parameters of the kernel.
    #[must_use]
    #[expect(unsafe_code, reason = "the conversion is a C function")]
    pub fn from_kernel(
        desired_access: AccessRights,
        file_attributes: FileAttributes,
        options: CreateOptions,
        disposition: CreateDisposition,
    ) -> Self {
        let mut access = 0;
        let mut flags_and_attributes = 0;
        let mut creation_disposition = 0;
        // SAFETY: The pointers name local values.
        unsafe {
            DokanMapKernelToUserCreateFileFlags(
                desired_access.bits(),
                file_attributes.bits(),
                options.bits(),
                disposition as u32,
                &raw mut access,
                &raw mut flags_and_attributes,
                &raw mut creation_disposition,
            );
        }
        Self {
            desired_access: AccessRights::from_bits_retain(access),
            flags_and_attributes,
            creation_disposition,
        }
    }
}

/// What a handler returns for an open file.
///
/// ```
/// use dokan::{CreatedFile, EntryKind};
///
/// // An existing directory with the context 7.
/// let directory = CreatedFile::existing(7, EntryKind::Directory);
/// assert!(!directory.is_new);
///
/// // A new file.
/// let file = CreatedFile::new(8, EntryKind::File);
/// assert!(file.is_new);
/// ```
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct CreatedFile<C> {
    /// State of the open file. Each later callback for the file gets it.
    pub context: C,
    /// Whether the object is a file or a directory.
    pub kind: EntryKind,
    /// Whether the request created the object.
    ///
    /// Windows passes this to the caller for the dispositions that can open and
    /// create.
    pub is_new: bool,
}

impl<C> CreatedFile<C> {
    /// Describe an object that the request created.
    #[must_use]
    pub const fn new(context: C, kind: EntryKind) -> Self {
        Self {
            context,
            kind,
            is_new: true,
        }
    }

    /// Describe an object that existed before the request.
    #[must_use]
    pub const fn existing(context: C, kind: EntryKind) -> Self {
        Self {
            context,
            kind,
            is_new: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use windows_sys::Win32::{
        Foundation::{GENERIC_ALL, GENERIC_EXECUTE, GENERIC_READ, GENERIC_WRITE},
        Storage::FileSystem::{
            FILE_ALL_ACCESS, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_WRITE_THROUGH, OPEN_EXISTING,
        },
    };

    use super::*;

    #[test]
    fn kernel_parameters_convert_to_those_of_win32() {
        assert_eq!(
            Win32CreateFlags::from_kernel(
                AccessRights::from_bits_retain(FILE_ALL_ACCESS),
                FileAttributes::NORMAL,
                CreateOptions::WRITE_THROUGH,
                CreateDisposition::Open,
            ),
            Win32CreateFlags {
                desired_access: AccessRights::from_bits_retain(
                    GENERIC_READ | GENERIC_WRITE | GENERIC_EXECUTE | GENERIC_ALL
                ),
                flags_and_attributes: FILE_FLAG_WRITE_THROUGH | FILE_ATTRIBUTE_NORMAL,
                creation_disposition: OPEN_EXISTING,
            }
        );
    }
}
