//! The flags and the disposition of an open request.

use bitflags::bitflags;
use dokan_sys::win32::{
    FILE_COMPLETE_IF_OPLOCKED, FILE_CREATE, FILE_CREATE_TREE_CONNECTION, FILE_DELETE_ON_CLOSE,
    FILE_DIRECTORY_FILE, FILE_DISALLOW_EXCLUSIVE, FILE_NO_COMPRESSION, FILE_NO_EA_KNOWLEDGE,
    FILE_NO_INTERMEDIATE_BUFFERING, FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_BY_FILE_ID,
    FILE_OPEN_FOR_BACKUP_INTENT, FILE_OPEN_FOR_FREE_SPACE_QUERY, FILE_OPEN_IF, FILE_OPEN_NO_RECALL,
    FILE_OPEN_REMOTE_INSTANCE, FILE_OPEN_REPARSE_POINT, FILE_OPEN_REQUIRING_OPLOCK, FILE_OVERWRITE,
    FILE_OVERWRITE_IF, FILE_RANDOM_ACCESS, FILE_RESERVE_OPFILTER, FILE_SEQUENTIAL_ONLY,
    FILE_SESSION_AWARE, FILE_SUPERSEDE, FILE_SYNCHRONOUS_IO_ALERT, FILE_SYNCHRONOUS_IO_NONALERT,
    FILE_WRITE_THROUGH,
};

bitflags! {
    /// Standard and file-specific access rights requested by Windows.
    #[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
    pub struct AccessRights: u32 {
        /// Read file data.
        const READ_DATA = 0x0000_0001;
        /// List the entries in a directory.
        const LIST_DIRECTORY = Self::READ_DATA.bits();
        /// Write file data.
        const WRITE_DATA = 0x0000_0002;
        /// Add a file to a directory.
        const ADD_FILE = Self::WRITE_DATA.bits();
        /// Append data to a file.
        const APPEND_DATA = 0x0000_0004;
        /// Add a subdirectory.
        const ADD_SUBDIRECTORY = Self::APPEND_DATA.bits();
        /// Read extended attributes.
        const READ_EXTENDED_ATTRIBUTES = 0x0000_0008;
        /// Write extended attributes.
        const WRITE_EXTENDED_ATTRIBUTES = 0x0000_0010;
        /// Execute a file.
        const EXECUTE = 0x0000_0020;
        /// Traverse a directory.
        const TRAVERSE = Self::EXECUTE.bits();
        /// Delete children of a directory.
        const DELETE_CHILD = 0x0000_0040;
        /// Read file attributes.
        const READ_ATTRIBUTES = 0x0000_0080;
        /// Write file attributes.
        const WRITE_ATTRIBUTES = 0x0000_0100;
        /// Delete the object.
        const DELETE = 0x0001_0000;
        /// Read the object's security descriptor.
        const READ_CONTROL = 0x0002_0000;
        /// Modify the object's discretionary access control list.
        const WRITE_DAC = 0x0004_0000;
        /// Change the object's owner.
        const WRITE_OWNER = 0x0008_0000;
        /// Use the object for synchronization.
        const SYNCHRONIZE = 0x0010_0000;
        /// Request all available access rights.
        const GENERIC_ALL = 0x1000_0000;
        /// Request the rights normally needed to execute.
        const GENERIC_EXECUTE = 0x2000_0000;
        /// Request the rights normally needed to write.
        const GENERIC_WRITE = 0x4000_0000;
        /// Request the rights normally needed to read.
        const GENERIC_READ = 0x8000_0000;
    }
}

bitflags! {
    /// Requested sharing modes for an opened file.
    #[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
    pub struct ShareAccess: u32 {
        /// Allow other handles to read the object.
        const READ = 0x0000_0001;
        /// Allow other handles to write the object.
        const WRITE = 0x0000_0002;
        /// Allow other handles to delete the object.
        const DELETE = 0x0000_0004;
    }
}

bitflags! {
    /// Kernel create options supplied to a create/open request.
    #[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
    pub struct CreateOptions: u32 {
        /// The target must be a directory.
        const DIRECTORY_FILE = FILE_DIRECTORY_FILE;
        /// Writes must pass through intermediate caches.
        const WRITE_THROUGH = FILE_WRITE_THROUGH;
        /// Access is expected to be sequential.
        const SEQUENTIAL_ONLY = FILE_SEQUENTIAL_ONLY;
        /// Do not use intermediate buffering.
        const NO_INTERMEDIATE_BUFFERING = FILE_NO_INTERMEDIATE_BUFFERING;
        /// Perform synchronous I/O that may deliver alerts.
        const SYNCHRONOUS_IO_ALERT = FILE_SYNCHRONOUS_IO_ALERT;
        /// Perform synchronous I/O without delivering alerts.
        const SYNCHRONOUS_IO_NONALERT = FILE_SYNCHRONOUS_IO_NONALERT;
        /// The target must not be a directory.
        const NON_DIRECTORY_FILE = FILE_NON_DIRECTORY_FILE;
        /// Create a tree connection for a remote target.
        const CREATE_TREE_CONNECTION = FILE_CREATE_TREE_CONNECTION;
        /// Complete the open immediately if the target is oplocked.
        const COMPLETE_IF_OPLOCKED = FILE_COMPLETE_IF_OPLOCKED;
        /// Fail if extended attributes cannot be understood.
        const NO_EA_KNOWLEDGE = FILE_NO_EA_KNOWLEDGE;
        /// Open a remote instance of the object.
        const OPEN_REMOTE_INSTANCE = FILE_OPEN_REMOTE_INSTANCE;
        /// Access is expected to be random.
        const RANDOM_ACCESS = FILE_RANDOM_ACCESS;
        /// Delete the object when its final handle closes.
        const DELETE_ON_CLOSE = FILE_DELETE_ON_CLOSE;
        /// Interpret the supplied name as a file identifier.
        const OPEN_BY_FILE_ID = FILE_OPEN_BY_FILE_ID;
        /// Open the object for backup or restore.
        const OPEN_FOR_BACKUP_INTENT = FILE_OPEN_FOR_BACKUP_INTENT;
        /// Do not inherit compression from the parent directory.
        const NO_COMPRESSION = FILE_NO_COMPRESSION;
        /// Request an oplock as part of the open.
        const OPEN_REQUIRING_OPLOCK = FILE_OPEN_REQUIRING_OPLOCK;
        /// Fail if another handle already has the object open.
        const DISALLOW_EXCLUSIVE = FILE_DISALLOW_EXCLUSIVE;
        /// The open is aware of Windows sessions.
        const SESSION_AWARE = FILE_SESSION_AWARE;
        /// Reserve an opportunistic-lock filter.
        const RESERVE_OPFILTER = FILE_RESERVE_OPFILTER;
        /// Open the reparse point itself.
        const OPEN_REPARSE_POINT = FILE_OPEN_REPARSE_POINT;
        /// Do not recall the file from remote storage.
        const OPEN_NO_RECALL = FILE_OPEN_NO_RECALL;
        /// Open the file for a free-space query.
        const OPEN_FOR_FREE_SPACE_QUERY = FILE_OPEN_FOR_FREE_SPACE_QUERY;
    }
}

/// Action requested when a path exists or does not exist.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
#[repr(u32)]
pub enum CreateDisposition {
    /// Replace an existing object, or create it if absent.
    Supersede = FILE_SUPERSEDE,
    /// Open an existing object and fail if it is absent.
    Open = FILE_OPEN,
    /// Create a new object and fail if it already exists.
    Create = FILE_CREATE,
    /// Open an existing object, or create it if absent.
    OpenIf = FILE_OPEN_IF,
    /// Replace data in an existing object and fail if it is absent.
    Overwrite = FILE_OVERWRITE,
    /// Replace data in an existing object, or create it if absent.
    OverwriteIf = FILE_OVERWRITE_IF,
}

impl CreateDisposition {
    /// Return whether the request replaces the content of a file that exists.
    #[must_use]
    pub const fn replaces_existing(self) -> bool {
        matches!(self, Self::Supersede | Self::Overwrite | Self::OverwriteIf)
    }

    /// Return whether the request creates an object that does not exist.
    #[must_use]
    pub const fn creates_missing(self) -> bool {
        !matches!(self, Self::Open | Self::Overwrite)
    }
}

/// Convert the value of the kernel. The error is an unknown value.
impl TryFrom<u32> for CreateDisposition {
    type Error = u32;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        Ok(match value {
            FILE_SUPERSEDE => Self::Supersede,
            FILE_OPEN => Self::Open,
            FILE_CREATE => Self::Create,
            FILE_OPEN_IF => Self::OpenIf,
            FILE_OVERWRITE => Self::Overwrite,
            FILE_OVERWRITE_IF => Self::OverwriteIf,
            other => return Err(other),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::CreateDisposition;

    #[test]
    fn a_disposition_keeps_its_native_value() {
        for raw in 0..6 {
            let disposition = CreateDisposition::try_from(raw).expect("the value is valid");
            assert_eq!(disposition as u32, raw);
        }
        assert_eq!(CreateDisposition::try_from(6), Err(6));
        assert_eq!(CreateDisposition::try_from(u32::MAX), Err(u32::MAX));
    }
}
