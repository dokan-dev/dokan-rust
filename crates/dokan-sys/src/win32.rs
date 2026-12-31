//! Types and constants of the Windows headers that a user of the bindings needs.

#[expect(
    non_camel_case_types,
    reason = "the names are those of the Windows headers"
)]
mod types {
    /// Information about an open file.
    pub type BY_HANDLE_FILE_INFORMATION = crate::_BY_HANDLE_FILE_INFORMATION;
    /// One entry of a directory.
    pub type WIN32_FIND_DATAW = crate::_WIN32_FIND_DATAW;
    /// One stream of a file.
    pub type WIN32_FIND_STREAM_DATA = crate::_WIN32_FIND_STREAM_DATA;
}

pub use crate::PWIN32_FIND_STREAM_DATA;
pub use types::{BY_HANDLE_FILE_INFORMATION, WIN32_FIND_DATAW, WIN32_FIND_STREAM_DATA};

// From ntifs.h.
/// Value of the kernel constant `FILE_DEVICE_DISK_FILE_SYSTEM`.
pub const FILE_DEVICE_DISK_FILE_SYSTEM: u32 = 0x0000_0008;
/// Value of the kernel constant `FILE_DEVICE_NETWORK_FILE_SYSTEM`.
pub const FILE_DEVICE_NETWORK_FILE_SYSTEM: u32 = 0x0000_0014;

// From wdm.h.
/// Value of the kernel constant `FILE_SUPERSEDE`.
pub const FILE_SUPERSEDE: u32 = 0x0000_0000;
/// Value of the kernel constant `FILE_OPEN`.
pub const FILE_OPEN: u32 = 0x0000_0001;
/// Value of the kernel constant `FILE_CREATE`.
pub const FILE_CREATE: u32 = 0x0000_0002;
/// Value of the kernel constant `FILE_OPEN_IF`.
pub const FILE_OPEN_IF: u32 = 0x0000_0003;
/// Value of the kernel constant `FILE_OVERWRITE`.
pub const FILE_OVERWRITE: u32 = 0x0000_0004;
/// Value of the kernel constant `FILE_OVERWRITE_IF`.
pub const FILE_OVERWRITE_IF: u32 = 0x0000_0005;
/// Value of the kernel constant `FILE_MAXIMUM_DISPOSITION`.
pub const FILE_MAXIMUM_DISPOSITION: u32 = 0x0000_0005;

/// Value of the kernel constant `FILE_DIRECTORY_FILE`.
pub const FILE_DIRECTORY_FILE: u32 = 0x0000_0001;
/// Value of the kernel constant `FILE_WRITE_THROUGH`.
pub const FILE_WRITE_THROUGH: u32 = 0x0000_0002;
/// Value of the kernel constant `FILE_SEQUENTIAL_ONLY`.
pub const FILE_SEQUENTIAL_ONLY: u32 = 0x0000_0004;
/// Value of the kernel constant `FILE_NO_INTERMEDIATE_BUFFERING`.
pub const FILE_NO_INTERMEDIATE_BUFFERING: u32 = 0x0000_0008;

/// Value of the kernel constant `FILE_SYNCHRONOUS_IO_ALERT`.
pub const FILE_SYNCHRONOUS_IO_ALERT: u32 = 0x0000_0010;
/// Value of the kernel constant `FILE_SYNCHRONOUS_IO_NONALERT`.
pub const FILE_SYNCHRONOUS_IO_NONALERT: u32 = 0x0000_0020;
/// Value of the kernel constant `FILE_NON_DIRECTORY_FILE`.
pub const FILE_NON_DIRECTORY_FILE: u32 = 0x0000_0040;
/// Value of the kernel constant `FILE_CREATE_TREE_CONNECTION`.
pub const FILE_CREATE_TREE_CONNECTION: u32 = 0x0000_0080;

/// Value of the kernel constant `FILE_COMPLETE_IF_OPLOCKED`.
pub const FILE_COMPLETE_IF_OPLOCKED: u32 = 0x0000_0100;
/// Value of the kernel constant `FILE_NO_EA_KNOWLEDGE`.
pub const FILE_NO_EA_KNOWLEDGE: u32 = 0x0000_0200;
/// Value of the kernel constant `FILE_OPEN_REMOTE_INSTANCE`.
pub const FILE_OPEN_REMOTE_INSTANCE: u32 = 0x0000_0400;
/// Value of the kernel constant `FILE_RANDOM_ACCESS`.
pub const FILE_RANDOM_ACCESS: u32 = 0x0000_0800;

/// Value of the kernel constant `FILE_DELETE_ON_CLOSE`.
pub const FILE_DELETE_ON_CLOSE: u32 = 0x0000_1000;
/// Value of the kernel constant `FILE_OPEN_BY_FILE_ID`.
pub const FILE_OPEN_BY_FILE_ID: u32 = 0x0000_2000;
/// Value of the kernel constant `FILE_OPEN_FOR_BACKUP_INTENT`.
pub const FILE_OPEN_FOR_BACKUP_INTENT: u32 = 0x0000_4000;
/// Value of the kernel constant `FILE_NO_COMPRESSION`.
pub const FILE_NO_COMPRESSION: u32 = 0x0000_8000;

/// Value of the kernel constant `FILE_OPEN_REQUIRING_OPLOCK`.
pub const FILE_OPEN_REQUIRING_OPLOCK: u32 = 0x0001_0000;
/// Value of the kernel constant `FILE_DISALLOW_EXCLUSIVE`.
pub const FILE_DISALLOW_EXCLUSIVE: u32 = 0x0002_0000;
/// Value of the kernel constant `FILE_SESSION_AWARE`.
pub const FILE_SESSION_AWARE: u32 = 0x0004_0000;
/// Value of the kernel constant `FILE_RESERVE_OPFILTER`.
pub const FILE_RESERVE_OPFILTER: u32 = 0x0010_0000;
/// Value of the kernel constant `FILE_OPEN_REPARSE_POINT`.
pub const FILE_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
/// Value of the kernel constant `FILE_OPEN_NO_RECALL`.
pub const FILE_OPEN_NO_RECALL: u32 = 0x0040_0000;
/// Value of the kernel constant `FILE_OPEN_FOR_FREE_SPACE_QUERY`.
pub const FILE_OPEN_FOR_FREE_SPACE_QUERY: u32 = 0x0080_0000;

/// Value of the kernel constant `FILE_VALID_OPTION_FLAGS`.
pub const FILE_VALID_OPTION_FLAGS: u32 = 0x00ff_ffff;

/// Value of the kernel constant `FILE_SUPERSEDED`.
pub const FILE_SUPERSEDED: u32 = 0x0000_0000;
/// Value of the kernel constant `FILE_OPENED`.
pub const FILE_OPENED: u32 = 0x0000_0001;
/// Value of the kernel constant `FILE_CREATED`.
pub const FILE_CREATED: u32 = 0x0000_0002;
/// Value of the kernel constant `FILE_OVERWRITTEN`.
pub const FILE_OVERWRITTEN: u32 = 0x0000_0003;
/// Value of the kernel constant `FILE_EXISTS`.
pub const FILE_EXISTS: u32 = 0x0000_0004;
/// Value of the kernel constant `FILE_DOES_NOT_EXIST`.
pub const FILE_DOES_NOT_EXIST: u32 = 0x0000_0005;

/// Value of the kernel constant `FILE_WRITE_TO_END_OF_FILE`.
pub const FILE_WRITE_TO_END_OF_FILE: u32 = 0xffff_ffff;
/// Value of the kernel constant `FILE_USE_FILE_POINTER_POSITION`.
pub const FILE_USE_FILE_POINTER_POSITION: u32 = 0xffff_fffe;
