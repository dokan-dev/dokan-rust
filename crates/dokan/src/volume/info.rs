//! What a handler reports about its volume.

use bitflags::bitflags;

use crate::WideStringRef;

bitflags! {
    /// Capabilities reported for a mounted filesystem.
    #[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
    pub struct VolumeFeatures: u32 {
        /// The filesystem supports case-sensitive lookup.
        const CASE_SENSITIVE_SEARCH = 0x0000_0001;
        /// The filesystem preserves the case of names.
        const CASE_PRESERVED_NAMES = 0x0000_0002;
        /// The filesystem stores Unicode names.
        const UNICODE_ON_DISK = 0x0000_0004;
        /// The filesystem preserves access-control lists.
        const PERSISTENT_ACLS = 0x0000_0008;
        /// The filesystem supports per-file compression.
        const FILE_COMPRESSION = 0x0000_0010;
        /// The filesystem supports disk quotas.
        const VOLUME_QUOTAS = 0x0000_0020;
        /// The filesystem supports sparse files.
        const SUPPORTS_SPARSE_FILES = 0x0000_0040;
        /// The filesystem supports reparse points.
        const SUPPORTS_REPARSE_POINTS = 0x0000_0080;
        /// The filesystem supports remote storage.
        const SUPPORTS_REMOTE_STORAGE = 0x0000_0100;
        /// Cleanup callbacks may return additional result information.
        const RETURNS_CLEANUP_RESULT_INFO = 0x0000_0200;
        /// The filesystem supports POSIX-style unlink and rename operations.
        const SUPPORTS_POSIX_UNLINK_RENAME = 0x0000_0400;
        /// The entire volume is compressed.
        const VOLUME_IS_COMPRESSED = 0x0000_8000;
        /// The filesystem supports object identifiers.
        const SUPPORTS_OBJECT_IDS = 0x0001_0000;
        /// The filesystem supports encryption.
        const SUPPORTS_ENCRYPTION = 0x0002_0000;
        /// The filesystem supports named data streams.
        const NAMED_STREAMS = 0x0004_0000;
        /// The volume is read-only.
        const READ_ONLY_VOLUME = 0x0008_0000;
        /// The volume supports only a single sequential write.
        const SEQUENTIAL_WRITE_ONCE = 0x0010_0000;
        /// The filesystem supports transactions.
        const SUPPORTS_TRANSACTIONS = 0x0020_0000;
        /// The filesystem supports hard links.
        const SUPPORTS_HARD_LINKS = 0x0040_0000;
        /// The filesystem supports extended attributes.
        const SUPPORTS_EXTENDED_ATTRIBUTES = 0x0080_0000;
        /// The filesystem supports opening objects by file identifier.
        const SUPPORTS_OPEN_BY_FILE_ID = 0x0100_0000;
        /// The filesystem supports an update sequence number journal.
        const SUPPORTS_USN_JOURNAL = 0x0200_0000;
        /// The filesystem supports integrity streams.
        const SUPPORTS_INTEGRITY_STREAMS = 0x0400_0000;
        /// The filesystem supports block reference counting.
        const SUPPORTS_BLOCK_REFCOUNTING = 0x0800_0000;
        /// The filesystem supports sparse valid-data length.
        const SUPPORTS_SPARSE_VDL = 0x1000_0000;
        /// The volume supports direct-access storage.
        const DAX_VOLUME = 0x2000_0000;
        /// The filesystem supports ghosted files.
        const SUPPORTS_GHOSTING = 0x4000_0000;
    }
}

/// The names and the properties of a volume.
///
/// [`FileSystemHandler::volume_information`](crate::FileSystemHandler::volume_information)
/// returns it.
#[derive(Debug, Clone, Copy)]
pub struct VolumeInfo<'a> {
    /// Label of the volume.
    pub name: WideStringRef<'a>,
    /// Serial number of the volume.
    pub serial_number: u32,
    /// Largest number of UTF-16 units in one name. For NTFS, this is 255.
    pub max_component_length: u32,
    /// What the file system supports.
    ///
    /// For [`MountFlags::WRITE_PROTECT`](crate::MountFlags::WRITE_PROTECT),
    /// Dokany adds [`VolumeFeatures::READ_ONLY_VOLUME`].
    pub features: VolumeFeatures,
    /// Name of the file system.
    ///
    /// Some programs, such as the elevation of Windows, work only with a known
    /// name. `NTFS` is the usual choice.
    pub fs_name: WideStringRef<'a>,
}

/// The size and the free space of a volume, in bytes.
///
/// [`FileSystemHandler::disk_space`](crate::FileSystemHandler::disk_space)
/// returns it.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct DiskSpace {
    /// Size of the volume.
    pub total: u64,
    /// Free space of the volume.
    pub free: u64,
    /// Free space that the caller can use. A quota can make it smaller than
    /// `free`.
    pub available: u64,
}
