//! What a handler reports about a file.

mod time;

use bitflags::bitflags;
use dokan_sys::win32::BY_HANDLE_FILE_INFORMATION;

pub use time::{FileTimeOperation, FileTimes};
pub(crate) use time::{split, to_filetime};

/// Whether an object is a file or a directory.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub enum EntryKind {
    /// A file with data.
    File,
    /// A directory.
    Directory,
}

impl EntryKind {
    /// Return whether the object is a directory.
    #[must_use]
    pub const fn is_dir(self) -> bool {
        matches!(self, Self::Directory)
    }
}

bitflags! {
    /// File attributes supplied by Windows.
    #[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
    pub struct FileAttributes: u32 {
        /// The file is read-only.
        const READ_ONLY = 0x0000_0001;
        /// The file is hidden.
        const HIDDEN = 0x0000_0002;
        /// The file is used by the operating system.
        const SYSTEM = 0x0000_0004;
        /// The object is a directory.
        const DIRECTORY = 0x0000_0010;
        /// The file should be archived.
        const ARCHIVE = 0x0000_0020;
        /// The object is a device.
        const DEVICE = 0x0000_0040;
        /// The file has no other attributes set.
        const NORMAL = 0x0000_0080;
        /// The file is intended for temporary storage.
        const TEMPORARY = 0x0000_0100;
        /// The file is sparse.
        const SPARSE_FILE = 0x0000_0200;
        /// The file or directory contains a reparse point.
        const REPARSE_POINT = 0x0000_0400;
        /// The file is compressed.
        const COMPRESSED = 0x0000_0800;
        /// The file data is not immediately available.
        const OFFLINE = 0x0000_1000;
        /// Content indexing should skip the file.
        const NOT_CONTENT_INDEXED = 0x0000_2000;
        /// The file or directory is encrypted.
        const ENCRYPTED = 0x0000_4000;
        /// The file or directory has an integrity stream.
        const INTEGRITY_STREAM = 0x0000_8000;
        /// Background data-integrity scrubbing should skip the object.
        const NO_SCRUB_DATA = 0x0002_0000;
        /// Opening the file may recall it from remote storage.
        const RECALL_ON_OPEN = 0x0004_0000;
        /// The file should remain fully present locally.
        const PINNED = 0x0008_0000;
        /// The file should not remain fully present locally.
        const UNPINNED = 0x0010_0000;
        /// Reading the file may recall it from remote storage.
        const RECALL_ON_DATA_ACCESS = 0x0040_0000;
    }
}

impl FileAttributes {
    /// Return the bits for Windows, which needs `NORMAL` alone or not at all.
    pub(crate) const fn to_raw(self) -> u32 {
        match self.difference(Self::NORMAL).bits() {
            0 => Self::NORMAL.bits(),
            bits => bits,
        }
    }
}

/// The attributes, the times and the size of a file.
///
/// [`FileSystemHandler::file_information`](crate::FileSystemHandler::file_information)
/// returns it. State only the fields that the file system knows:
///
/// ```
/// use dokan::FileInfo;
///
/// let info = FileInfo {
///     size: 42,
///     ..FileInfo::default()
/// };
/// assert_eq!(info.number_of_links, 1);
/// ```
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct FileInfo {
    /// Attributes. This crate adds [`FileAttributes::NORMAL`] where Windows
    /// needs it, and [`FileAttributes::DIRECTORY`] for an open directory.
    pub attributes: FileAttributes,
    /// Times. Windows cannot represent a time before 1601.
    pub times: FileTimes,
    /// Size of the content in bytes.
    pub size: u64,
    /// Number of hard links.
    pub number_of_links: u32,
    /// Number that identifies the file on the volume, or zero.
    pub file_index: u64,
}

/// An empty file with one link and without attributes.
impl Default for FileInfo {
    fn default() -> Self {
        Self {
            attributes: FileAttributes::empty(),
            times: FileTimes::default(),
            size: 0,
            number_of_links: 1,
            file_index: 0,
        }
    }
}

impl FileInfo {
    pub(crate) fn to_raw_struct(self) -> BY_HANDLE_FILE_INFORMATION {
        let (file_size_low, file_size_high) = split(self.size);
        let (file_index_low, file_index_high) = split(self.file_index);
        BY_HANDLE_FILE_INFORMATION {
            dwFileAttributes: self.attributes.to_raw(),
            ftCreationTime: to_filetime(self.times.creation),
            ftLastAccessTime: to_filetime(self.times.last_access),
            ftLastWriteTime: to_filetime(self.times.last_write),
            dwVolumeSerialNumber: 0,
            nFileSizeHigh: file_size_high,
            nFileSizeLow: file_size_low,
            nNumberOfLinks: self.number_of_links,
            nFileIndexHigh: file_index_high,
            nFileIndexLow: file_index_low,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_large_file_sizes_and_indexes_into_raw_words() {
        let raw = FileInfo {
            size: 0xFEDC_BA98_7654_3210,
            number_of_links: 7,
            file_index: 0x0123_4567_89AB_CDEF,
            ..FileInfo::default()
        }
        .to_raw_struct();

        assert_eq!(raw.nFileSizeHigh, 0xFEDC_BA98);
        assert_eq!(raw.nFileSizeLow, 0x7654_3210);
        assert_eq!(raw.nNumberOfLinks, 7);
        assert_eq!(raw.nFileIndexHigh, 0x0123_4567);
        assert_eq!(raw.nFileIndexLow, 0x89AB_CDEF);
    }

    #[test]
    fn normal_is_the_only_attribute_or_none() {
        for (attributes, expected) in [
            (FileAttributes::empty(), FileAttributes::NORMAL),
            (FileAttributes::NORMAL, FileAttributes::NORMAL),
            (FileAttributes::HIDDEN, FileAttributes::HIDDEN),
            (
                FileAttributes::NORMAL | FileAttributes::DIRECTORY,
                FileAttributes::DIRECTORY,
            ),
        ] {
            assert_eq!(attributes.to_raw(), expected.bits());
        }
    }
}
