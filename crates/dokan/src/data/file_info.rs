use std::time::SystemTime;

use dokan_sys::win32::BY_HANDLE_FILE_INFORMATION;

use super::file_time::{split, to_filetime};
use crate::FileAttributes;

/// The attributes, the times and the size of a file.
///
/// [`FileSystemHandler::file_information`](crate::FileSystemHandler::file_information)
/// returns it.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct FileInfo {
    /// Attributes. A directory needs [`FileAttributes::DIRECTORY`], and a file
    /// without another attribute needs [`FileAttributes::NORMAL`].
    pub attributes: FileAttributes,
    /// Time of the creation. Windows cannot represent a time before 1601.
    pub creation_time: SystemTime,
    /// Time of the last access.
    pub last_access_time: SystemTime,
    /// Time of the last write.
    pub last_write_time: SystemTime,
    /// Size of the content in bytes.
    pub file_size: u64,
    /// Number of hard links.
    pub number_of_links: u32,
    /// Number that identifies the file on the volume.
    pub file_index: u64,
}

impl FileInfo {
    pub(crate) fn to_raw_struct(self) -> BY_HANDLE_FILE_INFORMATION {
        let (file_size_low, file_size_high) = split(self.file_size);
        let (file_index_low, file_index_high) = split(self.file_index);
        BY_HANDLE_FILE_INFORMATION {
            dwFileAttributes: self.attributes.bits(),
            ftCreationTime: to_filetime(self.creation_time),
            ftLastAccessTime: to_filetime(self.last_access_time),
            ftLastWriteTime: to_filetime(self.last_write_time),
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
    use std::time::UNIX_EPOCH;

    use super::*;

    #[test]
    fn splits_large_file_sizes_and_indexes_into_raw_words() {
        let raw = FileInfo {
            attributes: FileAttributes::ARCHIVE,
            creation_time: UNIX_EPOCH,
            last_access_time: UNIX_EPOCH,
            last_write_time: UNIX_EPOCH,
            file_size: 0xFEDC_BA98_7654_3210,
            number_of_links: 7,
            file_index: 0x0123_4567_89AB_CDEF,
        }
        .to_raw_struct();

        assert_eq!(raw.dwFileAttributes, FileAttributes::ARCHIVE.bits());
        assert_eq!(raw.nFileSizeHigh, 0xFEDC_BA98);
        assert_eq!(raw.nFileSizeLow, 0x7654_3210);
        assert_eq!(raw.nNumberOfLinks, 7);
        assert_eq!(raw.nFileIndexHigh, 0x0123_4567);
        assert_eq!(raw.nFileIndexLow, 0x89AB_CDEF);
    }
}
