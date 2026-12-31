//! The records of one entry and of one stream.

use dokan_sys::{
    LARGE_INTEGER,
    win32::{WIN32_FIND_DATAW, WIN32_FIND_STREAM_DATA},
};

use super::FillDataError;
use crate::{
    FileAttributes, FileInfo, FileTimes, WideStringRef,
    file::{split, to_filetime},
};

pub(super) const MAX_PATH: usize = 260;
pub(super) const MAX_STREAM_NAME: usize = MAX_PATH + 36;

/// Converts an entry to the record of Windows.
pub(super) trait ToRawStruct<T> {
    fn to_raw_struct(&self) -> Result<T, FillDataError>;
}

/// One entry of a directory, for a [`DirectoryFiller`](crate::DirectoryFiller).
#[derive(Debug, Clone, Copy)]
pub struct FindData<'a> {
    /// Attributes. A directory needs [`FileAttributes::DIRECTORY`].
    pub attributes: FileAttributes,
    /// Times. Windows cannot represent a time before 1601.
    pub times: FileTimes,
    /// Size of the content in bytes.
    pub size: u64,
    /// Name in the directory, without a path.
    pub name: WideStringRef<'a>,
}

impl<'a> FindData<'a> {
    /// Use what [`file_information`](crate::FileSystemHandler::file_information)
    /// returns for the same file.
    ///
    /// A directory needs [`FileAttributes::DIRECTORY`] here.
    #[must_use]
    pub fn new(name: impl Into<WideStringRef<'a>>, info: &FileInfo) -> Self {
        Self {
            attributes: info.attributes,
            times: info.times,
            size: info.size,
            name: name.into(),
        }
    }
}

impl ToRawStruct<WIN32_FIND_DATAW> for FindData<'_> {
    fn to_raw_struct(&self) -> Result<WIN32_FIND_DATAW, FillDataError> {
        let (size_low, size_high) = split(self.size);
        let mut name = [0; MAX_PATH];
        self.name.copy_exact(&mut name)?;
        Ok(WIN32_FIND_DATAW {
            dwFileAttributes: self.attributes.to_raw(),
            ftCreationTime: to_filetime(self.times.creation),
            ftLastAccessTime: to_filetime(self.times.last_access),
            ftLastWriteTime: to_filetime(self.times.last_write),
            nFileSizeHigh: size_high,
            nFileSizeLow: size_low,
            dwReserved0: 0,
            dwReserved1: 0,
            cFileName: name,
            cAlternateFileName: [0; 14],
        })
    }
}

/// One stream of a file, for a [`StreamFiller`](crate::StreamFiller).
#[derive(Debug, Clone, Copy)]
pub struct FindStreamData<'a> {
    /// Size of the stream in bytes.
    pub size: u64,
    /// Name of the stream in the form `:name:$DATA`.
    pub name: WideStringRef<'a>,
}

impl ToRawStruct<WIN32_FIND_STREAM_DATA> for FindStreamData<'_> {
    fn to_raw_struct(&self) -> Result<WIN32_FIND_STREAM_DATA, FillDataError> {
        let size = i64::try_from(self.size).map_err(|_| FillDataError::SizeTooLarge)?;
        let mut name = [0; MAX_STREAM_NAME];
        self.name.copy_exact(&mut name)?;
        Ok(WIN32_FIND_STREAM_DATA {
            StreamSize: LARGE_INTEGER { QuadPart: size },
            cStreamName: name,
        })
    }
}
