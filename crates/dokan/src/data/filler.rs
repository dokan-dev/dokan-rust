//! The entries that a handler passes to Dokany during an enumeration.

use std::{error::Error, ffi::c_int, fmt, marker::PhantomData, time::SystemTime};

use dokan_sys::{
    BOOL, DokanIsNameInExpression, LARGE_INTEGER, PDOKAN_FILE_INFO, PFillFindData,
    PFillFindStreamData, PVOID,
    win32::{WIN32_FIND_DATAW, WIN32_FIND_STREAM_DATA},
};
use widestring::U16CStr;

use super::{
    file_time::{split, to_filetime},
    wide_string_ref::WideStringCopyError,
};
use crate::{FileAttributes, NtStatus, WideStringRef};

const MAX_PATH: usize = 260;
const MAX_STREAM_NAME: usize = MAX_PATH + 36;

/// The reason why Dokany cannot take an entry.
///
/// It converts to an [`NtStatus`], so `?` works in a callback. The enumeration
/// then fails. To skip the entry, ignore the error.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum FillDataError {
    /// The name has more than 259 UTF-16 units, or 295 for a stream.
    NameTooLong,
    /// The name holds a NUL.
    EmbeddedNul,
    /// The size of a stream is more than `i64::MAX`.
    SizeTooLarge,
}

impl From<FillDataError> for NtStatus {
    fn from(error: FillDataError) -> Self {
        match error {
            FillDataError::NameTooLong => Self::NAME_TOO_LONG,
            FillDataError::EmbeddedNul => Self::OBJECT_NAME_INVALID,
            FillDataError::SizeTooLarge => Self::INVALID_PARAMETER,
        }
    }
}

impl From<WideStringCopyError> for FillDataError {
    fn from(error: WideStringCopyError) -> Self {
        match error {
            WideStringCopyError::EmbeddedNul => Self::EmbeddedNul,
            WideStringCopyError::TooLong => Self::NameTooLong,
        }
    }
}

impl fmt::Display for FillDataError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NameTooLong => "the name is too long for Windows",
            Self::EmbeddedNul => "the name holds a NUL",
            Self::SizeTooLarge => "the size does not fit in 63 bits",
        })
    }
}

impl Error for FillDataError {}

/// Whether Dokany takes more entries.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
#[must_use = "stop the enumeration when the buffer is full"]
pub enum FillDataStatus {
    /// Dokany took the entry.
    Continue,
    /// The buffer of the caller is full. Dokany did not take the entry, and
    /// takes no more.
    BufferFull,
}

impl FillDataStatus {
    /// Return whether the buffer of the caller is full.
    #[must_use]
    pub const fn is_full(self) -> bool {
        matches!(self, Self::BufferFull)
    }
}

trait ToRawStruct<T> {
    fn to_raw_struct(&self) -> Result<T, FillDataError>;
}

/// One entry of a directory, for a [`DirectoryFiller`].
#[derive(Debug, Clone, Copy)]
pub struct FindData<'a> {
    /// Attributes. A directory needs [`FileAttributes::DIRECTORY`].
    pub attributes: FileAttributes,
    /// Time of the creation.
    pub creation_time: SystemTime,
    /// Time of the last access.
    pub last_access_time: SystemTime,
    /// Time of the last write.
    pub last_write_time: SystemTime,
    /// Size of the content in bytes.
    pub file_size: u64,
    /// Name in the directory, without a path.
    pub file_name: WideStringRef<'a>,
}

impl ToRawStruct<WIN32_FIND_DATAW> for FindData<'_> {
    fn to_raw_struct(&self) -> Result<WIN32_FIND_DATAW, FillDataError> {
        let (size_low, size_high) = split(self.file_size);
        let mut name = [0; MAX_PATH];
        self.file_name.copy_exact(&mut name)?;
        Ok(WIN32_FIND_DATAW {
            dwFileAttributes: self.attributes.bits(),
            ftCreationTime: to_filetime(self.creation_time),
            ftLastAccessTime: to_filetime(self.last_access_time),
            ftLastWriteTime: to_filetime(self.last_write_time),
            nFileSizeHigh: size_high,
            nFileSizeLow: size_low,
            dwReserved0: 0,
            dwReserved1: 0,
            cFileName: name,
            cAlternateFileName: [0; 14],
        })
    }
}

/// One stream of a file, for a [`StreamFiller`].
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

/// A function of Dokany that takes entries, and its argument.
struct RawFiller<T, A, R> {
    callback: unsafe extern "system" fn(*mut T, A) -> R,
    argument: A,
    accepted: fn(R) -> bool,
    full: bool,
}

impl<T, A: Copy, R> RawFiller<T, A, R> {
    #[expect(unsafe_code, reason = "Dokany passes the function as a pointer")]
    fn push(&mut self, data: &impl ToRawStruct<T>) -> Result<FillDataStatus, FillDataError> {
        if self.full {
            return Ok(FillDataStatus::BufferFull);
        }
        let mut raw = data.to_raw_struct()?;
        // SAFETY: The function and its argument belong to the current call of
        // Dokany, see `new` of the two fillers. Dokany copies the entry.
        let result = unsafe { (self.callback)(&raw mut raw, self.argument) };
        self.full = !(self.accepted)(result);
        Ok(if self.full {
            FillDataStatus::BufferFull
        } else {
            FillDataStatus::Continue
        })
    }
}

/// Takes the entries of a directory.
///
/// Stop when a function returns [`FillDataStatus::BufferFull`]. Each later
/// entry has the same result. This crate then tells Windows that there are more
/// entries.
pub struct DirectoryFiller<'a> {
    raw: RawFiller<WIN32_FIND_DATAW, PDOKAN_FILE_INFO, c_int>,
    _callback: PhantomData<&'a mut ()>,
}

impl DirectoryFiller<'_> {
    /// Take the arguments of a call of Dokany.
    ///
    /// # Safety
    ///
    /// Both values belong to one call of Dokany, and the filler does not
    /// outlive that call.
    #[expect(unsafe_code, reason = "the function passes raw pointers")]
    pub(crate) unsafe fn new(callback: PFillFindData, argument: PDOKAN_FILE_INFO) -> Option<Self> {
        Some(Self {
            raw: RawFiller {
                callback: callback?,
                argument,
                accepted: |result| result == 0,
                full: false,
            },
            _callback: PhantomData,
        })
    }

    pub(crate) const fn is_full(&self) -> bool {
        self.raw.full
    }

    /// Add one entry.
    ///
    /// # Errors
    ///
    /// Returns a [`FillDataError`] if Windows cannot represent the entry. The
    /// filler can take more entries after that.
    pub fn push(&mut self, data: &FindData<'_>) -> Result<FillDataStatus, FillDataError> {
        self.raw.push(data)
    }

    /// Add entries until the buffer is full.
    ///
    /// # Errors
    ///
    /// Returns the first [`FillDataError`], and does not add the entries after
    /// it.
    pub fn fill<'a>(
        &mut self,
        entries: impl IntoIterator<Item = FindData<'a>>,
    ) -> Result<FillDataStatus, FillDataError> {
        for entry in entries {
            if self.push(&entry)?.is_full() {
                return Ok(FillDataStatus::BufferFull);
            }
        }
        Ok(FillDataStatus::Continue)
    }
}

impl fmt::Debug for DirectoryFiller<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DirectoryFiller")
            .field("is_full", &self.is_full())
            .finish_non_exhaustive()
    }
}

/// Takes the streams of a file.
///
/// Stop when a function returns [`FillDataStatus::BufferFull`]. Each later
/// stream has the same result. This crate then tells Windows that there are more
/// streams.
pub struct StreamFiller<'a> {
    raw: RawFiller<WIN32_FIND_STREAM_DATA, PVOID, BOOL>,
    _callback: PhantomData<&'a mut ()>,
}

impl StreamFiller<'_> {
    /// Take the arguments of a call of Dokany.
    ///
    /// # Safety
    ///
    /// Both values belong to one call of Dokany, and the filler does not
    /// outlive that call.
    #[expect(unsafe_code, reason = "the function passes raw pointers")]
    pub(crate) unsafe fn new(callback: PFillFindStreamData, argument: PVOID) -> Option<Self> {
        Some(Self {
            raw: RawFiller {
                callback: callback?,
                argument,
                accepted: |result| result != 0,
                full: false,
            },
            _callback: PhantomData,
        })
    }

    pub(crate) const fn is_full(&self) -> bool {
        self.raw.full
    }

    /// Add one stream.
    ///
    /// # Errors
    ///
    /// Returns a [`FillDataError`] if Windows cannot represent the stream. The
    /// filler can take more streams after that.
    pub fn push(&mut self, data: &FindStreamData<'_>) -> Result<FillDataStatus, FillDataError> {
        self.raw.push(data)
    }

    /// Add streams until the buffer is full.
    ///
    /// # Errors
    ///
    /// Returns the first [`FillDataError`], and does not add the streams after
    /// it.
    pub fn fill<'a>(
        &mut self,
        streams: impl IntoIterator<Item = FindStreamData<'a>>,
    ) -> Result<FillDataStatus, FillDataError> {
        for stream in streams {
            if self.push(&stream)?.is_full() {
                return Ok(FillDataStatus::BufferFull);
            }
        }
        Ok(FillDataStatus::Continue)
    }
}

impl fmt::Debug for StreamFiller<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamFiller")
            .field("is_full", &self.is_full())
            .finish_non_exhaustive()
    }
}

/// Return whether a name matches a pattern of a directory search.
///
/// Use it in
/// [`find_files_with_pattern`](crate::FileSystemHandler::find_files_with_pattern).
/// The function follows `FsRtlIsNameInExpression` of the kernel. Besides `*` and
/// `?`, a pattern can hold the wildcards `<`, `>` and `"` of DOS.
///
/// ```
/// use dokan::is_name_in_expression;
/// use widestring::u16cstr;
///
/// assert!(is_name_in_expression(u16cstr!("*.TXT"), u16cstr!("notes.txt"), true));
/// assert!(!is_name_in_expression(u16cstr!("*.TXT"), u16cstr!("notes.txt"), false));
/// ```
#[must_use]
#[expect(unsafe_code, reason = "the comparison is a C function")]
pub fn is_name_in_expression(
    expression: impl AsRef<U16CStr>,
    name: impl AsRef<U16CStr>,
    ignore_case: bool,
) -> bool {
    // SAFETY: Both texts are terminated, and the function only reads them.
    unsafe {
        DokanIsNameInExpression(
            expression.as_ref().as_ptr(),
            name.as_ref().as_ptr(),
            ignore_case.into(),
        ) != 0
    }
}

#[cfg(test)]
mod tests {
    use std::{
        ptr,
        sync::atomic::{AtomicUsize, Ordering},
    };

    use super::*;

    static CALLBACK_COUNT: AtomicUsize = AtomicUsize::new(0);

    #[expect(unsafe_code, reason = "the type of the callback is unsafe")]
    unsafe extern "system" fn full_directory_callback(
        _data: *mut WIN32_FIND_DATAW,
        _info: PDOKAN_FILE_INFO,
    ) -> c_int {
        CALLBACK_COUNT.fetch_add(1, Ordering::Relaxed);
        1
    }

    #[expect(unsafe_code, reason = "the type of the callback is unsafe")]
    unsafe extern "system" fn accepting_stream_callback(
        data: *mut WIN32_FIND_STREAM_DATA,
        _context: PVOID,
    ) -> BOOL {
        let expected = [
            u16::from(b':'),
            u16::from(b':'),
            u16::from(b'$'),
            u16::from(b'D'),
            u16::from(b'A'),
            u16::from(b'T'),
            u16::from(b'A'),
            0,
        ];
        // SAFETY: The filler passes a valid entry.
        let data = unsafe { &*data };
        i32::from(data.cStreamName.starts_with(&expected))
    }

    fn find_data(file_name: &str) -> FindData<'_> {
        FindData {
            attributes: FileAttributes::NORMAL,
            creation_time: SystemTime::UNIX_EPOCH,
            last_access_time: SystemTime::UNIX_EPOCH,
            last_write_time: SystemTime::UNIX_EPOCH,
            file_size: u64::MAX,
            file_name: file_name.into(),
        }
    }

    #[test]
    fn find_data_accepts_the_largest_terminated_name() {
        let file_name = "a".repeat(MAX_PATH - 1);
        let raw = find_data(&file_name)
            .to_raw_struct()
            .expect("a MAX_PATH-sized terminated name must fit");

        assert_eq!(raw.cFileName[MAX_PATH - 1], 0);
        assert_eq!(raw.nFileSizeLow, u32::MAX);
        assert_eq!(raw.nFileSizeHigh, u32::MAX);
    }

    #[test]
    fn find_data_rejects_invalid_names() {
        let too_large = "a".repeat(MAX_PATH);
        assert!(matches!(
            find_data(&too_large).to_raw_struct(),
            Err(FillDataError::NameTooLong)
        ));
        assert!(matches!(
            find_data("a\0b").to_raw_struct(),
            Err(FillDataError::EmbeddedNul)
        ));
    }

    #[test]
    fn stream_data_checks_its_independent_name_limit() {
        let largest = "s".repeat(MAX_STREAM_NAME - 1);
        let too_large = "s".repeat(MAX_STREAM_NAME);

        assert!(
            FindStreamData {
                size: i64::MAX as u64,
                name: largest.as_str().into(),
            }
            .to_raw_struct()
            .is_ok()
        );
        assert!(matches!(
            FindStreamData {
                size: 0,
                name: too_large.as_str().into(),
            }
            .to_raw_struct(),
            Err(FillDataError::NameTooLong)
        ));
    }

    #[expect(unsafe_code, reason = "the test makes a filler")]
    #[test]
    fn directory_filler_stops_after_the_native_buffer_is_full() {
        CALLBACK_COUNT.store(0, Ordering::Relaxed);
        // SAFETY: The test functions do not use the argument.
        let mut filler =
            unsafe { DirectoryFiller::new(Some(full_directory_callback), ptr::null_mut()) }
                .expect("callback is present");
        let data = find_data("entry");

        assert_eq!(filler.fill([data, data]), Ok(FillDataStatus::BufferFull));
        assert_eq!(filler.push(&data), Ok(FillDataStatus::BufferFull));
        assert_eq!(CALLBACK_COUNT.load(Ordering::Relaxed), 1);
    }

    #[expect(unsafe_code, reason = "the test makes a filler")]
    #[test]
    fn stream_filler_encodes_and_submits_a_borrowed_name() {
        // SAFETY: The test functions do not use the argument.
        let mut filler =
            unsafe { StreamFiller::new(Some(accepting_stream_callback), ptr::null_mut()) }
                .expect("callback is present");
        let data = FindStreamData {
            size: 42,
            name: "::$DATA".into(),
        };

        assert_eq!(filler.push(&data), Ok(FillDataStatus::Continue));
        assert!(!filler.is_full());
    }

    #[test]
    fn a_stream_size_must_fit() {
        let stream = FindStreamData {
            size: 1 << 63,
            name: "::$DATA".into(),
        };
        assert!(matches!(
            stream.to_raw_struct(),
            Err(FillDataError::SizeTooLarge)
        ));
    }

    #[test]
    fn a_pattern_selects_names() {
        use widestring::u16cstr;

        for (pattern, name, ignore_case, expected) in [
            (u16cstr!("foo"), u16cstr!("foo"), true, true),
            (u16cstr!("*"), u16cstr!("foo"), true, true),
            (u16cstr!("?"), u16cstr!("x"), true, true),
            (u16cstr!("?"), u16cstr!("foo"), true, false),
            (u16cstr!("F*"), u16cstr!("foo"), true, true),
            (u16cstr!("F*"), u16cstr!("foo"), false, false),
        ] {
            assert_eq!(is_name_in_expression(pattern, name, ignore_case), expected);
        }
    }
}
