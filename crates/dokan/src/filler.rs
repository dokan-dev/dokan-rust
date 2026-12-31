//! The entries that a handler passes to Dokany during an enumeration.

mod entry;

use std::{error::Error, ffi::c_int, fmt, marker::PhantomData};

use dokan_sys::{
    BOOL, PDOKAN_FILE_INFO, PFillFindData, PFillFindStreamData, PVOID,
    win32::{WIN32_FIND_DATAW, WIN32_FIND_STREAM_DATA},
};

use crate::{NtStatus, text::WideStringCopyError};
use entry::ToRawStruct;
pub use entry::{FindData, FindStreamData};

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

    fn fill<D: ToRawStruct<T>>(
        &mut self,
        entries: impl IntoIterator<Item = D>,
    ) -> Result<FillDataStatus, FillDataError> {
        for entry in entries {
            if self.push(&entry)?.is_full() {
                return Ok(FillDataStatus::BufferFull);
            }
        }
        Ok(FillDataStatus::Continue)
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
        self.raw.fill(entries)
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
        self.raw.fill(streams)
    }
}

impl fmt::Debug for StreamFiller<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamFiller")
            .field("is_full", &self.is_full())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests;
