//! The buffer of a read request.

use std::{fmt, mem::MaybeUninit, slice};

/// Takes the bytes of a read request.
///
/// The bytes go directly to the buffer of Dokany. A handler can call the
/// functions more than once: each call continues after the last byte. A request
/// without bytes means the end of the file.
///
/// - [`copy_from`](Self::copy_from) copies from content that is in memory.
/// - [`fill_with`](Self::fill_with) calls a function that reads to a slice, such
///   as [`FileExt::seek_read`](std::os::windows::fs::FileExt::seek_read).
///
/// ```
/// use std::{fs::File, os::windows::fs::FileExt};
///
/// use dokan::{OperationResult, ReadBuffer};
///
/// fn read(file: &File, offset: u64, buffer: &mut ReadBuffer<'_>) -> OperationResult<()> {
///     buffer.fill_with(|bytes| file.seek_read(bytes, offset))?;
///     Ok(())
/// }
/// ```
pub struct ReadBuffer<'a> {
    // Invariant: `filled <= initialized <= buffer.len()`, and the first
    // `initialized` bytes are initialized.
    buffer: &'a mut [MaybeUninit<u8>],
    filled: usize,
    initialized: usize,
}

impl<'a> ReadBuffer<'a> {
    pub(crate) const fn new(buffer: &'a mut [MaybeUninit<u8>]) -> Self {
        Self {
            buffer,
            filled: 0,
            initialized: 0,
        }
    }

    /// Return the number of bytes that the caller asks for.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.buffer.len()
    }

    /// Return the number of bytes that the handler wrote.
    #[must_use]
    pub const fn filled(&self) -> usize {
        self.filled
    }

    /// Return the number of bytes that are still free.
    #[must_use]
    pub const fn remaining(&self) -> usize {
        self.buffer.len() - self.filled
    }

    /// Copy the part of `content` that starts at `offset`.
    ///
    /// `content` is the whole content of the file. The function copies nothing
    /// for an offset after its end.
    pub fn copy_from(&mut self, content: &[u8], offset: u64) {
        let start = usize::try_from(offset).unwrap_or(usize::MAX);
        self.append(content.get(start..).unwrap_or_default());
    }

    /// Append the bytes that fit, and return their number.
    #[expect(unsafe_code, reason = "std has no stable copy to uninitialized bytes")]
    pub fn append(&mut self, bytes: &[u8]) -> usize {
        let len = bytes.len().min(self.remaining());
        let target = &mut self.buffer[self.filled..self.filled + len];
        // SAFETY: Both slices have `len` bytes, and the exclusive borrow of the
        // target rules out an overlap.
        unsafe {
            target
                .as_mut_ptr()
                .cast::<u8>()
                .copy_from_nonoverlapping(bytes.as_ptr(), len);
        };
        // SAFETY: The copy initialized the bytes.
        unsafe { self.advance(len) };
        len
    }

    /// Call `read` with the free bytes. It returns the number that it wrote.
    ///
    /// The free bytes are zero, or hold what an earlier call left there. The
    /// function has to set them to zero, so [`append`](Self::append) is faster
    /// for data that is in memory.
    ///
    /// # Errors
    ///
    /// Returns the error of `read`.
    ///
    /// # Panics
    ///
    /// Panics if `read` returns more than the length of its slice. In a
    /// callback, this becomes
    /// [`NtStatus::INTERNAL_ERROR`](crate::NtStatus::INTERNAL_ERROR).
    #[expect(unsafe_code, reason = "std has no stable type for such a buffer")]
    pub fn fill_with<E>(
        &mut self,
        read: impl FnOnce(&mut [u8]) -> Result<usize, E>,
    ) -> Result<usize, E> {
        self.buffer[self.initialized..].fill(MaybeUninit::new(0));
        self.initialized = self.buffer.len();
        let free = &mut self.buffer[self.filled..];
        // SAFETY: The line above initialized each byte.
        let free = unsafe { slice::from_raw_parts_mut(free.as_mut_ptr().cast::<u8>(), free.len()) };
        let len = read(free)?;
        assert!(len <= self.remaining(), "more bytes than the buffer holds");
        self.filled += len;
        Ok(len)
    }

    /// Return the free bytes, for a function that writes through a pointer.
    ///
    /// Call [`advance`](Self::advance) after the write.
    pub fn unfilled(&mut self) -> &mut [MaybeUninit<u8>] {
        &mut self.buffer[self.filled..]
    }

    /// Count the next `len` bytes as written.
    ///
    /// # Safety
    ///
    /// The first `len` bytes of [`unfilled`](Self::unfilled) are initialized.
    ///
    /// # Panics
    ///
    /// Panics if `len` is more than [`remaining`](Self::remaining).
    #[expect(unsafe_code, reason = "the caller states that bytes are initialized")]
    pub unsafe fn advance(&mut self, len: usize) {
        assert!(len <= self.remaining(), "more bytes than the buffer holds");
        self.filled += len;
        self.initialized = self.initialized.max(self.filled);
    }
}

impl fmt::Debug for ReadBuffer<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReadBuffer")
            .field("capacity", &self.capacity())
            .field("filled", &self.filled)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;

    use super::*;

    /// Run `write` on a buffer of eight bytes, and return what it wrote.
    #[expect(unsafe_code, reason = "the test reads the buffer")]
    fn written(write: impl FnOnce(&mut ReadBuffer<'_>)) -> Vec<u8> {
        let mut bytes = [MaybeUninit::uninit(); 8];
        let mut buffer = ReadBuffer::new(&mut bytes);
        write(&mut buffer);
        let filled = buffer.filled();
        // SAFETY: The buffer counts only initialized bytes.
        bytes[..filled]
            .iter()
            .map(|byte| unsafe { byte.assume_init() })
            .collect()
    }

    #[test]
    fn content_is_copied_from_its_offset() {
        let content = b"0123456789";
        for (offset, expected) in [
            (0, &b"01234567"[..]),
            (7, b"789"),
            (10, b""),
            (11, b""),
            (u64::MAX, b""),
        ] {
            assert_eq!(
                written(|buffer| buffer.copy_from(content, offset)),
                expected
            );
        }
    }

    #[test]
    fn each_call_continues_after_the_last_byte() {
        let bytes = written(|buffer| {
            assert_eq!(buffer.append(b"ab"), 2);
            let read = buffer.fill_with(|free| {
                assert_eq!(free, [0; 6]);
                free[..3].copy_from_slice(b"cde");
                free[3] = b'x';
                Ok::<_, Infallible>(3)
            });
            assert_eq!(read, Ok(3));
            // The bytes after the count stay, but they are not a part of it.
            assert_eq!(
                buffer.fill_with(|free| Err::<usize, _>(free.to_vec())),
                Err(b"x\0\0".to_vec())
            );
            assert_eq!(buffer.append(b"fghij"), 3);
            assert_eq!(buffer.remaining(), 0);
        });
        assert_eq!(bytes, b"abcdefgh");
    }

    #[test]
    #[should_panic(expected = "more bytes than the buffer holds")]
    fn a_count_must_fit() {
        written(|buffer| {
            let _ = buffer.fill_with(|free| Ok::<_, Infallible>(free.len() + 1));
        });
    }
}
