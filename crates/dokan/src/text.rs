//! Text that a handler passes in UTF-8 or UTF-16.

use widestring::{U16CStr, U16CString, U16Str, U16String};

/// Borrowed text in UTF-8 or UTF-16.
///
/// A program passes a name or a path in the form that it has, so `"M:"` and
/// `u16cstr!("M:")` both work. This crate encodes a name of a handler directly
/// into the buffer of Dokany. The text must not hold a NUL.
///
/// The type converts from `&str`, `&String` and the borrowed types of
/// [`widestring`].
#[derive(Debug, Clone, Copy)]
pub enum WideStringRef<'a> {
    /// Text in UTF-8.
    Utf8(&'a str),
    /// Text in UTF-16. It can hold unpaired surrogates, as names of Windows can.
    Utf16(&'a U16Str),
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(crate) enum WideStringCopyError {
    EmbeddedNul,
    TooLong,
}

impl WideStringRef<'_> {
    /// Append the text to `units`, and add a NUL at the end.
    ///
    /// Return `None` if the result holds another NUL.
    pub(crate) fn append_to(self, mut units: Vec<u16>) -> Option<U16CString> {
        match self {
            Self::Utf8(text) => units.extend(text.encode_utf16()),
            Self::Utf16(text) => units.extend_from_slice(text.as_slice()),
        }
        // `from_vec` accepts a NUL at the end of the text.
        (!units.contains(&0)).then(|| U16CString::from_vec_truncate(units))
    }

    /// Return a copy with a NUL at the end, or `None` if the text holds a NUL.
    pub(crate) fn to_terminated(self) -> Option<U16CString> {
        self.append_to(Vec::new())
    }

    /// Write the whole text and a NUL.
    pub(crate) fn copy_exact(self, destination: &mut [u16]) -> Result<(), WideStringCopyError> {
        if self.copy_truncated(destination)? {
            Ok(())
        } else {
            Err(WideStringCopyError::TooLong)
        }
    }

    /// Write the start of the text that fits, and a NUL.
    ///
    /// Return whether the whole text fits. The end never splits a character of
    /// UTF-8 text.
    pub(crate) fn copy_truncated(
        self,
        destination: &mut [u16],
    ) -> Result<bool, WideStringCopyError> {
        let Some(capacity) = destination.len().checked_sub(1) else {
            return Ok(false);
        };
        let has_nul = match self {
            Self::Utf8(text) => text.contains('\0'),
            Self::Utf16(text) => text.as_slice().contains(&0),
        };
        if has_nul {
            return Err(WideStringCopyError::EmbeddedNul);
        }
        let mut written = 0;
        let is_complete = match self {
            Self::Utf8(text) => text.chars().all(|character| {
                let end = written + character.len_utf16();
                let fits = end <= capacity;
                if fits {
                    character.encode_utf16(&mut destination[written..end]);
                    written = end;
                }
                fits
            }),
            Self::Utf16(text) => {
                written = text.len().min(capacity);
                destination[..written].copy_from_slice(&text.as_slice()[..written]);
                written == text.len()
            }
        };
        destination[written] = 0;
        Ok(is_complete)
    }
}

impl<'a> From<&'a str> for WideStringRef<'a> {
    fn from(value: &'a str) -> Self {
        Self::Utf8(value)
    }
}

impl<'a> From<&'a String> for WideStringRef<'a> {
    fn from(value: &'a String) -> Self {
        Self::Utf8(value)
    }
}

impl<'a> From<&'a U16Str> for WideStringRef<'a> {
    fn from(value: &'a U16Str) -> Self {
        Self::Utf16(value)
    }
}

impl<'a> From<&'a U16String> for WideStringRef<'a> {
    fn from(value: &'a U16String) -> Self {
        Self::Utf16(value.as_ustr())
    }
}

impl<'a> From<&'a U16CStr> for WideStringRef<'a> {
    fn from(value: &'a U16CStr) -> Self {
        Self::Utf16(value.as_ustr())
    }
}

impl<'a> From<&'a U16CString> for WideStringRef<'a> {
    fn from(value: &'a U16CString) -> Self {
        Self::Utf16(value.as_ustr())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utf8_is_encoded_directly_into_a_terminated_buffer() {
        let mut output = [u16::MAX; 8];
        WideStringRef::from("café")
            .copy_exact(&mut output)
            .expect("name fits");
        assert_eq!(
            &output[..5],
            &[b'c'.into(), b'a'.into(), b'f'.into(), 0xE9, 0]
        );
    }

    #[test]
    fn exact_copy_rejects_overflow_and_embedded_nulls() {
        let mut output = [0; 4];
        assert_eq!(
            WideStringRef::from("four").copy_exact(&mut output),
            Err(WideStringCopyError::TooLong)
        );
        assert_eq!(
            WideStringRef::from("a\0b").copy_exact(&mut output),
            Err(WideStringCopyError::EmbeddedNul)
        );
    }

    #[test]
    fn truncated_copy_preserves_character_boundaries_and_termination() {
        let mut output = [u16::MAX; 3];
        WideStringRef::from("😀x")
            .copy_truncated(&mut output)
            .expect("valid text");
        assert_eq!(output, [0xD83D, 0xDE00, 0]);
    }

    #[test]
    fn utf16_fits_or_is_cut_like_utf8() {
        for text in [
            WideStringRef::from("abc"),
            WideStringRef::from(widestring::u16str!("abc")),
        ] {
            let mut output = [u16::MAX; 4];
            assert_eq!(text.copy_exact(&mut output), Ok(()));
            assert_eq!(output, [b'a'.into(), b'b'.into(), b'c'.into(), 0]);
            assert_eq!(
                text.copy_exact(&mut output[..3]),
                Err(WideStringCopyError::TooLong)
            );
            let mut output = [u16::MAX; 3];
            assert_eq!(text.copy_truncated(&mut output), Ok(false));
            assert_eq!(output, [b'a'.into(), b'b'.into(), 0]);
            assert_eq!(text.copy_truncated(&mut []), Ok(false));
        }
    }
}
