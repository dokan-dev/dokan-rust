//! The buffers and output values of a call.

use std::slice;

use crate::{NtStatus, OperationResult};

/// Check the number of bytes that a handler reports.
pub(super) fn check_count(count: usize, buffer_length: u32) -> OperationResult<u32> {
    u32::try_from(count)
        .ok()
        .filter(|count| *count <= buffer_length)
        .ok_or(NtStatus::INTERNAL_ERROR)
}

/// Return the status that tells Windows whether the output is complete.
pub(super) fn check_filled(is_full: bool) -> OperationResult<()> {
    if is_full {
        Err(NtStatus::BUFFER_OVERFLOW)
    } else {
        Ok(())
    }
}

/// Take a buffer that Dokany filled.
///
/// # Safety
///
/// If `length` is not zero and `buffer` is not null, `buffer` is valid for
/// reads of `length` bytes. The bytes do not change during `'a`.
#[expect(unsafe_code, reason = "the C interface passes a pointer and a length")]
pub(super) unsafe fn input<'a>(buffer: *const u8, length: u32) -> OperationResult<&'a [u8]> {
    if length == 0 {
        return Ok(&[]);
    }
    if buffer.is_null() {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    // SAFETY: The pointer is not null, and the caller ensures the rest.
    Ok(unsafe { slice::from_raw_parts(buffer, length as usize) })
}

/// Take a buffer that the handler fills. The function sets it to zero.
///
/// Dokany does not initialize the buffer of a read. A reference to
/// uninitialized memory is undefined behavior. The zeros also keep the old
/// content of the heap from a caller when a handler reports too many bytes.
///
/// # Safety
///
/// If `length` is not zero and `buffer` is not null, `buffer` is valid for
/// reads and writes of `length` elements. Nothing else uses it during `'a`. A
/// `T` of zero bytes is valid.
#[expect(unsafe_code, reason = "the C interface passes a pointer and a length")]
pub(super) unsafe fn output<'a, T>(buffer: *mut T, length: u32) -> OperationResult<&'a mut [T]> {
    if length == 0 {
        return Ok(&mut []);
    }
    if buffer.is_null() {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    // SAFETY: The pointer is not null, and the caller ensures the rest. The
    // elements are initialized before the slice exists.
    Ok(unsafe {
        buffer.write_bytes(0, length as usize);
        slice::from_raw_parts_mut(buffer, length as usize)
    })
}

/// Write an optional output value.
///
/// # Safety
///
/// `target` is null or valid for a write.
#[expect(unsafe_code, reason = "the C interface passes a pointer")]
pub(super) unsafe fn store<T>(target: *mut T, value: T) {
    if !target.is_null() {
        // SAFETY: The pointer is not null, so the caller ensures that it is
        // valid.
        unsafe { target.write(value) };
    }
}
