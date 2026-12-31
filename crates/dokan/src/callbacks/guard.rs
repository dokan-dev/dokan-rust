//! The boundary that keeps a panic of a handler out of C code.

use std::panic::{self, AssertUnwindSafe};

use crate::{NtStatus, OperationResult};

/// Run `operation`, and return its result as an NT status.
///
/// A panic becomes [`NtStatus::INTERNAL_ERROR`]. A handler does not have to be
/// `RefUnwindSafe`. After a panic, a mutex of the handler is poisoned as usual,
/// and this crate does not use the state of the failed operation again.
///
/// An error with a status of success becomes [`NtStatus::INTERNAL_ERROR`] too.
/// Otherwise Dokany would use an output that nobody wrote.
pub(super) fn status(operation: impl FnOnce() -> OperationResult<()>) -> i32 {
    match panic::catch_unwind(AssertUnwindSafe(operation)) {
        Ok(Ok(())) => NtStatus::SUCCESS,
        Ok(Err(status)) if !status.is_success() => status,
        Ok(Err(_)) | Err(_) => NtStatus::INTERNAL_ERROR,
    }
    .into_raw()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_result_becomes_its_native_status() {
        for (result, expected) in [
            (Ok(()), NtStatus::SUCCESS),
            (Err(NtStatus::ACCESS_DENIED), NtStatus::ACCESS_DENIED),
            (Err(NtStatus::BUFFER_OVERFLOW), NtStatus::BUFFER_OVERFLOW),
            (Err(NtStatus::SUCCESS), NtStatus::INTERNAL_ERROR),
        ] {
            assert_eq!(status(|| result), expected.into_raw());
        }
    }

    #[test]
    fn a_panic_becomes_an_internal_error() {
        assert_eq!(
            status(|| panic!("test callback panic")),
            NtStatus::INTERNAL_ERROR.into_raw()
        );
    }
}
