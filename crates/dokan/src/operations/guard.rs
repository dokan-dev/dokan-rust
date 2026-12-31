//! The boundary that keeps a panic of a handler out of C code.

use std::panic::{self, AssertUnwindSafe};

use crate::{OperationResult, status};

/// Run `operation`, and return its result as an NT status.
///
/// A panic becomes [`status::INTERNAL_ERROR`]. A handler does not have to be
/// `RefUnwindSafe`. After a panic, a mutex of the handler is poisoned as usual,
/// and this crate does not use the state of the failed operation again.
pub(super) fn status(operation: impl FnOnce() -> OperationResult<()>) -> i32 {
    match panic::catch_unwind(AssertUnwindSafe(operation)) {
        Ok(Ok(())) => status::SUCCESS,
        Ok(Err(status)) => status,
        Err(_) => status::INTERNAL_ERROR,
    }
    .into_raw()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_result_becomes_its_native_status() {
        assert_eq!(status(|| Ok(())), status::SUCCESS.into_raw());
        assert_eq!(
            status(|| Err(status::ACCESS_DENIED)),
            status::ACCESS_DENIED.into_raw()
        );
    }

    #[test]
    fn a_panic_becomes_an_internal_error() {
        assert_eq!(
            status(|| panic!("test callback panic")),
            status::INTERNAL_ERROR.into_raw()
        );
    }
}
