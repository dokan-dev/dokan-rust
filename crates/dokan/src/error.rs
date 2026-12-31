//! The error of a request to the library or the driver.

use std::{error::Error, fmt};

use dokan_sys::BOOL;

/// The reason why Dokany did not do a request.
///
/// The library gives no more details.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum RequestError {
    /// The volume is not mounted.
    NotMounted,
    /// The path does not start with a backslash.
    InvalidPath,
    /// The driver refused the request, or it does not run.
    Refused,
}

impl RequestError {
    /// Convert the `BOOL` result of a function of Dokany.
    pub(crate) fn check(result: BOOL) -> Result<(), Self> {
        if result == 0 {
            Err(Self::Refused)
        } else {
            Ok(())
        }
    }
}

impl fmt::Display for RequestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotMounted => "the volume is not mounted",
            Self::InvalidPath => "the path does not start with a backslash",
            Self::Refused => "the Dokany driver refused the request",
        })
    }
}

impl Error for RequestError {}
