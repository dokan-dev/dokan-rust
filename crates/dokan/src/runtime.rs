//! The state of the native library: its lifetime, its version and its messages.

use std::{
    error::Error,
    fmt,
    sync::{Mutex, MutexGuard, PoisonError},
};

use dokan_sys::{
    DokanDebugMode, DokanDriverVersion, DokanInit, DokanSetDebugMode, DokanShutdown,
    DokanUseStdErr, DokanVersion,
};

/// The number of values that need the native library.
static USERS: Mutex<usize> = Mutex::new(0);

fn users() -> MutexGuard<'static, usize> {
    USERS.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Keeps the resources of the native library.
///
/// The first value calls `DokanInit`, and the drop of the last one calls
/// `DokanShutdown`. Dokany counts the calls too, so a program can also call
/// both functions of `dokan-sys` in pairs.
#[derive(Debug)]
pub(crate) struct RuntimeGuard(());

impl RuntimeGuard {
    #[expect(unsafe_code, reason = "DokanInit is a C function")]
    pub(crate) fn acquire() -> Self {
        let mut users = users();
        if *users == 0 {
            // SAFETY: The lock orders this call with the other calls of this
            // crate.
            unsafe { DokanInit() };
        }
        *users += 1;
        Self(())
    }
}

impl Drop for RuntimeGuard {
    #[expect(unsafe_code, reason = "DokanShutdown is a C function")]
    fn drop(&mut self) {
        let mut users = users();
        *users -= 1;
        if *users == 0 {
            // SAFETY: The call pairs with the one of `acquire`. No mounted
            // volume of this crate is left, because each one holds a guard.
            unsafe { DokanShutdown() };
        }
    }
}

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
    pub(crate) fn check(result: dokan_sys::BOOL) -> Result<(), Self> {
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

/// Return the version of the loaded Dokany library, without dots.
///
/// For example, the value is `231` for version 2.3.1. Compare it with
/// [`WRAPPER_VERSION`](crate::WRAPPER_VERSION), for which this crate is made.
#[must_use]
#[expect(unsafe_code, reason = "DokanVersion is a C function")]
pub fn library_version() -> u32 {
    // SAFETY: The function returns a constant.
    unsafe { DokanVersion() }
}

/// Return the version of the running driver, or `None` if no driver answers.
///
/// The driver has its own numbers. They differ from those of the library.
#[must_use]
#[expect(unsafe_code, reason = "DokanDriverVersion is a C function")]
pub fn driver_version() -> Option<u32> {
    // SAFETY: The function has no precondition.
    match unsafe { DokanDriverVersion() } {
        0 => None,
        version => Some(version),
    }
}

/// The stream for the debug messages of the library.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub enum DebugStream {
    /// The debugger of Windows, through `OutputDebugString`.
    Debugger,
    /// The standard error stream.
    Stderr,
}

/// Set the stream for the debug messages of the library.
///
/// The setting is global for the process. A mount replaces it with
/// [`MountFlags::STDERR`](crate::MountFlags::STDERR).
#[expect(unsafe_code, reason = "DokanUseStdErr is a C function")]
pub fn set_debug_stream(stream: DebugStream) {
    // SAFETY: The function sets a flag.
    unsafe { DokanUseStdErr((stream == DebugStream::Stderr).into()) };
}

/// Turn the debug messages of the library on or off.
///
/// The setting is global for the process. A mount replaces it with
/// [`MountFlags::DEBUG`](crate::MountFlags::DEBUG).
#[expect(unsafe_code, reason = "DokanDebugMode is a C function")]
pub fn set_library_debug(enabled: bool) {
    // SAFETY: The function sets a flag.
    unsafe { DokanDebugMode(enabled.into()) };
}

/// Turn the debug messages of the driver on or off.
///
/// The setting is global for the system.
///
/// # Errors
///
/// Returns [`RequestError::Refused`] if the driver does not take the setting.
#[expect(unsafe_code, reason = "DokanSetDebugMode is a C function")]
pub fn set_driver_debug(enabled: bool) -> Result<(), RequestError> {
    // SAFETY: The function sends one number to the driver.
    RequestError::check(unsafe { DokanSetDebugMode(enabled.into()) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DRIVER_NAME, MAJOR_API_VERSION, NP_NAME, WRAPPER_VERSION};

    #[test]
    fn the_library_has_the_version_of_the_crate() {
        assert_eq!(library_version(), WRAPPER_VERSION);
        assert_eq!(MAJOR_API_VERSION, (library_version() / 100).to_string());
        assert_eq!(DRIVER_NAME, format!("dokan{MAJOR_API_VERSION}.sys"));
        assert_eq!(NP_NAME, format!("Dokan{MAJOR_API_VERSION}"));
    }

    #[test]
    fn the_debug_settings_change() {
        for enabled in [true, false] {
            set_library_debug(enabled);
            if driver_version().is_some() {
                assert_eq!(set_driver_debug(enabled), Ok(()));
            }
        }
        for stream in [DebugStream::Stderr, DebugStream::Debugger] {
            set_debug_stream(stream);
        }
    }

    #[test]
    fn a_guard_can_follow_the_last_one() {
        let first = RuntimeGuard::acquire();
        let second = RuntimeGuard::acquire();
        drop(first);
        drop(second);
        drop(RuntimeGuard::acquire());
    }
}
