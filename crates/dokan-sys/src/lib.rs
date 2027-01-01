#![cfg(windows)]

//! Raw FFI bindings for [Dokany].
//!
//! bindgen makes the declarations from the bundled C headers.
//!
//! Most applications should use the safe [`dokan`] crate instead.
//!
//! [Dokany]: https://github.com/dokan-dev/dokany
//! [`dokan`]: https://crates.io/crates/dokan

// The generator keeps the names of C, and the headers do not document each item.
#[expect(
    missing_debug_implementations,
    missing_docs,
    non_camel_case_types,
    non_snake_case,
    unsafe_code,
    clippy::pedantic,
    reason = "the module is the output of bindgen"
)]
#[cfg_attr(
    target_pointer_width = "64",
    expect(clippy::identity_op, reason = "the layout checks subtract zero")
)]
#[cfg_attr(
    doc,
    expect(rustdoc::bare_urls, reason = "the comments of the headers hold URLs")
)]
mod bindings;
#[expect(
    missing_docs,
    clippy::unreadable_literal,
    reason = "the module is the output of bindgen"
)]
mod constants;
pub mod win32;

pub use bindings::*;

/// The requested drive letter is invalid or unavailable.
pub use constants::DOKAN_DRIVE_LETTER_ERROR;
/// The Dokany driver could not be installed.
pub use constants::DOKAN_DRIVER_INSTALL_ERROR;
/// Generic Dokany error.
pub use constants::DOKAN_ERROR;
/// Oldest value of [`DOKAN_OPTIONS::Version`] that the library accepts.
pub use constants::DOKAN_MINIMUM_COMPATIBLE_VERSION;
/// Dokany could not mount the filesystem.
pub use constants::DOKAN_MOUNT_ERROR;
/// The requested mount point is invalid.
pub use constants::DOKAN_MOUNT_POINT_ERROR;
/// Enables batching for Dokany IPC operations.
pub use constants::DOKAN_OPTION_ALLOW_IPC_BATCHING;
/// Enables alternate data streams.
pub use constants::DOKAN_OPTION_ALT_STREAM;
/// Enables case-sensitive path matching.
pub use constants::DOKAN_OPTION_CASE_SENSITIVE;
/// Restricts the mount to the current Windows session.
pub use constants::DOKAN_OPTION_CURRENT_SESSION;
/// Enables Dokany debug output.
pub use constants::DOKAN_OPTION_DEBUG;
/// Dispatches kernel-driver log messages to user mode.
pub use constants::DOKAN_OPTION_DISPATCH_DRIVER_LOGS;
/// Allows unmounting a network drive through the Dokany API.
pub use constants::DOKAN_OPTION_ENABLE_UNMOUNT_NETWORK_DRIVE;
/// Handles file locking in user mode.
pub use constants::DOKAN_OPTION_FILELOCK_USER_MODE;
/// Lets the Windows mount manager assign the drive letter.
pub use constants::DOKAN_OPTION_MOUNT_MANAGER;
/// Mounts the filesystem as a network drive.
pub use constants::DOKAN_OPTION_NETWORK;
/// Mounts the filesystem as removable media.
pub use constants::DOKAN_OPTION_REMOVABLE;
/// Sends Dokany debug output to standard error.
pub use constants::DOKAN_OPTION_STDERR;
/// Mounts the filesystem as write-protected.
pub use constants::DOKAN_OPTION_WRITE_PROTECT;
/// Dokany could not start the filesystem.
pub use constants::DOKAN_START_ERROR;
/// Dokany operation completed successfully.
pub use constants::DOKAN_SUCCESS;
/// Dokany version of the bundled sources, without dots.
pub use constants::DOKAN_VERSION;
/// The Dokany library and driver versions are incompatible.
pub use constants::DOKAN_VERSION_ERROR;

// These macros are wide strings, which bindgen does not read.
/// File name of the driver.
pub const DOKAN_DRIVER_NAME: &str = "dokan2.sys";
/// Name of the network provider.
pub const DOKAN_NP_NAME: &str = "Dokan2";
/// Major API version, which the names of the library and the driver hold.
pub const DOKAN_MAJOR_API_VERSION: &str = "2";

/// Maximum security-descriptor size accepted for volume information.
pub const VOLUME_SECURITY_DESCRIPTOR_MAX_SIZE: usize =
    constants::VOLUME_SECURITY_DESCRIPTOR_MAX_SIZE as usize;

#[cfg(test)]
mod tests {
    use super::*;

    /// Return the value of a macro of the bundled headers.
    fn macro_value<'a>(header: &'a str, name: &str) -> &'a str {
        header
            .lines()
            .find_map(|line| line.strip_prefix("#define ")?.strip_prefix(name))
            .expect("the header defines the macro")
            .trim()
    }

    #[test]
    fn the_names_match_the_headers() {
        let library = include_str!("dokany/dokan/dokan.h");
        let driver = include_str!("dokany/sys/public.h");
        let major = macro_value(driver, "DOKAN_MAJOR_API_VERSION ");
        assert_eq!(major, format!("L\"{DOKAN_MAJOR_API_VERSION}\""));
        for (name, value) in [
            ("DOKAN_DRIVER_NAME ", DOKAN_DRIVER_NAME),
            ("DOKAN_NP_NAME ", DOKAN_NP_NAME),
        ] {
            let text = macro_value(library, name)
                .replace("DOKAN_MAJOR_API_VERSION", major)
                .replace(['L', '"', ' '], "");
            assert_eq!(text, value);
        }
    }
}
