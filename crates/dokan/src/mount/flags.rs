//! The properties of a mounted volume.

use bitflags::bitflags;
use dokan_sys::{
    DOKAN_OPTION_ALLOW_IPC_BATCHING, DOKAN_OPTION_ALT_STREAM, DOKAN_OPTION_CASE_SENSITIVE,
    DOKAN_OPTION_CURRENT_SESSION, DOKAN_OPTION_DEBUG, DOKAN_OPTION_DISPATCH_DRIVER_LOGS,
    DOKAN_OPTION_ENABLE_UNMOUNT_NETWORK_DRIVE, DOKAN_OPTION_FILELOCK_USER_MODE,
    DOKAN_OPTION_MOUNT_MANAGER, DOKAN_OPTION_NETWORK, DOKAN_OPTION_REMOVABLE, DOKAN_OPTION_STDERR,
    DOKAN_OPTION_WRITE_PROTECT,
};

bitflags! {
    /// Properties of a mounted volume, for [`MountOptions::flags`].
    #[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
    pub struct MountFlags: u32 {
        /// Print the debug messages of the library.
        const DEBUG = DOKAN_OPTION_DEBUG;

        /// Print the debug messages to the standard error stream, not to the
        /// debugger.
        const STDERR = DOKAN_OPTION_STDERR;

        /// Pass paths with an alternate stream (`\file:stream`) to the handler.
        ///
        /// Without this flag, the driver refuses a path with a colon.
        const ALT_STREAM = DOKAN_OPTION_ALT_STREAM;

        /// Refuse each change in the driver.
        const WRITE_PROTECT = DOKAN_OPTION_WRITE_PROTECT;

        /// Mount as a network drive.
        ///
        /// This needs the network provider of Dokany, the option
        /// [`MountOptions::unc_name`] and a drive letter.
        const NETWORK = DOKAN_OPTION_NETWORK;

        /// Mount as a removable device.
        const REMOVABLE = DOKAN_OPTION_REMOVABLE;

        /// Use Mount Manager to mount the volume.
        const MOUNT_MANAGER = DOKAN_OPTION_MOUNT_MANAGER;

        /// Show the volume only in the current session.
        const CURRENT_SESSION = DOKAN_OPTION_CURRENT_SESSION;

        /// Send the locks of files to [`FileSystemHandler::lock_file`] and
        /// [`FileSystemHandler::unlock_file`].
        ///
        /// Without this flag, the driver handles the locks.
        const FILELOCK_USER_MODE = DOKAN_OPTION_FILELOCK_USER_MODE;

        /// Treat `\File` and `\file` as two files.
        const CASE_SENSITIVE = DOKAN_OPTION_CASE_SENSITIVE;

        /// Allow unmounting network drives from Windows Explorer.
        const ENABLE_UNMOUNT_NETWORK_DRIVE = DOKAN_OPTION_ENABLE_UNMOUNT_NETWORK_DRIVE;

        /// Print the messages of the driver with those of the library.
        const DISPATCH_DRIVER_LOGS = DOKAN_OPTION_DISPATCH_DRIVER_LOGS;

        /// Take more than one request at a time from the driver.
        ///
        /// This helps a system with few processors when each request takes
        /// long, for example for a remote storage. Dokany sets the flag itself
        /// for many processors and removes it for a single thread.
        const ALLOW_IPC_BATCHING = DOKAN_OPTION_ALLOW_IPC_BATCHING;
    }
}
