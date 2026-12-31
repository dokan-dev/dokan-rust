//! The options of a mount, and the mount itself.

use std::{cell::UnsafeCell, error::Error, fmt, ptr, sync::Arc, time::Duration};

use bitflags::bitflags;
use dokan_sys::{
    DOKAN_DRIVE_LETTER_ERROR, DOKAN_DRIVER_INSTALL_ERROR, DOKAN_ERROR, DOKAN_MOUNT_ERROR,
    DOKAN_MOUNT_POINT_ERROR, DOKAN_OPERATIONS, DOKAN_OPTION_ALLOW_IPC_BATCHING,
    DOKAN_OPTION_ALT_STREAM, DOKAN_OPTION_CASE_SENSITIVE, DOKAN_OPTION_CURRENT_SESSION,
    DOKAN_OPTION_DEBUG, DOKAN_OPTION_DISPATCH_DRIVER_LOGS,
    DOKAN_OPTION_ENABLE_UNMOUNT_NETWORK_DRIVE, DOKAN_OPTION_FILELOCK_USER_MODE,
    DOKAN_OPTION_MOUNT_MANAGER, DOKAN_OPTION_NETWORK, DOKAN_OPTION_REMOVABLE, DOKAN_OPTION_STDERR,
    DOKAN_OPTION_WRITE_PROTECT, DOKAN_OPTIONS, DOKAN_START_ERROR, DOKAN_SUCCESS,
    DOKAN_VERSION_ERROR, DokanCreateFileSystem, VOLUME_SECURITY_DESCRIPTOR_MAX_SIZE,
};
use widestring::{U16CStr, U16CString};

use crate::{
    FileSystemHandler, MountedVolume, WRAPPER_VERSION, callbacks::Callbacks, runtime::RuntimeGuard,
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

/// The options of a mount.
///
/// ```no_run
/// use std::time::Duration;
///
/// use dokan::{FileSystemHandler, MountFlags, MountOptions};
/// use widestring::u16cstr;
///
/// # fn mount(handler: impl FileSystemHandler) -> Result<(), dokan::MountError> {
/// let volume = MountOptions::new()
///     .flags(MountFlags::REMOVABLE | MountFlags::ALT_STREAM)
///     .timeout(Duration::from_secs(60))
///     .mount(handler, u16cstr!("M:"))?;
/// volume.wait();
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone)]
#[must_use = "the options do nothing until `mount`"]
pub struct MountOptions {
    single_thread: bool,
    flags: MountFlags,
    unc_name: Option<U16CString>,
    timeout: Duration,
    allocation_unit_size: u32,
    sector_size: u32,
    volume_security_descriptor: Vec<u8>,
}

impl Default for MountOptions {
    fn default() -> Self {
        Self::new()
    }
}

impl MountOptions {
    /// Create the default options.
    ///
    /// The volume is a writable local disk with 512 bytes for each sector and
    /// each allocation unit. More than one thread handles its requests.
    pub const fn new() -> Self {
        Self {
            single_thread: false,
            flags: MountFlags::empty(),
            unc_name: None,
            timeout: Duration::ZERO,
            allocation_unit_size: 0,
            sector_size: 0,
            volume_security_descriptor: Vec::new(),
        }
    }

    /// Set the properties of the volume. They replace those of an earlier call.
    pub const fn flags(mut self, flags: MountFlags) -> Self {
        self.flags = flags;
        self
    }

    /// Handle one request at a time.
    ///
    /// This helps to find a defect. It is slow, because one request blocks all
    /// others.
    pub const fn single_thread(mut self, single_thread: bool) -> Self {
        self.single_thread = single_thread;
        self
    }

    /// Set the UNC name of a network drive, for example `\\server\share`.
    ///
    /// The volume also needs [`MountFlags::NETWORK`].
    pub fn unc_name(mut self, unc_name: impl Into<U16CString>) -> Self {
        self.unc_name = Some(unc_name.into());
        self
    }

    /// Set the time after which the driver gives up a request and unmounts the
    /// volume.
    ///
    /// The default is 15 seconds. Zero also stands for it. A time of more than
    /// `u32::MAX` milliseconds counts as this limit. One request can get more
    /// time with [`OperationInfo::reset_timeout`](crate::OperationInfo::reset_timeout).
    pub const fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Set the size of an allocation unit in bytes.
    ///
    /// Windows uses it for the size of a file on the disk. Set also
    /// [`sector_size`](Self::sector_size). Both are powers of two between 512
    /// and 65536, and a sector is not larger than an allocation unit.
    pub const fn allocation_unit_size(mut self, bytes: u32) -> Self {
        self.allocation_unit_size = bytes;
        self
    }

    /// Set the size of a sector in bytes.
    ///
    /// See [`allocation_unit_size`](Self::allocation_unit_size).
    pub const fn sector_size(mut self, bytes: u32) -> Self {
        self.sector_size = bytes;
        self
    }

    /// Set the security descriptor of the volume device.
    ///
    /// The bytes are a self-relative security descriptor of Windows. An empty
    /// vector stands for the default of the driver.
    pub fn volume_security_descriptor(mut self, descriptor: impl Into<Vec<u8>>) -> Self {
        self.volume_security_descriptor = descriptor.into();
        self
    }

    /// Mount a volume, and return when it is mounted.
    ///
    /// `mount_point` is a drive letter such as `M:`, or an empty directory on
    /// an NTFS volume. Windows can need some milliseconds more until each
    /// program sees the drive.
    ///
    /// The volume lives as long as the returned value. Call
    /// [`MountedVolume::wait`] to serve it until someone unmounts it.
    ///
    /// # Errors
    ///
    /// Returns a [`MountError`] if Dokany cannot mount the volume.
    #[expect(unsafe_code, reason = "DokanCreateFileSystem is a C function")]
    pub fn mount<H: FileSystemHandler>(
        self,
        handler: H,
        mount_point: impl AsRef<U16CStr>,
    ) -> Result<MountedVolume, MountError> {
        let state = Arc::new(MountState::new(self, handler, mount_point.as_ref())?);
        let mut instance = ptr::null_mut();
        // SAFETY: Both records and the data that they name are in `state`. It
        // outlives the instance: `MountedVolume` owns it and closes the instance
        // before it releases the state. After a failure, Dokany ends its threads
        // before it returns. Dokany writes to
        // the options before it starts a thread, and the cell permits that. It
        // only reads the operations.
        let result = unsafe {
            DokanCreateFileSystem(
                state.options.get(),
                (&raw const state.operations).cast_mut(),
                &raw mut instance,
            )
        };
        if result == DOKAN_SUCCESS {
            Ok(MountedVolume::new(instance, state))
        } else {
            Err(MountError::from_raw(result))
        }
    }
}

/// Convert a time for Dokany, and use the limit for a time that is too long.
pub(crate) fn duration_millis(duration: Duration) -> u32 {
    u32::try_from(duration.as_millis()).unwrap_or(u32::MAX)
}

/// What Dokany uses while the volume exists.
///
/// The value stays in one `Arc` from the mount to the close, so the address of
/// each record is stable, and a move of the owner does not end the validity of
/// the pointers that Dokany holds.
struct MountState<H: FileSystemHandler> {
    // Dokany writes to the options at the start of a mount.
    options: UnsafeCell<DOKAN_OPTIONS>,
    operations: DOKAN_OPERATIONS,
    _handler: Arc<H>,
    _mount_point: U16CString,
    _unc_name: Option<U16CString>,
    // The last field: the runtime outlives the other fields.
    _runtime: RuntimeGuard,
}

impl<H: FileSystemHandler> MountState<H> {
    fn new(options: MountOptions, handler: H, mount_point: &U16CStr) -> Result<Self, MountError> {
        let handler = Arc::new(handler);
        let mount_point = mount_point.to_owned();
        let unc_name = options.unc_name;

        let mut descriptor = [0; VOLUME_SECURITY_DESCRIPTOR_MAX_SIZE];
        let source = options.volume_security_descriptor;
        let target = descriptor
            .get_mut(..source.len())
            .ok_or(MountError::SecurityDescriptorTooLarge)?;
        for (target, source) in target.iter_mut().zip(&source) {
            *target = i8::from_ne_bytes([*source]);
        }

        Ok(Self {
            options: UnsafeCell::new(DOKAN_OPTIONS {
                Version: u16::try_from(WRAPPER_VERSION).expect("the version has three digits"),
                SingleThread: options.single_thread.into(),
                Options: options.flags.bits(),
                GlobalContext: Arc::as_ptr(&handler) as u64,
                MountPoint: mount_point.as_ptr(),
                UNCName: unc_name.as_ref().map_or(ptr::null(), |name| name.as_ptr()),
                Timeout: duration_millis(options.timeout),
                AllocationUnitSize: options.allocation_unit_size,
                SectorSize: options.sector_size,
                VolumeSecurityDescriptorLength: u32::try_from(source.len())
                    .expect("the length is at most 16 KiB"),
                VolumeSecurityDescriptor: descriptor,
            }),
            operations: Callbacks::<H>::TABLE,
            _handler: handler,
            _mount_point: mount_point,
            _unc_name: unc_name,
            _runtime: RuntimeGuard::acquire(),
        })
    }
}

// SAFETY: The raw pointers of the options name the strings and the handler that
// the same value owns. They do not depend on a thread, and `H` is `Send` and
// `Sync`.
#[expect(unsafe_code, reason = "the options hold raw pointers")]
unsafe impl<H: FileSystemHandler> Send for MountState<H> {}

// SAFETY: As for `Send`. After the mount, the options do not change.
#[expect(unsafe_code, reason = "the options hold raw pointers")]
unsafe impl<H: FileSystemHandler> Sync for MountState<H> {}

/// The reason why Dokany cannot mount a volume.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum MountError {
    /// An error without a more exact reason. Often, a size or the UNC name is
    /// not valid.
    General,
    /// The drive letter is not valid.
    DriveLetter,
    /// The driver is not installed, or it does not run.
    DriverInstall,
    /// The driver refused to start the volume.
    Start,
    /// The mount point is not available. Often, another volume uses it.
    Mount,
    /// The mount point is not valid.
    MountPoint,
    /// The loaded library or the driver has another version than
    /// [`WRAPPER_VERSION`].
    Version,
    /// The security descriptor of the volume has more than 16 KiB.
    SecurityDescriptorTooLarge,
    /// A value that this crate does not know.
    Unknown(i32),
}

impl MountError {
    const fn from_raw(value: i32) -> Self {
        match value {
            DOKAN_ERROR => Self::General,
            DOKAN_DRIVE_LETTER_ERROR => Self::DriveLetter,
            DOKAN_DRIVER_INSTALL_ERROR => Self::DriverInstall,
            DOKAN_START_ERROR => Self::Start,
            DOKAN_MOUNT_ERROR => Self::Mount,
            DOKAN_MOUNT_POINT_ERROR => Self::MountPoint,
            DOKAN_VERSION_ERROR => Self::Version,
            value => Self::Unknown(value),
        }
    }
}

impl fmt::Display for MountError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::General => "Dokany cannot mount the volume",
            Self::DriveLetter => "the drive letter is not valid",
            Self::DriverInstall => "the Dokany driver is not installed or does not run",
            Self::Start => "the Dokany driver refused to start the volume",
            Self::Mount => "the mount point is not available, or another volume uses it",
            Self::MountPoint => "the mount point is not valid",
            Self::Version => "the Dokany library or its driver has an incompatible version",
            Self::SecurityDescriptorTooLarge => {
                "the security descriptor of the volume is larger than 16 KiB"
            }
            Self::Unknown(value) => return write!(f, "unknown Dokany error {value}"),
        })
    }
}

impl Error for MountError {}

#[cfg(test)]
mod tests {
    use widestring::u16cstr;

    use super::*;

    struct NoOperations;

    impl FileSystemHandler for NoOperations {
        type Context = ();
    }

    #[test]
    fn a_long_time_becomes_the_limit() {
        assert_eq!(duration_millis(Duration::ZERO), 0);
        assert_eq!(duration_millis(Duration::from_millis(42)), 42);
        assert_eq!(duration_millis(Duration::MAX), u32::MAX);
    }

    #[test]
    fn a_large_security_descriptor_is_an_error() {
        let options = MountOptions::new().volume_security_descriptor(vec![
            0;
            VOLUME_SECURITY_DESCRIPTOR_MAX_SIZE
                + 1
        ]);
        let error = options.mount(NoOperations, u16cstr!("M:")).unwrap_err();
        assert_eq!(error, MountError::SecurityDescriptorTooLarge);
    }
}
