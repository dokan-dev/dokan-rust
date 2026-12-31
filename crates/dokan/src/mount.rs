//! The options of a mount, and the mount itself.

mod error;
mod flags;
mod points;

use std::{cell::UnsafeCell, ptr, sync::Arc, time::Duration};

use dokan_sys::{
    DOKAN_OPERATIONS, DOKAN_OPTIONS, DOKAN_SUCCESS, DokanCreateFileSystem,
    VOLUME_SECURITY_DESCRIPTOR_MAX_SIZE,
};
use widestring::{U16CString, U16String};

pub use error::MountError;
pub use flags::MountFlags;
pub use points::{DeviceType, MountPoint, mount_points};

use crate::{
    FileSystemHandler, MountedVolume, WRAPPER_VERSION, WideStringRef,
    callbacks::{Callbacks, Shared},
    runtime::RuntimeGuard,
};

/// The options of a mount.
///
/// ```no_run
/// use std::time::Duration;
///
/// use dokan::{FileSystemHandler, MountFlags, MountOptions};
///
/// # fn mount(handler: impl FileSystemHandler) -> Result<(), dokan::MountError> {
/// let volume = MountOptions::new()
///     .flags(MountFlags::REMOVABLE | MountFlags::ALT_STREAM)
///     .timeout(Duration::from_secs(60))
///     .mount(handler, "M:")?;
/// volume.wait();
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone)]
#[must_use = "the options do nothing until `mount`"]
pub struct MountOptions {
    single_thread: bool,
    flags: MountFlags,
    unc_name: Option<U16String>,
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
    pub fn unc_name<'a>(mut self, unc_name: impl Into<WideStringRef<'a>>) -> Self {
        self.unc_name = Some(match unc_name.into() {
            WideStringRef::Utf8(text) => U16String::from_str(text),
            WideStringRef::Utf16(text) => text.to_owned(),
        });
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
    pub fn mount<'a, H: FileSystemHandler>(
        self,
        handler: H,
        mount_point: impl Into<WideStringRef<'a>>,
    ) -> Result<MountedVolume, MountError> {
        let state = Arc::new(MountState::new(self, handler, mount_point.into())?);
        let mut instance = ptr::null_mut();
        // SAFETY: Both records and the data that they name are in `state`. It
        // outlives the instance: `MountedVolume` owns it and closes the instance
        // before it releases the state. After a failure, Dokany ends its threads
        // before it returns. Dokany writes to the options before it starts a
        // thread, and the cell permits that. It only reads the operations.
        let result = unsafe {
            DokanCreateFileSystem(
                state.options.get(),
                (&raw const state.operations).cast_mut(),
                &raw mut instance,
            )
        };
        if result == DOKAN_SUCCESS {
            // Dokany called `mounted` before it returned.
            let mount_point = state.shared.mount_point.get().unwrap_or(&state.mount_point);
            let mount_point = mount_point.clone();
            Ok(MountedVolume::new(instance, mount_point, state))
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
    shared: Arc<Shared<H>>,
    mount_point: U16CString,
    _unc_name: Option<U16CString>,
    // The last field: the runtime outlives the other fields.
    _runtime: RuntimeGuard,
}

impl<H: FileSystemHandler> MountState<H> {
    fn new(
        options: MountOptions,
        handler: H,
        mount_point: WideStringRef<'_>,
    ) -> Result<Self, MountError> {
        let shared = Arc::new(Shared::new(handler));
        let mount_point = mount_point.to_terminated().ok_or(MountError::MountPoint)?;
        let unc_name = options.unc_name.as_ref().map(|name| {
            let name = WideStringRef::from(name).to_terminated();
            name.ok_or(MountError::UncName)
        });
        let unc_name = unc_name.transpose()?;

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
                GlobalContext: Arc::as_ptr(&shared) as u64,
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
            shared,
            mount_point,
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

#[cfg(test)]
mod tests {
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
        let error = options.mount(NoOperations, "M:").unwrap_err();
        assert_eq!(error, MountError::SecurityDescriptorTooLarge);
    }

    #[test]
    fn a_text_with_a_nul_is_an_error() {
        let error = MountOptions::new().mount(NoOperations, "M\0:").unwrap_err();
        assert_eq!(error, MountError::MountPoint);
        let options = MountOptions::new().unc_name("\\server\0");
        let error = options.mount(NoOperations, "M:").unwrap_err();
        assert_eq!(error, MountError::UncName);
    }
}
