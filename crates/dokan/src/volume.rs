//! A mounted volume, and the notifications about its files.

mod handle;
mod info;

use std::{any::Any, fmt, sync::Arc};

use dokan_sys::{
    DOKAN_HANDLE, DokanCloseHandle, DokanRemoveMountPoint, DokanWaitForFileSystemClosed,
};
use widestring::U16CStr;

pub use handle::VolumeHandle;
pub use info::{DiskSpace, VolumeFeatures, VolumeInfo};

use crate::RequestError;

/// A mounted volume.
///
/// The drop of the value unmounts the volume and waits for the running
/// callbacks. To serve the volume until someone else unmounts it, call
/// [`wait`](Self::wait).
///
/// Do not drop the value in a callback of its own volume. The drop then waits
/// for itself.
#[must_use = "a drop of the value unmounts the volume at once. Call `wait` to serve it"]
pub struct MountedVolume {
    handle: VolumeHandle,
    // Only the volume owns the state. The state owns the handler, which can hold
    // a `VolumeHandle` of its own volume, so a handle must not own the state.
    // `drop` closes the instance before this field releases the state.
    _state: Arc<dyn Any + Send + Sync>,
}

impl MountedVolume {
    /// Take a new instance of Dokany and the state that it uses.
    pub(crate) fn new(instance: DOKAN_HANDLE, state: Arc<dyn Any + Send + Sync>) -> Self {
        Self {
            handle: VolumeHandle::new(instance),
            _state: state,
        }
    }

    /// Return a handle that other threads can use to report changes.
    #[must_use]
    pub fn handle(&self) -> VolumeHandle {
        self.handle.clone()
    }

    /// Return whether the volume is mounted.
    ///
    /// The value becomes `false` when someone unmounts the volume, or when the
    /// driver ends it because a request took too long.
    #[must_use]
    pub fn is_mounted(&self) -> bool {
        self.handle.is_mounted()
    }

    /// Wait until someone unmounts the volume.
    ///
    /// The unmount can come from [`unmount`], from the Explorer, from
    /// `dokanctl /u` or from the driver.
    #[expect(unsafe_code, reason = "DokanWaitForFileSystemClosed is a C function")]
    pub fn wait(self) {
        const INFINITE: u32 = u32::MAX;
        if let Some(instance) = self.handle.instance() {
            // SAFETY: Only the drop of `self` closes the instance, and it comes
            // later.
            unsafe { DokanWaitForFileSystemClosed(instance, INFINITE) };
        }
    }

    /// Unmount the volume, and wait for the running callbacks.
    ///
    /// This is the same as a drop.
    pub fn unmount(self) {
        drop(self);
    }
}

impl Drop for MountedVolume {
    #[expect(unsafe_code, reason = "DokanCloseHandle is a C function")]
    fn drop(&mut self) {
        if let Some(instance) = self.handle.take_instance() {
            // SAFETY: The instance is open, and `take` ensures one close. No
            // other call uses the instance, because each one holds the lock.
            unsafe { DokanCloseHandle(instance) };
        }
    }
}

impl fmt::Debug for MountedVolume {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MountedVolume")
            .field("is_mounted", &self.is_mounted())
            .finish_non_exhaustive()
    }
}

/// Unmount the volume at a mount point, also if another process serves it.
///
/// The function returns before the unmount is complete.
///
/// # Errors
///
/// Returns [`RequestError::Refused`] if the driver has no volume there.
#[expect(unsafe_code, reason = "DokanRemoveMountPoint is a C function")]
pub fn unmount(mount_point: impl AsRef<U16CStr>) -> Result<(), RequestError> {
    // SAFETY: The text is terminated, and the function only reads it.
    RequestError::check(unsafe { DokanRemoveMountPoint(mount_point.as_ref().as_ptr()) })
}
