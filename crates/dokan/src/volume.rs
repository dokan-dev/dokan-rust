//! A mounted volume, and the notifications about its files.

mod handle;
mod info;

use std::{any::Any, fmt, sync::Arc, time::Duration};

use dokan_sys::{
    DOKAN_HANDLE, DokanCloseHandle, DokanRemoveMountPoint, DokanWaitForFileSystemClosed,
};
use widestring::{U16CStr, U16CString};

pub use handle::VolumeHandle;
pub use info::{DiskSpace, VolumeFeatures, VolumeInfo};

use crate::{RequestError, WideStringRef, mount::duration_millis};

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
    pub(crate) fn new(
        instance: DOKAN_HANDLE,
        mount_point: U16CString,
        state: Arc<dyn Any + Send + Sync>,
    ) -> Self {
        Self {
            handle: VolumeHandle::new(instance, mount_point),
            _state: state,
        }
    }

    /// Return a handle that other threads can use to unmount the volume and to
    /// report changes.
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

    /// Return the mount point.
    ///
    /// With [`MountFlags::MOUNT_MANAGER`](crate::MountFlags::MOUNT_MANAGER),
    /// Windows can choose another drive letter than the program.
    #[must_use]
    pub fn mount_point(&self) -> &U16CStr {
        self.handle.mount_point()
    }

    /// Wait until someone unmounts the volume.
    ///
    /// The unmount can come from [`VolumeHandle::unmount`], from [`unmount`],
    /// from the Explorer, from `dokanctl /u` or from the driver.
    pub fn wait(self) {
        self.wait_millis(u32::MAX);
    }

    /// Wait until someone unmounts the volume, but not longer than `timeout`.
    ///
    /// Return whether the volume is unmounted. A time of `u32::MAX`
    /// milliseconds or more has no end.
    #[must_use = "the volume can still be mounted"]
    pub fn wait_timeout(&self, timeout: Duration) -> bool {
        self.wait_millis(duration_millis(timeout))
    }

    #[expect(unsafe_code, reason = "DokanWaitForFileSystemClosed is a C function")]
    fn wait_millis(&self, millis: u32) -> bool {
        const WAIT_OBJECT_0: u32 = 0;
        // SAFETY: Only the drop of `self` closes the instance, and the borrow
        // rules that out.
        self.handle.instance().is_none_or(|instance| unsafe {
            DokanWaitForFileSystemClosed(instance, millis) == WAIT_OBJECT_0
        })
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
/// The function returns before the unmount is complete. For a volume of this
/// process, use [`VolumeHandle::unmount`].
///
/// # Errors
///
/// Returns [`RequestError::Refused`] if the driver has no volume there.
#[expect(unsafe_code, reason = "DokanRemoveMountPoint is a C function")]
pub fn unmount<'a>(mount_point: impl Into<WideStringRef<'a>>) -> Result<(), RequestError> {
    let mount_point = mount_point
        .into()
        .to_terminated()
        .ok_or(RequestError::InvalidPath)?;
    // SAFETY: The text is terminated, and the function only reads it.
    RequestError::check(unsafe { DokanRemoveMountPoint(mount_point.as_ptr()) })
}
