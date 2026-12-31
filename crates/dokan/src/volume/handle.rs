//! A shared handle, and the notifications about the files of a volume.

use std::{
    ffi::c_void,
    fmt,
    sync::{Arc, PoisonError, RwLock, RwLockReadGuard},
};

use dokan_sys::{
    BOOL, DOKAN_HANDLE, DokanIsFileSystemRunning, DokanNotifyCreate, DokanNotifyDelete,
    DokanNotifyRename, DokanNotifyUpdate, DokanNotifyXAttrUpdate, LPCWSTR,
};
use widestring::{U16CStr, U16CString};

use crate::{EntryKind, RequestError, WideStringRef};

/// An instance of Dokany.
struct Instance {
    /// The address of the native instance, until its close.
    address: RwLock<Option<usize>>,
    mount_point: U16CString,
}

impl Instance {
    fn lock(&self) -> RwLockReadGuard<'_, Option<usize>> {
        self.address.read().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Return the pointer of an instance. Dokany permits its use on each thread.
fn pointer(instance: usize) -> *mut c_void {
    std::ptr::with_exposed_provenance_mut(instance)
}

/// A shared handle of a mounted volume.
///
/// It can [`unmount`](Self::unmount) the volume, for example when the user
/// presses Ctrl+C.
///
/// It also reports a change that did not come through Windows, for example a
/// change of a remote storage. Programs that watch the directory, such as the Explorer,
/// then show the new state.
///
/// Each path starts at the root of the volume with a backslash, as in the
/// callbacks. For a drive `M:`, the path of `M:\dir\file` is `\dir\file`.
///
/// The handle does not keep the volume mounted, and it does not keep the handler
/// alive. A handler can hold a handle of its own volume. After the unmount, each
/// function returns [`RequestError::NotMounted`].
#[derive(Clone)]
pub struct VolumeHandle(Arc<Instance>);

#[expect(unsafe_code, reason = "the notifications are C functions")]
impl VolumeHandle {
    pub(super) fn new(instance: DOKAN_HANDLE, mount_point: U16CString) -> Self {
        Self(Arc::new(Instance {
            address: RwLock::new(Some(instance.expose_provenance())),
            mount_point,
        }))
    }

    /// Return the instance, without the lock that keeps it open.
    pub(super) fn instance(&self) -> Option<DOKAN_HANDLE> {
        self.0.lock().map(pointer)
    }

    /// Take the instance for its close.
    ///
    /// The function waits for the calls that use the instance, and releases the
    /// lock before it returns. The close waits for the running callbacks, and a
    /// callback can take the lock to report a change.
    pub(super) fn take_instance(&self) -> Option<DOKAN_HANDLE> {
        let mut address = self
            .0
            .address
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        address.take().map(pointer)
    }

    /// Return whether the volume is mounted.
    #[must_use]
    pub fn is_mounted(&self) -> bool {
        // SAFETY: The guard keeps the instance open.
        self.0
            .lock()
            .is_some_and(|instance| unsafe { DokanIsFileSystemRunning(pointer(instance)) } != 0)
    }

    /// Return the mount point.
    ///
    /// See [`MountedVolume::mount_point`](crate::MountedVolume::mount_point).
    #[must_use]
    pub fn mount_point(&self) -> &U16CStr {
        &self.0.mount_point
    }

    /// Ask the driver to unmount the volume.
    ///
    /// The function returns before the unmount is complete.
    /// [`MountedVolume::wait`](crate::MountedVolume::wait) returns after it. A
    /// callback can call this function too.
    ///
    /// # Errors
    ///
    /// Returns [`RequestError::NotMounted`] if the volume is not mounted, and
    /// [`RequestError::Refused`] if the driver refuses the request.
    pub fn unmount(&self) -> Result<(), RequestError> {
        // Another volume can use the mount point after the end of this one.
        if !self.is_mounted() {
            return Err(RequestError::NotMounted);
        }
        super::unmount(self.mount_point())
    }

    /// Call `notify` with the instance, which stays open during the call.
    fn notify(&self, notify: impl FnOnce(DOKAN_HANDLE) -> BOOL) -> Result<(), RequestError> {
        let instance = self.0.lock();
        let instance = pointer((*instance).ok_or(RequestError::NotMounted)?);
        RequestError::check(notify(instance))
    }

    /// Call `notify` with the instance and the terminated path for Dokany.
    fn notify_path(
        &self,
        path: WideStringRef<'_>,
        notify: impl FnOnce(DOKAN_HANDLE, LPCWSTR) -> BOOL,
    ) -> Result<(), RequestError> {
        let path = drive_path(path)?;
        self.notify(|instance| notify(instance, path.as_ptr()))
    }

    /// Report a new file or directory.
    ///
    /// # Errors
    ///
    /// See [`RequestError`].
    pub fn notify_created<'a>(
        &self,
        path: impl Into<WideStringRef<'a>>,
        kind: EntryKind,
    ) -> Result<(), RequestError> {
        // SAFETY: The instance is open, and the path is terminated.
        self.notify_path(path.into(), |instance, path| unsafe {
            DokanNotifyCreate(instance, path, kind.is_dir().into())
        })
    }

    /// Report the removal of a file or directory.
    ///
    /// # Errors
    ///
    /// See [`RequestError`].
    pub fn notify_removed<'a>(
        &self,
        path: impl Into<WideStringRef<'a>>,
        kind: EntryKind,
    ) -> Result<(), RequestError> {
        // SAFETY: The instance is open, and the path is terminated.
        self.notify_path(path.into(), |instance, path| unsafe {
            DokanNotifyDelete(instance, path, kind.is_dir().into())
        })
    }

    /// Report a change of the attributes, the times or the size.
    ///
    /// # Errors
    ///
    /// See [`RequestError`].
    pub fn notify_updated<'a>(
        &self,
        path: impl Into<WideStringRef<'a>>,
    ) -> Result<(), RequestError> {
        // SAFETY: The instance is open, and the path is terminated.
        self.notify_path(path.into(), |instance, path| unsafe {
            DokanNotifyUpdate(instance, path)
        })
    }

    /// Report a change of the extended attributes.
    ///
    /// # Errors
    ///
    /// See [`RequestError`].
    pub fn notify_xattr_updated<'a>(
        &self,
        path: impl Into<WideStringRef<'a>>,
    ) -> Result<(), RequestError> {
        // SAFETY: The instance is open, and the path is terminated.
        self.notify_path(path.into(), |instance, path| unsafe {
            DokanNotifyXAttrUpdate(instance, path)
        })
    }

    /// Report a new path of a file or directory.
    ///
    /// Windows gets a rename when both paths have the same directory, and
    /// otherwise a removal and a new file.
    ///
    /// # Errors
    ///
    /// See [`RequestError`].
    pub fn notify_renamed<'a, 'b>(
        &self,
        old_path: impl Into<WideStringRef<'a>>,
        new_path: impl Into<WideStringRef<'b>>,
        kind: EntryKind,
    ) -> Result<(), RequestError> {
        let (old_path, new_path) = (drive_path(old_path.into())?, drive_path(new_path.into())?);
        let is_same_directory = directory(&old_path) == directory(&new_path);
        // SAFETY: The lock keeps the instance open, and both paths are
        // terminated.
        self.notify(|instance| unsafe {
            DokanNotifyRename(
                instance,
                old_path.as_ptr(),
                new_path.as_ptr(),
                kind.is_dir().into(),
                is_same_directory.into(),
            )
        })
    }
}

impl fmt::Debug for VolumeHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VolumeHandle")
            .field("is_mounted", &self.is_mounted())
            .finish_non_exhaustive()
    }
}

const BACKSLASH: u16 = b'\\' as u16;

/// Return the path with two units before it.
///
/// Dokany removes the drive letter and the colon without a check. It does the
/// same when the mount point is a directory.
fn drive_path(path: WideStringRef<'_>) -> Result<U16CString, RequestError> {
    let units = vec![u16::from(b'M'), u16::from(b':')];
    path.append_to(units)
        .filter(|path| path.as_slice().get(2) == Some(&BACKSLASH))
        .ok_or(RequestError::InvalidPath)
}

fn directory(path: &U16CStr) -> &[u16] {
    let path = path.as_slice();
    let end = path.iter().rposition(|unit| *unit == BACKSLASH);
    &path[..end.unwrap_or(0)]
}

#[cfg(test)]
mod tests {
    use widestring::u16cstr;

    use super::*;

    #[test]
    fn a_notification_needs_a_path_from_the_root() {
        assert_eq!(drive_path("\\a\\b".into()).unwrap(), u16cstr!("M:\\a\\b"));
        for path in ["", "a", "M:\\a", "\\a\0"] {
            assert_eq!(drive_path(path.into()), Err(RequestError::InvalidPath));
        }
    }

    #[test]
    fn a_rename_compares_the_directories() {
        assert_eq!(directory(u16cstr!("\\a")), directory(u16cstr!("\\b")));
        assert_ne!(directory(u16cstr!("\\a\\b")), directory(u16cstr!("\\b")));
    }
}
