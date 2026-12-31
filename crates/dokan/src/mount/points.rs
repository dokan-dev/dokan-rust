//! The mounted volumes of the system.

use std::slice;

use dokan_sys::{
    DOKAN_MOUNT_POINT_INFO, DokanGetMountPointList, DokanReleaseMountPointList,
    win32::{FILE_DEVICE_DISK_FILE_SYSTEM, FILE_DEVICE_NETWORK_FILE_SYSTEM},
};
use widestring::U16CString;

/// The type of the device of a volume.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub enum DeviceType {
    /// A local disk.
    Disk,
    /// A network drive.
    Network,
    /// A device type of Windows that this crate does not know.
    Unknown(u32),
}

impl DeviceType {
    const fn from_raw(value: u32) -> Self {
        match value {
            FILE_DEVICE_DISK_FILE_SYSTEM => Self::Disk,
            FILE_DEVICE_NETWORK_FILE_SYSTEM => Self::Network,
            value => Self::Unknown(value),
        }
    }
}

/// A mounted Dokany volume.
#[derive(Debug, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub struct MountPoint {
    /// Type of the device.
    pub device_type: DeviceType,
    /// Mount point as the system names it, for example `\DosDevices\M:`.
    pub mount_point: Option<U16CString>,
    /// UNC name of a network volume.
    pub unc_name: Option<U16CString>,
    /// Name of the device, for example `\Device\Volume{…}`.
    pub device_name: U16CString,
    /// Session that sees the volume, or `None` if each session sees it.
    pub session_id: Option<u32>,
}

impl MountPoint {
    fn from_raw(raw: &DOKAN_MOUNT_POINT_INFO) -> Self {
        let text = |units: &[u16]| U16CString::from_vec_truncate(units);
        let optional = |units: &[u16]| Some(text(units)).filter(|text| !text.is_empty());
        Self {
            device_type: DeviceType::from_raw(raw.Type),
            mount_point: optional(&raw.MountPoint),
            unc_name: optional(&raw.UNCName),
            device_name: text(&raw.DeviceName),
            session_id: Some(raw.SessionId).filter(|id| *id != u32::MAX),
        }
    }
}

/// Return the mounted Dokany volumes of all processes.
///
/// The list is also empty if no driver answers. Use
/// [`driver_version`](crate::driver_version) to find that out.
#[must_use]
#[expect(unsafe_code, reason = "Dokany returns an array that it allocates")]
pub fn mount_points() -> Vec<MountPoint> {
    let mut len = 0;
    // SAFETY: The pointer names a local value. Zero asks for each volume.
    let list = unsafe { DokanGetMountPointList(0, &raw mut len) };
    if list.is_null() {
        return Vec::new();
    }
    // SAFETY: Dokany returned an array of `len` initialized records. Nothing
    // else uses it before the release.
    let records = unsafe { slice::from_raw_parts(list, len as usize) };
    let mount_points = records.iter().map(MountPoint::from_raw).collect();
    // SAFETY: The array comes from the function above, and `records` is not
    // used again.
    unsafe { DokanReleaseMountPointList(list) };
    mount_points
}
