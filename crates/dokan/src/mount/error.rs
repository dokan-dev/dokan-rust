//! The errors of a mount.

use std::{error::Error, fmt};

use dokan_sys::{
    DOKAN_DRIVE_LETTER_ERROR, DOKAN_DRIVER_INSTALL_ERROR, DOKAN_ERROR, DOKAN_MOUNT_ERROR,
    DOKAN_MOUNT_POINT_ERROR, DOKAN_START_ERROR, DOKAN_VERSION_ERROR,
};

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
    /// [`WRAPPER_VERSION`](crate::WRAPPER_VERSION).
    Version,
    /// The UNC name holds a NUL.
    UncName,
    /// The security descriptor of the volume has more than 16 KiB.
    SecurityDescriptorTooLarge,
    /// A value that this crate does not know.
    Unknown(i32),
}

impl MountError {
    pub(super) const fn from_raw(value: i32) -> Self {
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
            Self::UncName => "the UNC name holds a NUL",
            Self::SecurityDescriptorTooLarge => {
                "the security descriptor of the volume is larger than 16 KiB"
            }
            Self::Unknown(value) => return write!(f, "unknown Dokany error {value}"),
        })
    }
}

impl Error for MountError {}
