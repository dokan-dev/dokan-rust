use crate::{VolumeFeatures, WideStringRef};

/// The names and the properties of a volume.
///
/// [`FileSystemHandler::volume_information`](crate::FileSystemHandler::volume_information)
/// returns it.
#[derive(Debug, Clone, Copy)]
pub struct VolumeInfo<'a> {
    /// Label of the volume.
    pub name: WideStringRef<'a>,
    /// Serial number of the volume.
    pub serial_number: u32,
    /// Largest number of UTF-16 units in one name. For NTFS, this is 255.
    pub max_component_length: u32,
    /// What the file system supports.
    ///
    /// For [`MountFlags::WRITE_PROTECT`](crate::MountFlags::WRITE_PROTECT),
    /// Dokany adds [`VolumeFeatures::READ_ONLY_VOLUME`].
    pub features: VolumeFeatures,
    /// Name of the file system.
    ///
    /// Some programs, such as the elevation of Windows, work only with a known
    /// name. `NTFS` is the usual choice.
    pub fs_name: WideStringRef<'a>,
}
