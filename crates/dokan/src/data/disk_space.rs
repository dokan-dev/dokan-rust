/// The size and the free space of a volume, in bytes.
///
/// [`FileSystemHandler::disk_space`](crate::FileSystemHandler::disk_space)
/// returns it.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct DiskSpace {
    /// Size of the volume.
    pub total: u64,
    /// Free space of the volume.
    pub free: u64,
    /// Free space that the caller can use. A quota can make it smaller than
    /// `free`.
    pub available: u64,
}
