//! The callbacks of the file system.

use std::{
    io,
    sync::{Arc, Mutex, Weak, atomic::AtomicU64},
    time::SystemTime,
};

use dokan::{
    CreateFileRequest, CreatedFile, DirectoryFiller, DiskSpace, EntryKind, FileAttributes,
    FileInfo, FileSystemHandler, FileTimeOperation, FindData, FindStreamData, NtStatus, OpenFile,
    OperationInfo, OperationResult, SecurityInformation, StreamFiller, VolumeFeatures, VolumeInfo,
    WritePosition,
};
use widestring::{U16CStr, U16String, u16str};

use crate::{
    create,
    entry::{Entry, Handle, Node, SUPPORTED_ATTRIBUTES},
    path::MAX_COMPONENT_LENGTH,
    rename,
    security::SecurityDescriptor,
};

type File<'a> = OpenFile<'a, Handle>;

#[derive(Debug)]
pub(crate) struct MemFs {
    pub(crate) root: Arc<Entry>,
    pub(crate) next_id: AtomicU64,
    /// Orders the moves.
    pub(crate) moves: Mutex<()>,
}

impl MemFs {
    pub(crate) fn new() -> io::Result<Self> {
        Ok(Self {
            root: Arc::new(Entry::new(
                0,
                EntryKind::Directory,
                FileAttributes::empty(),
                SecurityDescriptor::new_default()?,
                Weak::new(),
            )),
            next_id: AtomicU64::new(1),
            moves: Mutex::new(()),
        })
    }
}

/// Remove the object of a handle from the tree.
///
/// The content stays until the last handle releases it.
fn remove(handle: &Handle) -> OperationResult<()> {
    if let Some(stream) = &*handle.stream.read().unwrap() {
        let mut stat = handle.entry.stat.write().unwrap();
        stat.streams.retain(|_, data| !Arc::ptr_eq(data, stream));
        return Ok(());
    }
    let parent = handle.entry.stat.read().unwrap().parent.upgrade();
    let parent = parent.ok_or(NtStatus::ACCESS_DENIED)?;
    let mut siblings = parent.children()?.write().unwrap();
    if let Node::Directory(children) = &handle.entry.node {
        // Another program can create a file after the check of
        // `set_delete_pending`. Keep the directory then.
        if !children.read().unwrap().is_empty() {
            return Err(NtStatus::DIRECTORY_NOT_EMPTY);
        }
    }
    rename::remove(&handle.entry, &mut siblings)?;
    parent.stat.write().unwrap().touch();
    Ok(())
}

/// Convert a size of Windows to that of a vector.
fn vec_size(size: u64) -> OperationResult<usize> {
    usize::try_from(size).map_err(|_| NtStatus::DISK_FULL)
}

/// Resize the content. A size that the memory does not hold is an error.
fn resize(data: &mut Vec<u8>, size: usize) -> OperationResult<()> {
    data.try_reserve(size.saturating_sub(data.len()))
        .map_err(|_| NtStatus::DISK_FULL)?;
    data.resize(size, 0);
    Ok(())
}

impl FileSystemHandler for MemFs {
    type Context = Handle;

    fn create_file(&self, request: &CreateFileRequest<'_>) -> OperationResult<CreatedFile<Handle>> {
        create::create_file(self, request)
    }

    fn cleanup(&self, file: &File<'_>) {
        // `set_delete_pending` only checked the removal. It happens here, when
        // the last handle closes.
        if file.info().delete_pending() {
            if let Err(status) = remove(file.context()) {
                eprintln!("cannot remove {}: {status}", file.path().display());
            }
        }
    }

    fn read_file(&self, file: &File<'_>, offset: u64, buffer: &mut [u8]) -> OperationResult<usize> {
        let data = file.context().data()?;
        let data = data.read().unwrap();
        let start = usize::try_from(offset)
            .unwrap_or(usize::MAX)
            .min(data.len());
        let len = buffer.len().min(data.len() - start);
        buffer[..len].copy_from_slice(&data[start..start + len]);
        Ok(len)
    }

    fn write_file(
        &self,
        file: &File<'_>,
        position: WritePosition,
        bytes: &[u8],
    ) -> OperationResult<usize> {
        let data = file.context().data()?;
        let mut data = data.write().unwrap();
        let start = match position {
            WritePosition::At(offset) => vec_size(offset)?,
            WritePosition::End => data.len(),
        };
        let mut bytes = bytes;
        if file.info().is_paging_io() {
            // The memory manager writes whole pages. It must not extend the
            // file.
            bytes = &bytes[..bytes.len().min(data.len().saturating_sub(start))];
            if bytes.is_empty() {
                return Ok(0);
            }
        }
        let end = start.checked_add(bytes.len()).ok_or(NtStatus::DISK_FULL)?;
        if end > data.len() {
            resize(&mut data, end)?;
        }
        data[start..end].copy_from_slice(bytes);
        drop(data);
        file.context().update_written();
        Ok(bytes.len())
    }

    fn flush_file_buffers(&self, _file: &File<'_>) -> OperationResult<()> {
        Ok(())
    }

    fn file_information(&self, file: &File<'_>) -> OperationResult<FileInfo> {
        let handle = file.context();
        let stream = handle.stream.read().unwrap().clone();
        let stat = handle.entry.stat.read().unwrap();
        let (attributes, file_size) = match stream {
            // A stream of a directory is a file.
            Some(stream) if stat.attributes.is_empty() => {
                (FileAttributes::NORMAL, stream.read().unwrap().len() as u64)
            }
            Some(stream) => (stat.attributes, stream.read().unwrap().len() as u64),
            None => (handle.entry.attributes(&stat), handle.entry.size()),
        };
        Ok(FileInfo {
            attributes,
            creation_time: stat.created,
            last_access_time: stat.accessed,
            last_write_time: stat.written,
            file_size,
            number_of_links: 1,
            file_index: handle.entry.id,
        })
    }

    fn find_files(
        &self,
        directory: &File<'_>,
        filler: &mut DirectoryFiller<'_>,
    ) -> OperationResult<()> {
        let children = directory.context().entry.children()?.read().unwrap();
        for (name, child) in children.iter() {
            let stat = child.stat.read().unwrap();
            let status = filler.push(&FindData {
                attributes: child.attributes(&stat),
                creation_time: stat.created,
                last_access_time: stat.accessed,
                last_write_time: stat.written,
                file_size: child.size(),
                file_name: (&name.0).into(),
            })?;
            if status.is_full() {
                break;
            }
        }
        Ok(())
    }

    fn set_file_attributes(
        &self,
        file: &File<'_>,
        attributes: FileAttributes,
    ) -> OperationResult<()> {
        // Empty attributes mean no change. `NORMAL` removes all of them.
        if !attributes.is_empty() {
            let mut stat = file.context().entry.stat.write().unwrap();
            stat.attributes = attributes & SUPPORTED_ATTRIBUTES;
        }
        Ok(())
    }

    fn set_file_time(
        &self,
        file: &File<'_>,
        creation_time: FileTimeOperation,
        last_access_time: FileTimeOperation,
        last_write_time: FileTimeOperation,
    ) -> OperationResult<()> {
        let handle = file.context();
        let mut automatic = handle.automatic.lock().unwrap();
        let mut stat = handle.entry.stat.write().unwrap();
        // No operation changes the time of the creation by itself.
        Handle::change_time(creation_time, &mut stat.created, &mut false);
        Handle::change_time(
            last_access_time,
            &mut stat.accessed,
            &mut automatic.accessed,
        );
        Handle::change_time(last_write_time, &mut stat.written, &mut automatic.written);
        Ok(())
    }

    fn set_delete_pending(&self, file: &File<'_>, delete: bool) -> OperationResult<()> {
        // The driver keeps the request. `cleanup` removes the object.
        if !delete {
            return Ok(());
        }
        let handle = file.context();
        let stat = handle.entry.stat.read().unwrap();
        if stat.is_read_only() {
            return Err(NtStatus::CANNOT_DELETE);
        }
        if handle.has_stream() {
            return Ok(());
        }
        if stat.parent.upgrade().is_none() {
            return Err(NtStatus::ACCESS_DENIED);
        }
        drop(stat);
        match &handle.entry.node {
            Node::Directory(children) if !children.read().unwrap().is_empty() => {
                Err(NtStatus::DIRECTORY_NOT_EMPTY)
            }
            _ => Ok(()),
        }
    }

    fn move_file(
        &self,
        file: &File<'_>,
        new_path: &U16CStr,
        replace_if_existing: bool,
    ) -> OperationResult<()> {
        rename::move_file(self, file.context(), new_path, replace_if_existing)
    }

    fn set_end_of_file(&self, file: &File<'_>, size: u64) -> OperationResult<()> {
        let data = file.context().data()?;
        resize(&mut data.write().unwrap(), vec_size(size)?)?;
        file.context().update_written();
        Ok(())
    }

    fn set_allocation_size(&self, file: &File<'_>, size: u64) -> OperationResult<()> {
        let size = vec_size(size)?;
        let data = file.context().data()?;
        let mut data = data.write().unwrap();
        if size < data.len() {
            data.truncate(size);
            data.shrink_to_fit();
            drop(data);
            file.context().update_written();
            Ok(())
        } else {
            let additional = size - data.len();
            data.try_reserve_exact(additional)
                .map_err(|_| NtStatus::DISK_FULL)
        }
    }

    fn disk_space(&self, _info: &OperationInfo<'_>) -> OperationResult<DiskSpace> {
        Ok(DiskSpace {
            total: 1024 * 1024 * 1024,
            free: 512 * 1024 * 1024,
            available: 512 * 1024 * 1024,
        })
    }

    fn volume_information(&self, _info: &OperationInfo<'_>) -> OperationResult<VolumeInfo<'_>> {
        Ok(VolumeInfo {
            name: "dokan-rust memfs".into(),
            serial_number: 0,
            max_component_length: MAX_COMPONENT_LENGTH,
            features: VolumeFeatures::CASE_PRESERVED_NAMES
                | VolumeFeatures::UNICODE_ON_DISK
                | VolumeFeatures::PERSISTENT_ACLS
                | VolumeFeatures::NAMED_STREAMS,
            // Some programs, such as the elevation of Windows, need a known
            // name.
            fs_name: "NTFS".into(),
        })
    }

    fn file_security(
        &self,
        file: &File<'_>,
        parts: SecurityInformation,
        buffer: &mut [u8],
    ) -> OperationResult<usize> {
        let stat = file.context().entry.stat.read().unwrap();
        stat.security.get(parts, buffer)
    }

    fn set_file_security(
        &self,
        file: &File<'_>,
        parts: SecurityInformation,
        descriptor: &[u8],
    ) -> OperationResult<()> {
        let mut stat = file.context().entry.stat.write().unwrap();
        stat.security.set(parts, descriptor)?;
        stat.accessed = SystemTime::now();
        Ok(())
    }

    fn find_streams(&self, file: &File<'_>, filler: &mut StreamFiller<'_>) -> OperationResult<()> {
        let entry = &file.context().entry;
        if !entry.is_dir() {
            let status = filler.push(&FindStreamData {
                size: entry.size(),
                name: "::$DATA".into(),
            })?;
            if status.is_full() {
                return Ok(());
            }
        }
        for (name, data) in &entry.stat.read().unwrap().streams {
            let mut full_name = U16String::from_str(":");
            full_name.push(&name.0);
            full_name.push(u16str!(":$DATA"));
            let status = filler.push(&FindStreamData {
                size: data.read().unwrap().len() as u64,
                name: (&full_name).into(),
            })?;
            if status.is_full() {
                break;
            }
        }
        Ok(())
    }
}
