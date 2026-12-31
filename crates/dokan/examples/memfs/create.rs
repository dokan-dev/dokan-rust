//! Open and create requests.

use std::{
    os::windows::io::AsHandle,
    sync::{Arc, atomic::Ordering},
};

use dokan::{
    AccessRights, CreateDisposition, CreateFileRequest, CreateOptions, CreatedFile, EntryKind,
    FileAttributes, NtStatus, OperationResult,
};

use widestring::U16Str;

use crate::{
    entry::{Children, Data, Entry, Handle, Node, SUPPORTED_ATTRIBUTES},
    handler::MemFs,
    name::{EntryName, EntryNameRef},
    path::{self, FullName},
    security::SecurityDescriptor,
};

type Created = OperationResult<CreatedFile<Handle>>;

/// Return whether the request replaces the content of an existing file.
fn replaces(disposition: CreateDisposition) -> bool {
    matches!(
        disposition,
        CreateDisposition::Supersede
            | CreateDisposition::Overwrite
            | CreateDisposition::OverwriteIf
    )
}

/// Return whether the request fails if the object does not exist.
fn needs_existing(disposition: CreateDisposition) -> bool {
    matches!(
        disposition,
        CreateDisposition::Open | CreateDisposition::Overwrite
    )
}

pub(crate) fn create_file(fs: &MemFs, request: &CreateFileRequest<'_>) -> Created {
    let Some((directory, name)) = path::resolve(&fs.root, request.path)? else {
        return open_root(fs, request);
    };
    // The lock covers the search and the insertion.
    let mut children = directory.children()?.write().unwrap();
    if let Some(entry) = children.get(EntryNameRef::new(name.file)) {
        return open_existing(entry, &name, request);
    }
    create_new(fs, &directory, &mut children, &name, request)
}

fn open_root(fs: &MemFs, request: &CreateFileRequest<'_>) -> Created {
    if request.options.contains(CreateOptions::NON_DIRECTORY_FILE) {
        return Err(NtStatus::FILE_IS_A_DIRECTORY);
    }
    match request.disposition {
        CreateDisposition::Open | CreateDisposition::OpenIf => {
            let handle = Handle::new(Arc::clone(&fs.root), None);
            Ok(CreatedFile::existing(handle, EntryKind::Directory))
        }
        CreateDisposition::Create => Err(NtStatus::OBJECT_NAME_COLLISION),
        _ => Err(NtStatus::INVALID_PARAMETER),
    }
}

fn open_existing(
    entry: &Arc<Entry>,
    name: &FullName<'_>,
    request: &CreateFileRequest<'_>,
) -> Created {
    let write = AccessRights::WRITE_DATA | AccessRights::APPEND_DATA;
    if entry.stat.read().unwrap().is_read_only() {
        if request.options.contains(CreateOptions::DELETE_ON_CLOSE) {
            return Err(NtStatus::CANNOT_DELETE);
        }
        let changes = replaces(request.disposition)
            || !entry.is_dir() && request.desired_access.intersects(write);
        if changes {
            // After ACCESS_DENIED for a request with this right, Dokany opens the
            // directory in place of the file.
            return Err(if request.desired_access.contains(AccessRights::DELETE) {
                NtStatus::CANNOT_DELETE
            } else {
                NtStatus::ACCESS_DENIED
            });
        }
    }
    if let Some(stream) = name.stream {
        return open_stream(entry, stream, request);
    }
    match &entry.node {
        Node::File(data) => open_file(entry, data, request),
        Node::Directory(_) => open_directory(entry, request),
    }
}

fn open_file(entry: &Arc<Entry>, data: &Data, request: &CreateFileRequest<'_>) -> Created {
    if request.disposition == CreateDisposition::Create {
        return Err(NtStatus::OBJECT_NAME_COLLISION);
    }
    if request.options.contains(CreateOptions::DIRECTORY_FILE) {
        return Err(NtStatus::NOT_A_DIRECTORY);
    }
    if replaces(request.disposition) {
        let mut stat = entry.stat.write().unwrap();
        // Windows asks for this check, so that a program does not lose the
        // attributes by accident.
        let kept = FileAttributes::HIDDEN | FileAttributes::SYSTEM;
        let lost = stat.attributes & kept & !request.file_attributes;
        if request.disposition != CreateDisposition::Supersede && !lost.is_empty() {
            return Err(NtStatus::ACCESS_DENIED);
        }
        data.write().unwrap().clear();
        stat.attributes = request.file_attributes & SUPPORTED_ATTRIBUTES | FileAttributes::ARCHIVE;
        stat.touch();
    }
    let handle = Handle::new(Arc::clone(entry), None);
    Ok(CreatedFile::existing(handle, EntryKind::File))
}

fn open_directory(entry: &Arc<Entry>, request: &CreateFileRequest<'_>) -> Created {
    if request.disposition == CreateDisposition::Create {
        return Err(NtStatus::OBJECT_NAME_COLLISION);
    }
    if request.options.contains(CreateOptions::NON_DIRECTORY_FILE) {
        return Err(NtStatus::FILE_IS_A_DIRECTORY);
    }
    if replaces(request.disposition) {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    let handle = Handle::new(Arc::clone(entry), None);
    Ok(CreatedFile::existing(handle, EntryKind::Directory))
}

/// Open or create an alternate stream of an existing file or directory.
fn open_stream(entry: &Arc<Entry>, name: &U16Str, request: &CreateFileRequest<'_>) -> Created {
    if request.options.contains(CreateOptions::DIRECTORY_FILE) {
        return Err(NtStatus::NOT_A_DIRECTORY);
    }
    let mut stat = entry.stat.write().unwrap();
    if let Some(stream) = stat.streams.get(EntryNameRef::new(name)).cloned() {
        if request.disposition == CreateDisposition::Create {
            return Err(NtStatus::OBJECT_NAME_COLLISION);
        }
        if replaces(request.disposition) {
            stream.write().unwrap().clear();
            stat.touch();
        }
        drop(stat);
        let handle = Handle::new(Arc::clone(entry), Some(stream));
        return Ok(CreatedFile::existing(handle, EntryKind::File));
    }
    if needs_existing(request.disposition) {
        return Err(NtStatus::OBJECT_NAME_NOT_FOUND);
    }
    if stat.is_read_only() {
        return Err(NtStatus::ACCESS_DENIED);
    }
    let stream = Data::default();
    stat.streams
        .insert(EntryName(name.to_owned()), Arc::clone(&stream));
    stat.touch();
    drop(stat);
    let handle = Handle::new(Arc::clone(entry), Some(stream));
    Ok(CreatedFile::new(handle, EntryKind::File))
}

fn create_new(
    fs: &MemFs,
    directory: &Arc<Entry>,
    children: &mut Children,
    name: &FullName<'_>,
    request: &CreateFileRequest<'_>,
) -> Created {
    if needs_existing(request.disposition) {
        return Err(NtStatus::OBJECT_NAME_NOT_FOUND);
    }
    if name.file.is_empty() {
        return Err(NtStatus::OBJECT_NAME_INVALID);
    }
    let kind = if request.options.contains(CreateOptions::DIRECTORY_FILE) {
        EntryKind::Directory
    } else {
        EntryKind::File
    };
    if kind.is_dir() && (name.stream.is_some() || replaces(request.disposition)) {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    let mut attributes = request.file_attributes;
    if !kind.is_dir() {
        attributes |= FileAttributes::ARCHIVE;
    }
    let deletes = request.options.contains(CreateOptions::DELETE_ON_CLOSE);
    if deletes && attributes.contains(FileAttributes::READ_ONLY) {
        return Err(NtStatus::CANNOT_DELETE);
    }

    let mut parent = directory.stat.write().unwrap();
    // The new descriptor inherits from the directory and depends on the caller.
    let security = SecurityDescriptor::new_inherited(
        &parent.security,
        request.security.security_descriptor(),
        request.info.requester_token()?.as_handle(),
        kind.is_dir(),
    )?;
    let id = fs.next_id.fetch_add(1, Ordering::Relaxed);
    let entry = Entry::new(id, kind, attributes, security, Arc::downgrade(directory));
    let stream = name.stream.map(|stream| {
        let data = Data::default();
        let mut stat = entry.stat.write().unwrap();
        stat.streams
            .insert(EntryName(stream.to_owned()), Arc::clone(&data));
        data
    });
    let entry = Arc::new(entry);
    children.insert(EntryName(name.file.to_owned()), Arc::clone(&entry));
    parent.touch();
    Ok(CreatedFile::new(Handle::new(entry, stream), kind))
}
