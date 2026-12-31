//! Moves of files, directories and alternate streams.

use std::sync::Arc;

use dokan::{NtStatus, OperationResult};
use widestring::{U16CStr, U16Str};

use crate::{
    entry::{Children, Data, Entry, Handle, Node},
    handler::MemFs,
    name::{EntryName, EntryNameRef},
    path::{self, FullName},
};

/// Move the object of `handle` to `new_path`.
///
/// A path that starts with a colon renames a stream of the same file.
pub(crate) fn move_file(
    fs: &MemFs,
    handle: &Handle,
    new_path: &U16CStr,
    replace: bool,
) -> OperationResult<()> {
    if new_path.as_slice().first() == Some(&u16::from(b':')) {
        let name = FullName::parse(U16Str::from_slice(new_path.as_slice()))?;
        return move_stream(handle, name.stream, replace);
    }
    if handle.has_stream() {
        return Err(NtStatus::OBJECT_NAME_INVALID);
    }
    // One move at a time, so that two moves cannot build a loop of directories
    // and cannot take the locks of two directories in a different order.
    let _moves = fs.moves.lock().unwrap();
    let (new_parent, name) =
        path::resolve(&fs.root, new_path)?.ok_or(NtStatus::OBJECT_NAME_INVALID)?;
    if name.stream.is_some() || name.file.is_empty() {
        return Err(NtStatus::OBJECT_NAME_INVALID);
    }
    let old_parent = handle.entry.stat.read().unwrap().parent.upgrade();
    let old_parent = old_parent.ok_or(NtStatus::ACCESS_DENIED)?;
    if is_inside(&handle.entry, &new_parent) {
        return Err(NtStatus::INVALID_PARAMETER);
    }

    if Arc::ptr_eq(&old_parent, &new_parent) {
        let mut children = old_parent.children()?.write().unwrap();
        make_room(&handle.entry, &mut children, name.file, replace)?;
        remove(&handle.entry, &mut children)?;
        children.insert(EntryName(name.file.to_owned()), Arc::clone(&handle.entry));
    } else {
        let mut old_children = old_parent.children()?.write().unwrap();
        let mut new_children = new_parent.children()?.write().unwrap();
        make_room(&handle.entry, &mut new_children, name.file, replace)?;
        remove(&handle.entry, &mut old_children)?;
        new_children.insert(EntryName(name.file.to_owned()), Arc::clone(&handle.entry));
        handle.entry.stat.write().unwrap().parent = Arc::downgrade(&new_parent);
        new_parent.stat.write().unwrap().touch();
    }
    old_parent.stat.write().unwrap().touch();
    handle.update_accessed();
    Ok(())
}

/// Return whether `directory` is `entry` or below it.
fn is_inside(entry: &Arc<Entry>, directory: &Arc<Entry>) -> bool {
    let mut current = Some(Arc::clone(directory));
    while let Some(directory) = current {
        if Arc::ptr_eq(entry, &directory) {
            return true;
        }
        current = directory.stat.read().unwrap().parent.upgrade();
    }
    false
}

/// Remove an object at the new name if the caller replaces it.
fn make_room(
    entry: &Arc<Entry>,
    children: &mut Children,
    name: &U16Str,
    replace: bool,
) -> OperationResult<()> {
    let name = EntryNameRef::new(name);
    let Some(existing) = children.get(name) else {
        return Ok(());
    };
    if Arc::ptr_eq(existing, entry) {
        // The move only changes the case of the name.
        return Ok(());
    }
    if !replace {
        return Err(NtStatus::OBJECT_NAME_COLLISION);
    }
    let is_read_only = existing.stat.read().unwrap().is_read_only();
    if entry.is_dir() || existing.is_dir() || existing.is_open() || is_read_only {
        return Err(NtStatus::ACCESS_DENIED);
    }
    children.remove(name);
    Ok(())
}

/// Remove an entry from its directory.
///
/// The search compares the entry and not its name, because the path of an open
/// file does not change with a move.
pub(crate) fn remove(entry: &Arc<Entry>, children: &mut Children) -> OperationResult<()> {
    let name = children
        .iter()
        .find_map(|(name, child)| Arc::ptr_eq(child, entry).then(|| name.clone()));
    let name = name.ok_or(NtStatus::OBJECT_NAME_NOT_FOUND)?;
    children.remove(&name);
    Ok(())
}

/// Rename the open stream. `None` stands for the normal content of the file.
fn move_stream(handle: &Handle, name: Option<&U16Str>, replace: bool) -> OperationResult<()> {
    let Node::File(content) = &handle.entry.node else {
        return Err(NtStatus::OBJECT_NAME_INVALID);
    };
    let mut open = handle.stream.write().unwrap();
    let mut stat = handle.entry.stat.write().unwrap();
    let source = open.clone();
    let target = match name {
        Some(name) => stat.streams.get(EntryNameRef::new(name)).cloned(),
        None => Some(Arc::clone(content)),
    };
    let source_data = source.as_ref().unwrap_or(content);
    if let Some(target) = &target {
        if !Arc::ptr_eq(target, source_data) {
            if !replace {
                return Err(NtStatus::OBJECT_NAME_COLLISION);
            }
            // The tree holds one reference, and `target` is the second one.
            if Arc::strong_count(target) > 2 {
                return Err(NtStatus::ACCESS_DENIED);
            }
        }
    }

    let old_name = source.as_ref().and_then(|source| {
        let mut streams = stat.streams.iter();
        streams.find_map(|(name, data)| Arc::ptr_eq(data, source).then(|| name.clone()))
    });
    match (old_name, name) {
        (Some(old_name), Some(name)) => {
            let data = stat
                .streams
                .remove(&old_name)
                .ok_or(NtStatus::INTERNAL_ERROR)?;
            stat.streams.insert(EntryName(name.to_owned()), data);
        }
        (Some(old_name), None) => {
            let data = stat
                .streams
                .remove(&old_name)
                .ok_or(NtStatus::INTERNAL_ERROR)?;
            *content.write().unwrap() = std::mem::take(&mut *data.write().unwrap());
            *open = None;
        }
        (None, Some(name)) => {
            let data = Data::default();
            *data.write().unwrap() = std::mem::take(&mut *content.write().unwrap());
            stat.streams
                .insert(EntryName(name.to_owned()), Arc::clone(&data));
            *open = Some(data);
        }
        (None, None) => {}
    }
    stat.touch();
    Ok(())
}
