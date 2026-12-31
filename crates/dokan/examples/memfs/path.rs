//! Paths, and the names of alternate streams in them.

use std::sync::Arc;

use dokan::{NtStatus, OperationResult};
use widestring::{U16CStr, U16Str, u16str};

use crate::{entry::Entry, name::EntryNameRef};

/// The largest number of units in a name. NTFS has the same limit.
pub(crate) const MAX_COMPONENT_LENGTH: u32 = 255;

const BACKSLASH: u16 = b'\\' as u16;
const COLON: u16 = b':' as u16;

/// The last part of a path: `name`, `name:stream` or `name:stream:$DATA`.
#[derive(Debug)]
pub(crate) struct FullName<'a> {
    pub(crate) file: &'a U16Str,
    /// The alternate stream. `None` stands for the normal content of a file,
    /// also in the form `name::$DATA`, or for the entries of a directory.
    pub(crate) stream: Option<&'a U16Str>,
}

impl<'a> FullName<'a> {
    pub(crate) fn parse(name: &'a U16Str) -> OperationResult<Self> {
        let mut parts = name.as_slice().split(|unit| *unit == COLON);
        let mut part = || parts.next().map(U16Str::from_slice);
        let file = part().unwrap_or_default();
        let (stream, kind) = (part(), part());
        if part().is_some() || file.len() > MAX_COMPONENT_LENGTH as usize {
            return Err(NtStatus::OBJECT_NAME_INVALID);
        }
        let Some(stream) = stream else {
            return Ok(Self { file, stream: None });
        };

        let is = |text: &U16Str, expected| EntryNameRef::new(text) == EntryNameRef::new(expected);
        let kind = kind.unwrap_or(u16str!("$DATA"));
        if is(kind, u16str!("$DATA")) {
            let stream = Some(stream).filter(|stream| !stream.is_empty());
            Ok(Self { file, stream })
        } else if is(kind, u16str!("$INDEX_ALLOCATION"))
            && (stream.is_empty() || is(stream, u16str!("$I30")))
        {
            // This names the entries of a directory.
            Ok(Self { file, stream: None })
        } else {
            Err(NtStatus::OBJECT_NAME_INVALID)
        }
    }
}

/// Find the directory of a path, and return it with the last part.
///
/// The result is `None` for the root.
pub(crate) fn resolve<'a>(
    root: &Arc<Entry>,
    path: &'a U16CStr,
) -> OperationResult<Option<(Arc<Entry>, FullName<'a>)>> {
    let mut parts = path
        .as_slice()
        .split(|unit| *unit == BACKSLASH)
        .filter(|part| !part.is_empty())
        .map(U16Str::from_slice);
    let Some(name) = parts.next_back() else {
        return Ok(None);
    };
    let mut directory = Arc::clone(root);
    for part in parts {
        let children = directory
            .children()
            .map_err(|_| NtStatus::OBJECT_PATH_NOT_FOUND)?;
        let child = children
            .read()
            .unwrap()
            .get(EntryNameRef::new(part))
            .cloned();
        directory = child.ok_or(NtStatus::OBJECT_PATH_NOT_FOUND)?;
    }
    if !directory.is_dir() {
        return Err(NtStatus::OBJECT_PATH_NOT_FOUND);
    }
    Ok(Some((directory, FullName::parse(name)?)))
}
