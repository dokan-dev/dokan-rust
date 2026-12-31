//! Paths, and the names of alternate streams in them.

use std::{borrow::Borrow, sync::Arc};

use dokan::{
    OperationResult,
    status::{STATUS_ACCESS_DENIED, STATUS_OBJECT_NAME_INVALID, STATUS_OBJECT_PATH_NOT_FOUND},
};
use widestring::{U16CStr, U16Str, U16String};

use crate::{
    entry::{DirEntry, Entry},
    name::{EntryName, EntryNameRef},
};

// Use the same value as NTFS.
pub(crate) const MAX_COMPONENT_LENGTH: u32 = 255;

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) enum StreamType {
    Data,
    IndexAllocation,
    Bitmap,
}

#[derive(Debug)]
pub(crate) struct StreamInfo<'a> {
    pub(crate) name: &'a U16Str,
    pub(crate) type_: StreamType,
}

impl StreamInfo<'_> {
    pub(crate) fn check_default(&self, is_dir: bool) -> OperationResult<bool> {
        if is_dir {
            if self.name.is_empty()
                || EntryNameRef::new(self.name) == EntryName(U16String::from_str("$I30")).borrow()
            {
                if self.type_ == StreamType::IndexAllocation {
                    Ok(true)
                } else {
                    Err(STATUS_OBJECT_NAME_INVALID)
                }
            } else if self.type_ == StreamType::Data {
                Ok(false)
            } else {
                Err(STATUS_OBJECT_NAME_INVALID)
            }
        } else if self.type_ == StreamType::Data {
            Ok(self.name.is_empty())
        } else {
            Err(STATUS_OBJECT_NAME_INVALID)
        }
    }
}

#[derive(Debug)]
pub(crate) struct FullName<'a> {
    pub(crate) file_name: &'a U16Str,
    pub(crate) stream_info: Option<StreamInfo<'a>>,
}

impl<'a> FullName<'a> {
    pub(crate) fn new(name: &'a U16Str) -> OperationResult<Self> {
        let name_slice = name.as_slice();
        if let Some(offset1) = name_slice.iter().position(|x| *x == ':' as u16) {
            let file_name = U16Str::from_slice(&name_slice[..offset1]);
            let stream_info = &name_slice[offset1 + 1..];
            if let Some(offset2) = stream_info.iter().position(|x| *x == ':' as u16) {
                let stream_type_str =
                    EntryNameRef::new(U16Str::from_slice(&stream_info[offset2 + 1..]));
                let stream_type = if stream_type_str
                    == EntryName(U16String::from_str("$DATA")).borrow()
                {
                    StreamType::Data
                } else if stream_type_str
                    == EntryName(U16String::from_str("$INDEX_ALLOCATION")).borrow()
                {
                    StreamType::IndexAllocation
                } else if stream_type_str == EntryName(U16String::from_str("$BITMAP")).borrow() {
                    StreamType::Bitmap
                } else {
                    return Err(STATUS_OBJECT_NAME_INVALID);
                };
                Ok(Self {
                    file_name,
                    stream_info: Some(StreamInfo {
                        name: U16Str::from_slice(&stream_info[..offset2]),
                        type_: stream_type,
                    }),
                })
            } else {
                Ok(Self {
                    file_name,
                    stream_info: Some(StreamInfo {
                        name: U16Str::from_slice(stream_info),
                        type_: StreamType::Data,
                    }),
                })
            }
        } else {
            Ok(Self {
                file_name: name,
                stream_info: None,
            })
        }
    }
}

fn find_dir_entry(cur_entry: &Arc<DirEntry>, path: &[&U16Str]) -> OperationResult<Arc<DirEntry>> {
    if let Some(name) = path.first() {
        if name.len() > MAX_COMPONENT_LENGTH as usize {
            return Err(STATUS_OBJECT_NAME_INVALID);
        }
        match cur_entry
            .children
            .read()
            .unwrap()
            .get(EntryNameRef::new(name))
        {
            Some(Entry::Directory(dir)) => find_dir_entry(dir, &path[1..]),
            _ => Err(STATUS_OBJECT_PATH_NOT_FOUND),
        }
    } else {
        Ok(Arc::clone(cur_entry))
    }
}

pub(crate) fn split_path<'a>(
    root: &Arc<DirEntry>,
    path: &'a U16CStr,
) -> OperationResult<Option<(FullName<'a>, Arc<DirEntry>)>> {
    let path = path
        .as_slice()
        .split(|x| *x == '\\' as u16)
        .filter(|s| !s.is_empty())
        .map(U16Str::from_slice)
        .collect::<Vec<_>>();
    if path.is_empty() {
        Ok(None)
    } else {
        let name = *path.iter().last().unwrap();
        if name.len() > MAX_COMPONENT_LENGTH as usize {
            return Err(STATUS_OBJECT_NAME_INVALID);
        }
        Ok(Some((
            FullName::new(name).map_err(|_| STATUS_ACCESS_DENIED)?,
            find_dir_entry(root, &path[..path.len() - 1])?,
        )))
    }
}
