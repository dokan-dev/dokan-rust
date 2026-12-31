//! In-memory Dokany filesystem demonstrating the high-level `dokan` API.

mod path;
mod security;

use std::{
    borrow::Borrow,
    collections::HashMap,
    hash::{Hash, Hasher},
    os::windows::io::AsRawHandle,
    sync::{
        Arc, Mutex, RwLock, Weak,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::SystemTime,
};

use clap::{Arg, ArgAction, Command};
use dokan::{
    CreateFileInfo, DirectoryFiller, DiskSpaceInfo, FileInfo, FileSystemHandler, FileSystemMounter,
    FileTimeOperation, FillDataError, FillDataStatus, FindData, FindStreamData, MountFlags,
    MountOptions, OperationInfo, OperationResult, SecurityInformation, StreamFiller, VolumeInfo,
    init, shutdown,
    status::{
        STATUS_ACCESS_DENIED, STATUS_CANNOT_DELETE, STATUS_DELETE_PENDING,
        STATUS_DIRECTORY_NOT_EMPTY, STATUS_FILE_IS_A_DIRECTORY, STATUS_INVALID_DEVICE_REQUEST,
        STATUS_INVALID_PARAMETER, STATUS_NOT_A_DIRECTORY, STATUS_OBJECT_NAME_COLLISION,
        STATUS_OBJECT_NAME_INVALID, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_SHARING_VIOLATION,
    },
    unmount,
};
use dokan_sys::win32::{
    FILE_CREATE, FILE_DELETE_ON_CLOSE, FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE, FILE_OPEN,
    FILE_OPEN_IF, FILE_OVERWRITE, FILE_OVERWRITE_IF, FILE_SUPERSEDE,
};
use widestring::{U16CStr, U16CString, U16Str, U16String};
use winapi::{shared::ntdef, um::winnt};

use crate::{path::FullName, security::SecurityDescriptor};

#[derive(Debug)]
struct AltStream {
    handle_count: u32,
    delete_pending: bool,
    data: Vec<u8>,
}

impl AltStream {
    fn new() -> Self {
        Self {
            handle_count: 0,
            delete_pending: false,
            data: Vec::new(),
        }
    }
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
struct Attributes {
    value: u32,
}

impl Attributes {
    fn new(attrs: u32) -> Self {
        const SUPPORTED_ATTRS: u32 = winnt::FILE_ATTRIBUTE_ARCHIVE
            | winnt::FILE_ATTRIBUTE_HIDDEN
            | winnt::FILE_ATTRIBUTE_NOT_CONTENT_INDEXED
            | winnt::FILE_ATTRIBUTE_OFFLINE
            | winnt::FILE_ATTRIBUTE_READONLY
            | winnt::FILE_ATTRIBUTE_SYSTEM
            | winnt::FILE_ATTRIBUTE_TEMPORARY;
        Self {
            value: attrs & SUPPORTED_ATTRS,
        }
    }

    fn get_output_attrs(self, is_dir: bool) -> u32 {
        let mut attrs = self.value;
        if is_dir {
            attrs |= winnt::FILE_ATTRIBUTE_DIRECTORY;
        }
        if attrs == 0 {
            attrs = winnt::FILE_ATTRIBUTE_NORMAL;
        }
        attrs
    }
}

#[derive(Debug)]
struct Stat {
    id: u64,
    attrs: Attributes,
    ctime: SystemTime,
    mtime: SystemTime,
    atime: SystemTime,
    sec_desc: SecurityDescriptor,
    handle_count: u32,
    delete_pending: bool,
    parent: Weak<DirEntry>,
    alt_streams: HashMap<EntryName, Arc<RwLock<AltStream>>>,
}

impl Stat {
    fn new(id: u64, attrs: u32, sec_desc: SecurityDescriptor, parent: Weak<DirEntry>) -> Self {
        let now = SystemTime::now();
        Self {
            id,
            attrs: Attributes::new(attrs),
            ctime: now,
            mtime: now,
            atime: now,
            sec_desc,
            handle_count: 0,
            delete_pending: false,
            parent,
            alt_streams: HashMap::new(),
        }
    }

    fn update_atime(&mut self, atime: SystemTime) {
        self.atime = atime;
    }

    fn update_mtime(&mut self, mtime: SystemTime) {
        self.update_atime(mtime);
        self.mtime = mtime;
    }
}

#[derive(Debug, Eq)]
struct EntryNameRef(U16Str);

fn u16_tolower(c: u16) -> u16 {
    if c >= 'A' as u16 && c <= 'Z' as u16 {
        c + 'a' as u16 - 'A' as u16
    } else {
        c
    }
}

impl Hash for EntryNameRef {
    fn hash<H: Hasher>(&self, state: &mut H) {
        for c in self.0.as_slice() {
            state.write_u16(u16_tolower(*c));
        }
    }
}

impl PartialEq for EntryNameRef {
    fn eq(&self, other: &Self) -> bool {
        if self.0.len() == other.0.len() {
            self.0
                .as_slice()
                .iter()
                .zip(other.0.as_slice())
                .all(|(c1, c2)| u16_tolower(*c1) == u16_tolower(*c2))
        } else {
            false
        }
    }
}

impl EntryNameRef {
    fn new(s: &U16Str) -> &Self {
        unsafe { &*(std::ptr::from_ref(s) as *const Self) }
    }
}

#[derive(Debug, Clone)]
struct EntryName(U16String);

impl Borrow<EntryNameRef> for EntryName {
    fn borrow(&self) -> &EntryNameRef {
        EntryNameRef::new(&self.0)
    }
}

impl Hash for EntryName {
    fn hash<H: Hasher>(&self, state: &mut H) {
        Borrow::<EntryNameRef>::borrow(self).hash(state);
    }
}

impl PartialEq for EntryName {
    fn eq(&self, other: &Self) -> bool {
        Borrow::<EntryNameRef>::borrow(self).eq(other.borrow())
    }
}

impl Eq for EntryName {}

#[derive(Debug)]
struct FileEntry {
    stat: RwLock<Stat>,
    data: RwLock<Vec<u8>>,
}

impl FileEntry {
    fn new(stat: Stat) -> Self {
        Self {
            stat: RwLock::new(stat),
            data: RwLock::new(Vec::new()),
        }
    }
}

// The compiler incorrectly believes that its usage in a public function of the private path module is public.
#[derive(Debug)]
/// One directory entry in the example's in-memory filesystem tree.
pub struct DirEntry {
    stat: RwLock<Stat>,
    children: RwLock<HashMap<EntryName, Entry>>,
}

impl DirEntry {
    fn new(stat: Stat) -> Self {
        Self {
            stat: RwLock::new(stat),
            children: RwLock::new(HashMap::new()),
        }
    }
}

#[derive(Debug)]
enum Entry {
    File(Arc<FileEntry>),
    Directory(Arc<DirEntry>),
}

impl Entry {
    fn stat(&self) -> &RwLock<Stat> {
        match self {
            Entry::File(file) => &file.stat,
            Entry::Directory(dir) => &dir.stat,
        }
    }

    fn is_dir(&self) -> bool {
        match self {
            Entry::File(_) => false,
            Entry::Directory(_) => true,
        }
    }
}

impl PartialEq for Entry {
    fn eq(&self, other: &Self) -> bool {
        match self {
            Entry::File(file) => {
                if let Entry::File(other_file) = other {
                    Arc::ptr_eq(file, other_file)
                } else {
                    false
                }
            }
            Entry::Directory(dir) => {
                if let Entry::Directory(other_dir) = other {
                    Arc::ptr_eq(dir, other_dir)
                } else {
                    false
                }
            }
        }
    }
}

impl Eq for Entry {}

impl Clone for Entry {
    fn clone(&self) -> Self {
        match self {
            Entry::File(file) => Entry::File(Arc::clone(file)),
            Entry::Directory(dir) => Entry::Directory(Arc::clone(dir)),
        }
    }
}

#[derive(Debug)]
struct EntryHandle {
    entry: Entry,
    alt_stream: RwLock<Option<Arc<RwLock<AltStream>>>>,
    delete_pending: bool,
    mtime_delayed: Mutex<Option<SystemTime>>,
    atime_delayed: Mutex<Option<SystemTime>>,
    ctime_enabled: AtomicBool,
    mtime_enabled: AtomicBool,
    atime_enabled: AtomicBool,
}

impl EntryHandle {
    fn new(entry: Entry, alt_stream: Option<Arc<RwLock<AltStream>>>, delete_pending: bool) -> Self {
        entry.stat().write().unwrap().handle_count += 1;
        if let Some(s) = &alt_stream {
            s.write().unwrap().handle_count += 1;
        }
        Self {
            entry,
            alt_stream: RwLock::new(alt_stream),
            delete_pending,
            mtime_delayed: Mutex::new(None),
            atime_delayed: Mutex::new(None),
            ctime_enabled: AtomicBool::new(true),
            mtime_enabled: AtomicBool::new(true),
            atime_enabled: AtomicBool::new(true),
        }
    }

    fn is_dir(&self) -> bool {
        if self.alt_stream.read().unwrap().is_some() {
            false
        } else {
            self.entry.is_dir()
        }
    }

    fn update_atime(&self, stat: &mut Stat, atime: SystemTime) {
        if self.atime_enabled.load(Ordering::Relaxed) {
            stat.atime = atime;
        }
    }

    fn update_mtime(&self, stat: &mut Stat, mtime: SystemTime) {
        self.update_atime(stat, mtime);
        if self.mtime_enabled.load(Ordering::Relaxed) {
            stat.mtime = mtime;
        }
    }
}

impl Drop for EntryHandle {
    fn drop(&mut self) {
        // The read lock on stat will be released before locking parent. This avoids possible deadlocks with
        // create_file.
        let parent = self.entry.stat().read().unwrap().parent.upgrade();
        // Lock parent before checking. This avoids racing with create_file.
        let parent_children = parent.as_ref().map(|p| p.children.write().unwrap());
        let mut stat = self.entry.stat().write().unwrap();
        if self.delete_pending && self.alt_stream.read().unwrap().is_none() {
            stat.delete_pending = true;
        }
        stat.handle_count -= 1;
        if stat.delete_pending && stat.handle_count == 0 {
            // The result of upgrade() can be safely unwrapped here because the root directory is the only case when the
            // reference can be null, which has been handled in delete_directory.
            parent
                .as_ref()
                .unwrap()
                .stat
                .write()
                .unwrap()
                .update_mtime(SystemTime::now());
            let mut parent_children = parent_children.unwrap();
            let key = parent_children
                .iter()
                .find_map(|(k, v)| if &self.entry == v { Some(k) } else { None })
                .unwrap()
                .clone();
            parent_children
                .remove(Borrow::<EntryNameRef>::borrow(&key))
                .unwrap();
        }
        let alt_stream = self.alt_stream.read().unwrap();
        if let Some(stream) = alt_stream.as_ref() {
            stat.mtime = SystemTime::now();
            let mut stream_locked = stream.write().unwrap();
            if self.delete_pending {
                stream_locked.delete_pending = true;
            }
            stream_locked.handle_count -= 1;
            if stream_locked.delete_pending && stream_locked.handle_count == 0 {
                let key = stat
                    .alt_streams
                    .iter()
                    .find_map(|(k, v)| {
                        if Arc::ptr_eq(stream, v) {
                            Some(k)
                        } else {
                            None
                        }
                    })
                    .unwrap()
                    .clone();
                stat.alt_streams
                    .remove(Borrow::<EntryNameRef>::borrow(&key))
                    .unwrap();
                self.update_atime(&mut stat, SystemTime::now());
            }
        }
    }
}

#[derive(Debug)]
struct MemFsHandler {
    id_counter: AtomicU64,
    root: Arc<DirEntry>,
}

impl MemFsHandler {
    fn new() -> Self {
        Self {
            id_counter: AtomicU64::new(1),
            root: Arc::new(DirEntry::new(Stat::new(
                0,
                0,
                SecurityDescriptor::new_default().unwrap(),
                Weak::new(),
            ))),
        }
    }

    fn next_id(&self) -> u64 {
        self.id_counter.fetch_add(1, Ordering::Relaxed)
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "creation requires the native security and parent context as one transaction"
    )]
    fn create_new(
        &self,
        name: &FullName,
        attrs: u32,
        delete_pending: bool,
        creator_desc: winnt::PSECURITY_DESCRIPTOR,
        token: ntdef::HANDLE,
        parent: &Arc<DirEntry>,
        children: &mut HashMap<EntryName, Entry>,
        is_dir: bool,
    ) -> OperationResult<CreateFileInfo<EntryHandle>> {
        if attrs & winnt::FILE_ATTRIBUTE_READONLY > 0 && delete_pending {
            return Err(STATUS_CANNOT_DELETE);
        }
        let mut stat = Stat::new(
            self.next_id(),
            attrs,
            SecurityDescriptor::new_inherited(
                &parent.stat.read().unwrap().sec_desc,
                creator_desc,
                token,
                is_dir,
            )?,
            Arc::downgrade(parent),
        );
        let stream = if let Some(stream_info) = &name.stream_info {
            if stream_info.check_default(is_dir)? {
                None
            } else {
                let stream = Arc::new(RwLock::new(AltStream::new()));
                assert!(
                    stat.alt_streams
                        .insert(EntryName(stream_info.name.to_owned()), Arc::clone(&stream))
                        .is_none()
                );
                Some(stream)
            }
        } else {
            None
        };
        let entry = if is_dir {
            Entry::Directory(Arc::new(DirEntry::new(stat)))
        } else {
            Entry::File(Arc::new(FileEntry::new(stat)))
        };
        assert!(
            children
                .insert(EntryName(name.file_name.to_owned()), entry.clone())
                .is_none()
        );
        parent.stat.write().unwrap().update_mtime(SystemTime::now());
        let is_dir = is_dir && stream.is_none();
        Ok(CreateFileInfo {
            context: EntryHandle::new(entry, stream, delete_pending),
            is_dir,
            new_file_created: true,
        })
    }
}

fn ignore_invalid_name(err: FillDataError) -> FillDataStatus {
    match err {
        // Names passed to create_file should already have been checked by Windows. Do not make the
        // whole directory unreadable if one entry cannot be represented in Dokany's fixed buffer.
        FillDataError::NameTooLong | FillDataError::EmbeddedNull => FillDataStatus::Continue,
    }
}

impl FileSystemHandler for MemFsHandler {
    type Context = EntryHandle;

    #[allow(
        clippy::too_many_lines,
        reason = "the example keeps create-disposition behavior together for readability"
    )]
    fn create_file(
        &self,
        request: &dokan::CreateFileRequest<'_, Self>,
    ) -> OperationResult<CreateFileInfo<Self::Context>> {
        let file_name = request.path;
        let desired_access = request.desired_access.bits();
        let file_attributes = request.file_attributes.bits();
        let create_disposition = request.disposition as u32;
        let create_options = request.options.bits();
        let info = request.operation;
        let security_context = request.security;
        let delete_pending = create_options & FILE_DELETE_ON_CLOSE > 0;
        let path_info = path::split_path(&self.root, file_name)?;
        if let Some((name, parent)) = path_info {
            if create_options & FILE_DIRECTORY_FILE > 0 {
                if let Some(stream_info) = &name.stream_info {
                    if !stream_info.check_default(true)? {
                        return Err(STATUS_NOT_A_DIRECTORY);
                    }
                }
            }
            let mut children = parent.children.write().unwrap();
            if let Some(entry) = children.get(EntryNameRef::new(name.file_name)) {
                let stat = entry.stat().read().unwrap();
                let is_readonly = stat.attrs.value & winnt::FILE_ATTRIBUTE_READONLY > 0;
                let is_hidden_system = create_disposition == FILE_OVERWRITE_IF
                    && (stat.attrs.value & winnt::FILE_ATTRIBUTE_HIDDEN > 0
                        && file_attributes & winnt::FILE_ATTRIBUTE_HIDDEN == 0
                        || stat.attrs.value & winnt::FILE_ATTRIBUTE_SYSTEM > 0
                            && file_attributes & winnt::FILE_ATTRIBUTE_SYSTEM == 0);
                if is_readonly && delete_pending {
                    return Err(STATUS_CANNOT_DELETE);
                }
                if is_readonly
                    && (desired_access & winnt::FILE_WRITE_DATA > 0
                        || desired_access & winnt::FILE_APPEND_DATA > 0)
                {
                    return Err(STATUS_ACCESS_DENIED);
                }
                if stat.delete_pending {
                    return Err(STATUS_DELETE_PENDING);
                }
                std::mem::drop(stat);
                let ret = if let Some(stream_info) = &name.stream_info {
                    if stream_info.check_default(entry.is_dir())? {
                        None
                    } else {
                        let mut stat = entry.stat().write().unwrap();
                        let stream_name = EntryNameRef::new(stream_info.name);
                        if let Some(stream) = stat.alt_streams.get(stream_name).map(Arc::clone) {
                            if stream.read().unwrap().delete_pending {
                                return Err(STATUS_DELETE_PENDING);
                            }
                            match create_disposition {
                                FILE_SUPERSEDE | FILE_OVERWRITE | FILE_OVERWRITE_IF => {
                                    if create_disposition != FILE_SUPERSEDE && is_readonly {
                                        return Err(STATUS_ACCESS_DENIED);
                                    }
                                    stat.attrs.value |= winnt::FILE_ATTRIBUTE_ARCHIVE;
                                    stat.update_mtime(SystemTime::now());
                                    stream.write().unwrap().data.clear();
                                }
                                FILE_CREATE => return Err(STATUS_OBJECT_NAME_COLLISION),
                                _ => (),
                            }
                            Some((stream, false))
                        } else {
                            if create_disposition == FILE_OPEN
                                || create_disposition == FILE_OVERWRITE
                            {
                                return Err(STATUS_OBJECT_NAME_NOT_FOUND);
                            }
                            if is_readonly {
                                return Err(STATUS_ACCESS_DENIED);
                            }
                            let stream = Arc::new(RwLock::new(AltStream::new()));
                            stat.update_atime(SystemTime::now());
                            assert!(
                                stat.alt_streams
                                    .insert(
                                        EntryName(stream_info.name.to_owned()),
                                        Arc::clone(&stream)
                                    )
                                    .is_none()
                            );
                            Some((stream, true))
                        }
                    }
                } else {
                    None
                };
                if let Some((stream, new_file_created)) = ret {
                    return Ok(CreateFileInfo {
                        context: EntryHandle::new(entry.clone(), Some(stream), delete_pending),
                        is_dir: false,
                        new_file_created,
                    });
                }
                match entry {
                    Entry::File(file) => {
                        if create_disposition != FILE_CREATE
                            && create_options & FILE_DIRECTORY_FILE > 0
                        {
                            return Err(STATUS_NOT_A_DIRECTORY);
                        }
                        match create_disposition {
                            FILE_SUPERSEDE | FILE_OVERWRITE | FILE_OVERWRITE_IF => {
                                if create_disposition != FILE_SUPERSEDE && is_readonly
                                    || is_hidden_system
                                {
                                    return Err(STATUS_ACCESS_DENIED);
                                }
                                file.data.write().unwrap().clear();
                                let mut stat = file.stat.write().unwrap();
                                stat.attrs = Attributes::new(
                                    file_attributes | winnt::FILE_ATTRIBUTE_ARCHIVE,
                                );
                                stat.update_mtime(SystemTime::now());
                            }
                            FILE_CREATE => return Err(STATUS_OBJECT_NAME_COLLISION),
                            _ => (),
                        }
                        Ok(CreateFileInfo {
                            context: EntryHandle::new(
                                Entry::File(Arc::clone(file)),
                                None,
                                delete_pending,
                            ),
                            is_dir: false,
                            new_file_created: false,
                        })
                    }
                    Entry::Directory(dir) => {
                        if create_options & FILE_NON_DIRECTORY_FILE > 0 {
                            return Err(STATUS_FILE_IS_A_DIRECTORY);
                        }
                        match create_disposition {
                            FILE_OPEN | FILE_OPEN_IF => Ok(CreateFileInfo {
                                context: EntryHandle::new(
                                    Entry::Directory(Arc::clone(dir)),
                                    None,
                                    delete_pending,
                                ),
                                is_dir: true,
                                new_file_created: false,
                            }),
                            FILE_CREATE => Err(STATUS_OBJECT_NAME_COLLISION),
                            _ => Err(STATUS_INVALID_PARAMETER),
                        }
                    }
                }
            } else {
                if parent.stat.read().unwrap().delete_pending {
                    return Err(STATUS_DELETE_PENDING);
                }
                let token = info.requester_token().unwrap();
                if create_options & FILE_DIRECTORY_FILE > 0 {
                    match create_disposition {
                        FILE_CREATE | FILE_OPEN_IF => self.create_new(
                            &name,
                            file_attributes,
                            delete_pending,
                            security_context
                                .security_descriptor()
                                .map_or(std::ptr::null(), dokan::SecurityDescriptorRef::as_ptr)
                                .cast_mut(),
                            token.as_raw_handle(),
                            &parent,
                            &mut children,
                            true,
                        ),
                        FILE_OPEN => Err(STATUS_OBJECT_NAME_NOT_FOUND),
                        _ => Err(STATUS_INVALID_PARAMETER),
                    }
                } else if create_disposition == FILE_OPEN || create_disposition == FILE_OVERWRITE {
                    Err(STATUS_OBJECT_NAME_NOT_FOUND)
                } else {
                    self.create_new(
                        &name,
                        file_attributes | winnt::FILE_ATTRIBUTE_ARCHIVE,
                        delete_pending,
                        security_context
                            .security_descriptor()
                            .map_or(std::ptr::null(), dokan::SecurityDescriptorRef::as_ptr)
                            .cast_mut(),
                        token.as_raw_handle(),
                        &parent,
                        &mut children,
                        false,
                    )
                }
            }
        } else if create_disposition == FILE_OPEN || create_disposition == FILE_OPEN_IF {
            if create_options & FILE_NON_DIRECTORY_FILE > 0 {
                Err(STATUS_FILE_IS_A_DIRECTORY)
            } else {
                Ok(CreateFileInfo {
                    context: EntryHandle::new(
                        Entry::Directory(Arc::clone(&self.root)),
                        None,
                        info.delete_pending(),
                    ),
                    is_dir: true,
                    new_file_created: false,
                })
            }
        } else {
            Err(STATUS_INVALID_PARAMETER)
        }
    }

    fn close_file(
        &self,
        _file_name: &U16CStr,
        _info: &OperationInfo<'_, Self>,
        context: &Self::Context,
    ) {
        let mut stat = context.entry.stat().write().unwrap();
        if let Some(mtime) = *context.mtime_delayed.lock().unwrap() {
            if mtime > stat.mtime {
                stat.mtime = mtime;
            }
        }
        if let Some(atime) = *context.atime_delayed.lock().unwrap() {
            if atime > stat.atime {
                stat.atime = atime;
            }
        }
    }

    fn read_file(
        &self,
        _file_name: &U16CStr,
        offset: u64,
        buffer: &mut [u8],
        _info: &OperationInfo<'_, Self>,
        context: &Self::Context,
    ) -> OperationResult<u32> {
        let offset = usize::try_from(offset).map_err(|_| STATUS_INVALID_PARAMETER)?;
        let mut do_read = |data: &[u8]| -> OperationResult<u32> {
            if offset >= data.len() {
                return Ok(0);
            }
            let len = std::cmp::min(buffer.len(), data.len() - offset);
            buffer[0..len].copy_from_slice(&data[offset..offset + len]);
            u32::try_from(len).map_err(|_| STATUS_INVALID_PARAMETER)
        };
        let alt_stream = context.alt_stream.read().unwrap();
        if let Some(stream) = alt_stream.as_ref() {
            do_read(&stream.read().unwrap().data)
        } else if let Entry::File(file) = &context.entry {
            do_read(&file.data.read().unwrap())
        } else {
            Err(STATUS_INVALID_DEVICE_REQUEST)
        }
    }

    fn write_file(
        &self,
        _file_name: &U16CStr,
        offset: i64,
        buffer: &[u8],
        info: &OperationInfo<'_, Self>,
        context: &Self::Context,
    ) -> OperationResult<u32> {
        let requested_offset = if info.write_to_eof() {
            None
        } else {
            Some(usize::try_from(offset).map_err(|_| STATUS_INVALID_PARAMETER)?)
        };
        let written = u32::try_from(buffer.len()).map_err(|_| STATUS_INVALID_PARAMETER)?;
        let do_write = |data: &mut Vec<_>| -> OperationResult<u32> {
            let offset = if info.write_to_eof() {
                data.len()
            } else {
                requested_offset.expect("a non-EOF write has an explicit offset")
            };
            let end = offset
                .checked_add(buffer.len())
                .ok_or(STATUS_INVALID_PARAMETER)?;
            if end > data.len() {
                data.resize(end, 0);
            }
            data[offset..end].copy_from_slice(buffer);
            Ok(written)
        };
        let alt_stream = context.alt_stream.read().unwrap();
        let ret = if let Some(stream) = alt_stream.as_ref() {
            do_write(&mut stream.write().unwrap().data)
        } else if let Entry::File(file) = &context.entry {
            do_write(&mut file.data.write().unwrap())
        } else {
            Err(STATUS_ACCESS_DENIED)
        };
        if ret.is_ok() {
            context.entry.stat().write().unwrap().attrs.value |= winnt::FILE_ATTRIBUTE_ARCHIVE;
            let now = SystemTime::now();
            if context.mtime_enabled.load(Ordering::Relaxed) {
                *context.mtime_delayed.lock().unwrap() = Some(now);
            }
            if context.atime_enabled.load(Ordering::Relaxed) {
                *context.atime_delayed.lock().unwrap() = Some(now);
            }
        }
        ret
    }

    fn flush_file_buffers(
        &self,
        _file_name: &U16CStr,
        _info: &OperationInfo<'_, Self>,
        _context: &Self::Context,
    ) -> OperationResult<()> {
        Ok(())
    }

    fn get_file_information(
        &self,
        _file_name: &U16CStr,
        _info: &OperationInfo<'_, Self>,
        context: &Self::Context,
    ) -> OperationResult<FileInfo> {
        let stat = context.entry.stat().read().unwrap();
        let alt_stream = context.alt_stream.read().unwrap();
        Ok(FileInfo {
            attributes: dokan::FileAttributes::from_bits_retain(
                stat.attrs.get_output_attrs(context.is_dir()),
            ),
            creation_time: stat.ctime,
            last_access_time: stat.atime,
            last_write_time: stat.mtime,
            file_size: if let Some(stream) = alt_stream.as_ref() {
                stream.read().unwrap().data.len() as u64
            } else {
                match &context.entry {
                    Entry::File(file) => file.data.read().unwrap().len() as u64,
                    Entry::Directory(_) => 0,
                }
            },
            number_of_links: 1,
            file_index: stat.id,
        })
    }

    fn find_files(
        &self,
        _file_name: &U16CStr,
        filler: &mut DirectoryFiller<'_>,
        _info: &OperationInfo<'_, Self>,
        context: &Self::Context,
    ) -> OperationResult<()> {
        if context.alt_stream.read().unwrap().is_some() {
            return Err(STATUS_INVALID_DEVICE_REQUEST);
        }
        if let Entry::Directory(dir) = &context.entry {
            let children = dir.children.read().unwrap();
            for (k, v) in children.iter() {
                let stat = v.stat().read().unwrap();
                let status = filler
                    .push(&FindData {
                        attributes: dokan::FileAttributes::from_bits_retain(
                            stat.attrs.get_output_attrs(v.is_dir()),
                        ),
                        creation_time: stat.ctime,
                        last_access_time: stat.atime,
                        last_write_time: stat.mtime,
                        file_size: match v {
                            Entry::File(file) => file.data.read().unwrap().len() as u64,
                            Entry::Directory(_) => 0,
                        },
                        file_name: (&k.0).into(),
                    })
                    .unwrap_or_else(ignore_invalid_name);
                if status.is_full() {
                    break;
                }
            }
            Ok(())
        } else {
            Err(STATUS_INVALID_DEVICE_REQUEST)
        }
    }

    fn set_file_attributes(
        &self,
        _file_name: &U16CStr,
        file_attributes: dokan::FileAttributes,
        _info: &OperationInfo<'_, Self>,
        context: &Self::Context,
    ) -> OperationResult<()> {
        let mut stat = context.entry.stat().write().unwrap();
        stat.attrs = Attributes::new(file_attributes.bits());
        context.update_atime(&mut stat, SystemTime::now());
        Ok(())
    }

    fn set_file_time(
        &self,
        _file_name: &U16CStr,
        creation_time: FileTimeOperation,
        last_access_time: FileTimeOperation,
        last_write_time: FileTimeOperation,
        _info: &OperationInfo<'_, Self>,
        context: &Self::Context,
    ) -> OperationResult<()> {
        let mut stat = context.entry.stat().write().unwrap();
        let process_time_info = |time_info: &FileTimeOperation,
                                 time: &mut SystemTime,
                                 flag: &AtomicBool| match time_info
        {
            FileTimeOperation::SetTime(new_time) => {
                if flag.load(Ordering::Relaxed) {
                    *time = *new_time;
                }
            }
            FileTimeOperation::DisableUpdate => flag.store(false, Ordering::Relaxed),
            FileTimeOperation::ResumeUpdate => flag.store(true, Ordering::Relaxed),
            FileTimeOperation::DontChange => (),
        };
        process_time_info(&creation_time, &mut stat.ctime, &context.ctime_enabled);
        process_time_info(&last_write_time, &mut stat.mtime, &context.mtime_enabled);
        process_time_info(&last_access_time, &mut stat.atime, &context.atime_enabled);
        Ok(())
    }

    fn delete_file(
        &self,
        _file_name: &U16CStr,
        info: &OperationInfo<'_, Self>,
        context: &Self::Context,
    ) -> OperationResult<()> {
        if context.entry.stat().read().unwrap().attrs.value & winnt::FILE_ATTRIBUTE_READONLY > 0 {
            return Err(STATUS_CANNOT_DELETE);
        }
        let alt_stream = context.alt_stream.read().unwrap();
        if let Some(stream) = alt_stream.as_ref() {
            stream.write().unwrap().delete_pending = info.delete_pending();
        } else {
            context.entry.stat().write().unwrap().delete_pending = info.delete_pending();
        }
        Ok(())
    }

    fn delete_directory(
        &self,
        _file_name: &U16CStr,
        info: &OperationInfo<'_, Self>,
        context: &Self::Context,
    ) -> OperationResult<()> {
        if context.alt_stream.read().unwrap().is_some() {
            return Err(STATUS_INVALID_DEVICE_REQUEST);
        }
        if let Entry::Directory(dir) = &context.entry {
            // Lock children first to avoid race conditions.
            let children = dir.children.read().unwrap();
            let mut stat = dir.stat.write().unwrap();
            if stat.parent.upgrade().is_none() {
                // Root directory can't be deleted.
                return Err(STATUS_ACCESS_DENIED);
            }
            if info.delete_pending() && !children.is_empty() {
                Err(STATUS_DIRECTORY_NOT_EMPTY)
            } else {
                stat.delete_pending = info.delete_pending();
                Ok(())
            }
        } else {
            Err(STATUS_INVALID_DEVICE_REQUEST)
        }
    }

    #[allow(
        clippy::too_many_lines,
        reason = "the example keeps file and alternate-stream move cases together"
    )]
    fn move_file(
        &self,
        file_name: &U16CStr,
        new_file_name: &U16CStr,
        replace_if_existing: bool,
        _info: &OperationInfo<'_, Self>,
        context: &Self::Context,
    ) -> OperationResult<()> {
        let src_path = file_name.as_slice();
        let offset = src_path
            .iter()
            .rposition(|x| *x == '\\' as u16)
            .ok_or(STATUS_INVALID_PARAMETER)?;
        let src_name = U16Str::from_slice(&src_path[offset + 1..]);
        let src_parent = context
            .entry
            .stat()
            .read()
            .unwrap()
            .parent
            .upgrade()
            .ok_or(STATUS_INVALID_DEVICE_REQUEST)?;
        if new_file_name.as_slice().first() == Some(&(':' as u16)) {
            let src_stream_info = FullName::new(src_name)?.stream_info;
            let dst_stream_info =
                FullName::new(U16Str::from_slice(new_file_name.as_slice()))?.stream_info;
            let src_is_default = context.alt_stream.read().unwrap().is_none();
            let dst_is_default = if let Some(stream_info) = &dst_stream_info {
                stream_info.check_default(context.entry.is_dir())?
            } else {
                true
            };
            let check_can_move = |streams: &mut HashMap<EntryName, Arc<RwLock<AltStream>>>,
                                  name: &U16Str| {
                let name_ref = EntryNameRef::new(name);
                if let Some(stream) = streams.get(name_ref) {
                    if context
                        .alt_stream
                        .read()
                        .unwrap()
                        .as_ref()
                        .is_some_and(|s| Arc::ptr_eq(s, stream))
                    {
                        Ok(())
                    } else if !replace_if_existing {
                        Err(STATUS_OBJECT_NAME_COLLISION)
                    } else if stream.read().unwrap().handle_count > 0 {
                        Err(STATUS_ACCESS_DENIED)
                    } else {
                        streams.remove(name_ref).unwrap();
                        Ok(())
                    }
                } else {
                    Ok(())
                }
            };
            let mut stat = context.entry.stat().write().unwrap();
            match (src_is_default, dst_is_default) {
                (true, true) => {
                    if context.entry.is_dir() {
                        return Err(STATUS_OBJECT_NAME_INVALID);
                    }
                }
                (true, false) => {
                    if let Entry::File(file) = &context.entry {
                        let dst_name = dst_stream_info.unwrap().name;
                        check_can_move(&mut stat.alt_streams, dst_name)?;
                        let mut stream = AltStream::new();
                        let mut data = file.data.write().unwrap();
                        stream.handle_count = 1;
                        stream.delete_pending = stat.delete_pending;
                        stat.delete_pending = false;
                        stream.data = std::mem::take(&mut *data);
                        let stream = Arc::new(RwLock::new(stream));
                        assert!(
                            stat.alt_streams
                                .insert(EntryName(dst_name.to_owned()), Arc::clone(&stream))
                                .is_none()
                        );
                        *context.alt_stream.write().unwrap() = Some(stream);
                    } else {
                        return Err(STATUS_OBJECT_NAME_INVALID);
                    }
                }
                (false, true) => {
                    if let Entry::File(file) = &context.entry {
                        let mut context_stream = context.alt_stream.write().unwrap();
                        let src_stream = context_stream.as_ref().unwrap();
                        let mut src_stream_locked = src_stream.write().unwrap();
                        if src_stream_locked.handle_count > 1 {
                            return Err(STATUS_SHARING_VIOLATION);
                        }
                        if !replace_if_existing {
                            return Err(STATUS_OBJECT_NAME_COLLISION);
                        }
                        src_stream_locked.handle_count -= 1;
                        stat.delete_pending = src_stream_locked.delete_pending;
                        src_stream_locked.delete_pending = false;
                        *file.data.write().unwrap() = std::mem::take(&mut src_stream_locked.data);
                        stat.alt_streams
                            .remove(EntryNameRef::new(src_stream_info.unwrap().name))
                            .unwrap();
                        std::mem::drop(src_stream_locked);
                        *context_stream = None;
                    } else {
                        return Err(STATUS_OBJECT_NAME_INVALID);
                    }
                }
                (false, false) => {
                    let dst_name = dst_stream_info.unwrap().name;
                    check_can_move(&mut stat.alt_streams, dst_name)?;
                    let stream = stat
                        .alt_streams
                        .remove(EntryNameRef::new(src_stream_info.unwrap().name))
                        .unwrap();
                    stat.alt_streams
                        .insert(EntryName(dst_name.to_owned()), Arc::clone(&stream));
                    *context.alt_stream.write().unwrap() = Some(stream);
                }
            }
            stat.update_atime(SystemTime::now());
        } else {
            if context.alt_stream.read().unwrap().is_some() {
                return Err(STATUS_OBJECT_NAME_INVALID);
            }
            let (dst_name, dst_parent) =
                path::split_path(&self.root, new_file_name)?.ok_or(STATUS_OBJECT_NAME_INVALID)?;
            if dst_name.stream_info.is_some() {
                return Err(STATUS_OBJECT_NAME_INVALID);
            }
            let now = SystemTime::now();
            let src_name_ref = EntryNameRef::new(src_name);
            let dst_name_ref = EntryNameRef::new(dst_name.file_name);
            let check_can_move = |children: &mut HashMap<EntryName, Entry>| {
                if let Some(entry) = children.get(dst_name_ref) {
                    if &context.entry == entry {
                        Ok(())
                    } else if !replace_if_existing {
                        Err(STATUS_OBJECT_NAME_COLLISION)
                    } else if context.entry.is_dir() || entry.is_dir() {
                        Err(STATUS_ACCESS_DENIED)
                    } else {
                        let stat = entry.stat().read().unwrap();
                        let can_replace = stat.handle_count > 0
                            || stat.attrs.value & winnt::FILE_ATTRIBUTE_READONLY > 0;
                        std::mem::drop(stat);
                        if can_replace {
                            Err(STATUS_ACCESS_DENIED)
                        } else {
                            children.remove(dst_name_ref).unwrap();
                            Ok(())
                        }
                    }
                } else {
                    Ok(())
                }
            };
            if Arc::ptr_eq(&src_parent, &dst_parent) {
                let mut children = src_parent.children.write().unwrap();
                check_can_move(&mut children)?;
                // Remove first in case moving to the same name.
                let entry = children.remove(src_name_ref).unwrap();
                assert!(
                    children
                        .insert(EntryName(dst_name.file_name.to_owned()), entry)
                        .is_none()
                );
                src_parent.stat.write().unwrap().update_mtime(now);
                context.update_atime(&mut context.entry.stat().write().unwrap(), now);
            } else {
                let mut src_children = src_parent.children.write().unwrap();
                let mut dst_children = dst_parent.children.write().unwrap();
                check_can_move(&mut dst_children)?;
                let entry = src_children.remove(src_name_ref).unwrap();
                assert!(
                    dst_children
                        .insert(EntryName(dst_name.file_name.to_owned()), entry)
                        .is_none()
                );
                src_parent.stat.write().unwrap().update_mtime(now);
                dst_parent.stat.write().unwrap().update_mtime(now);
                let mut stat = context.entry.stat().write().unwrap();
                stat.parent = Arc::downgrade(&dst_parent);
                context.update_atime(&mut stat, now);
            }
        }
        Ok(())
    }

    fn set_end_of_file(
        &self,
        _file_name: &U16CStr,
        offset: i64,
        _info: &OperationInfo<'_, Self>,
        context: &Self::Context,
    ) -> OperationResult<()> {
        let offset = usize::try_from(offset).map_err(|_| STATUS_INVALID_PARAMETER)?;
        let alt_stream = context.alt_stream.read().unwrap();
        let ret = if let Some(stream) = alt_stream.as_ref() {
            stream.write().unwrap().data.resize(offset, 0);
            Ok(())
        } else if let Entry::File(file) = &context.entry {
            file.data.write().unwrap().resize(offset, 0);
            Ok(())
        } else {
            Err(STATUS_INVALID_DEVICE_REQUEST)
        };
        if ret.is_ok() {
            context.update_mtime(
                &mut context.entry.stat().write().unwrap(),
                SystemTime::now(),
            );
        }
        ret
    }

    fn set_allocation_size(
        &self,
        _file_name: &U16CStr,
        alloc_size: i64,
        _info: &OperationInfo<'_, Self>,
        context: &Self::Context,
    ) -> OperationResult<()> {
        let alloc_size = usize::try_from(alloc_size).map_err(|_| STATUS_INVALID_PARAMETER)?;
        let set_alloc = |data: &mut Vec<_>| {
            let cap = data.capacity();
            if alloc_size < data.len() {
                data.resize(alloc_size, 0);
            } else if alloc_size < cap {
                let mut new_data = Vec::with_capacity(alloc_size);
                new_data.append(data);
                *data = new_data;
            } else if alloc_size > cap {
                data.reserve(alloc_size - cap);
            }
        };
        let alt_stream = context.alt_stream.read().unwrap();
        let ret = if let Some(stream) = alt_stream.as_ref() {
            set_alloc(&mut stream.write().unwrap().data);
            Ok(())
        } else if let Entry::File(file) = &context.entry {
            set_alloc(&mut file.data.write().unwrap());
            Ok(())
        } else {
            Err(STATUS_INVALID_DEVICE_REQUEST)
        };
        if ret.is_ok() {
            context.update_mtime(
                &mut context.entry.stat().write().unwrap(),
                SystemTime::now(),
            );
        }
        ret
    }

    fn get_disk_free_space(
        &self,
        _info: &OperationInfo<'_, Self>,
    ) -> OperationResult<DiskSpaceInfo> {
        Ok(DiskSpaceInfo {
            byte_count: 1024 * 1024 * 1024,
            free_byte_count: 512 * 1024 * 1024,
            available_byte_count: 512 * 1024 * 1024,
        })
    }

    fn get_volume_information(
        &self,
        _info: &OperationInfo<'_, Self>,
    ) -> OperationResult<VolumeInfo<'_>> {
        Ok(VolumeInfo {
            name: "dokan-rust memfs".into(),
            serial_number: 0,
            max_component_length: path::MAX_COMPONENT_LENGTH,
            features: dokan::VolumeFeatures::CASE_PRESERVED_NAMES
                | dokan::VolumeFeatures::CASE_SENSITIVE_SEARCH
                | dokan::VolumeFeatures::UNICODE_ON_DISK
                | dokan::VolumeFeatures::PERSISTENT_ACLS
                | dokan::VolumeFeatures::NAMED_STREAMS,
            // Custom names don't play well with UAC.
            fs_name: "NTFS".into(),
        })
    }

    fn mounted(
        &self,
        _mount_point: &U16CStr,
        _info: &OperationInfo<'_, Self>,
    ) -> OperationResult<()> {
        Ok(())
    }

    fn unmounted(&self, _info: &OperationInfo<'_, Self>) -> OperationResult<()> {
        Ok(())
    }

    fn get_file_security(
        &self,
        _file_name: &U16CStr,
        security_information: SecurityInformation,
        security_descriptor: &mut [u8],
        _info: &OperationInfo<'_, Self>,
        context: &Self::Context,
    ) -> OperationResult<usize> {
        let descriptor_len =
            u32::try_from(security_descriptor.len()).map_err(|_| STATUS_INVALID_PARAMETER)?;
        context
            .entry
            .stat()
            .read()
            .unwrap()
            .sec_desc
            .get_security_info(
                security_information.bits(),
                security_descriptor.as_mut_ptr().cast(),
                descriptor_len,
            )
            .map(|length| usize::try_from(length).expect("u32 fits in usize on Windows"))
    }

    fn set_file_security(
        &self,
        _file_name: &U16CStr,
        security_information: SecurityInformation,
        security_descriptor: &[u8],
        _info: &OperationInfo<'_, Self>,
        context: &Self::Context,
    ) -> OperationResult<()> {
        let mut stat = context.entry.stat().write().unwrap();
        let ret = stat.sec_desc.set_security_info(
            security_information.bits(),
            security_descriptor.as_ptr() as winnt::PSECURITY_DESCRIPTOR,
        );
        if ret.is_ok() {
            context.update_atime(&mut stat, SystemTime::now());
        }
        ret
    }

    fn find_streams(
        &self,
        _file_name: &U16CStr,
        filler: &mut StreamFiller<'_>,
        _info: &OperationInfo<'_, Self>,
        context: &Self::Context,
    ) -> OperationResult<()> {
        if let Entry::File(file) = &context.entry {
            let status = filler
                .push(&FindStreamData {
                    size: i64::try_from(file.data.read().unwrap().len())
                        .expect("Vec length fits in i64 on Windows"),
                    name: "::$DATA".into(),
                })
                .unwrap_or_else(ignore_invalid_name);
            if status.is_full() {
                return Ok(());
            }
        }
        for (k, v) in &context.entry.stat().read().unwrap().alt_streams {
            let mut name_buf = vec![':' as u16];
            name_buf.extend_from_slice(k.0.as_slice());
            name_buf.extend_from_slice(U16String::from_str(":$DATA").as_slice());
            let status = filler
                .push(&FindStreamData {
                    size: i64::try_from(v.read().unwrap().data.len())
                        .expect("Vec length fits in i64 on Windows"),
                    name: U16Str::from_slice(&name_buf).into(),
                })
                .unwrap_or_else(ignore_invalid_name);
            if status.is_full() {
                break;
            }
        }
        Ok(())
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let matches = Command::new("dokan-rust memfs example")
        .author(env!("CARGO_PKG_AUTHORS"))
        .arg(
            Arg::new("mount_point")
                .short('m')
                .long("mount-point")
                .num_args(1)
                .value_name("MOUNT_POINT")
                .required(true)
                .help("Mount point path."),
        )
        .arg(
            Arg::new("single_thread")
                .short('t')
                .long("single-thread")
                .help("Force a single thread. Otherwise Dokan will allocate the number of threads regarding the workload.")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("dokan_debug")
                .short('d')
                .long("dokan-debug")
                .help("Enable Dokan's debug output.")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("removable")
                .short('r')
                .long("removable")
                .help("Mount as a removable drive.")
                .action(ArgAction::SetTrue),
        )
        .get_matches();

    let mount_point = U16CString::from_str(matches.get_one::<String>("mount_point").unwrap())?;

    let mut flags = MountFlags::ALT_STREAM;
    if matches.get_flag("dokan_debug") {
        flags |= MountFlags::DEBUG | MountFlags::STDERR;
    }
    if matches.get_flag("removable") {
        flags |= MountFlags::REMOVABLE;
    }

    let options = MountOptions {
        single_thread: matches.get_flag("single_thread"),
        flags,
        ..Default::default()
    };

    let handler = MemFsHandler::new();

    init();

    let mounter = FileSystemMounter::new(handler, &mount_point, options);

    println!("File system will mount...");

    let file_system = mounter.mount()?;

    // Another thread can unmount the file system.
    let mount_point = mount_point.clone();
    ctrlc::set_handler(move || {
        if unmount(&mount_point) {
            println!("File system will unmount...");
        } else {
            eprintln!("Failed to unmount file system.");
        }
    })
    .expect("failed to set Ctrl-C handler");

    println!("File system is mounted, press Ctrl-C to unmount.");

    drop(file_system);

    println!("File system is unmounted.");

    shutdown();

    Ok(())
}
