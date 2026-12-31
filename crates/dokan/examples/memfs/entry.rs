//! The tree of files and directories, and the state of an open file.

use std::{
    borrow::Borrow,
    collections::HashMap,
    sync::{
        Arc, Mutex, RwLock, Weak,
        atomic::{AtomicBool, Ordering},
    },
    time::SystemTime,
};

use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_ARCHIVE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_NORMAL,
    FILE_ATTRIBUTE_NOT_CONTENT_INDEXED, FILE_ATTRIBUTE_OFFLINE, FILE_ATTRIBUTE_READONLY,
    FILE_ATTRIBUTE_SYSTEM, FILE_ATTRIBUTE_TEMPORARY,
};

use crate::{
    name::{EntryName, EntryNameRef},
    security::SecurityDescriptor,
};

#[derive(Debug)]
pub(crate) struct AltStream {
    pub(crate) handle_count: u32,
    pub(crate) delete_pending: bool,
    pub(crate) data: Vec<u8>,
}

impl AltStream {
    pub(crate) fn new() -> Self {
        Self {
            handle_count: 0,
            delete_pending: false,
            data: Vec::new(),
        }
    }
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) struct Attributes {
    pub(crate) value: u32,
}

impl Attributes {
    pub(crate) fn new(attrs: u32) -> Self {
        const SUPPORTED_ATTRS: u32 = FILE_ATTRIBUTE_ARCHIVE
            | FILE_ATTRIBUTE_HIDDEN
            | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED
            | FILE_ATTRIBUTE_OFFLINE
            | FILE_ATTRIBUTE_READONLY
            | FILE_ATTRIBUTE_SYSTEM
            | FILE_ATTRIBUTE_TEMPORARY;
        Self {
            value: attrs & SUPPORTED_ATTRS,
        }
    }

    pub(crate) fn get_output_attrs(self, is_dir: bool) -> u32 {
        let mut attrs = self.value;
        if is_dir {
            attrs |= FILE_ATTRIBUTE_DIRECTORY;
        }
        if attrs == 0 {
            attrs = FILE_ATTRIBUTE_NORMAL;
        }
        attrs
    }
}

#[derive(Debug)]
pub(crate) struct Stat {
    pub(crate) id: u64,
    pub(crate) attrs: Attributes,
    pub(crate) ctime: SystemTime,
    pub(crate) mtime: SystemTime,
    pub(crate) atime: SystemTime,
    pub(crate) sec_desc: SecurityDescriptor,
    pub(crate) handle_count: u32,
    pub(crate) delete_pending: bool,
    pub(crate) parent: Weak<DirEntry>,
    pub(crate) alt_streams: HashMap<EntryName, Arc<RwLock<AltStream>>>,
}

impl Stat {
    pub(crate) fn new(
        id: u64,
        attrs: u32,
        sec_desc: SecurityDescriptor,
        parent: Weak<DirEntry>,
    ) -> Self {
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

    pub(crate) fn update_atime(&mut self, atime: SystemTime) {
        self.atime = atime;
    }

    pub(crate) fn update_mtime(&mut self, mtime: SystemTime) {
        self.update_atime(mtime);
        self.mtime = mtime;
    }
}

#[derive(Debug)]
pub(crate) struct FileEntry {
    pub(crate) stat: RwLock<Stat>,
    pub(crate) data: RwLock<Vec<u8>>,
}

impl FileEntry {
    pub(crate) fn new(stat: Stat) -> Self {
        Self {
            stat: RwLock::new(stat),
            data: RwLock::new(Vec::new()),
        }
    }
}

#[derive(Debug)]
pub(crate) struct DirEntry {
    pub(crate) stat: RwLock<Stat>,
    pub(crate) children: RwLock<HashMap<EntryName, Entry>>,
}

impl DirEntry {
    pub(crate) fn new(stat: Stat) -> Self {
        Self {
            stat: RwLock::new(stat),
            children: RwLock::new(HashMap::new()),
        }
    }
}

#[derive(Debug)]
pub(crate) enum Entry {
    File(Arc<FileEntry>),
    Directory(Arc<DirEntry>),
}

impl Entry {
    pub(crate) fn stat(&self) -> &RwLock<Stat> {
        match self {
            Entry::File(file) => &file.stat,
            Entry::Directory(dir) => &dir.stat,
        }
    }

    pub(crate) fn is_dir(&self) -> bool {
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
pub(crate) struct EntryHandle {
    pub(crate) entry: Entry,
    pub(crate) alt_stream: RwLock<Option<Arc<RwLock<AltStream>>>>,
    pub(crate) delete_pending: bool,
    pub(crate) mtime_delayed: Mutex<Option<SystemTime>>,
    pub(crate) atime_delayed: Mutex<Option<SystemTime>>,
    pub(crate) ctime_enabled: AtomicBool,
    pub(crate) mtime_enabled: AtomicBool,
    pub(crate) atime_enabled: AtomicBool,
}

impl EntryHandle {
    pub(crate) fn new(
        entry: Entry,
        alt_stream: Option<Arc<RwLock<AltStream>>>,
        delete_pending: bool,
    ) -> Self {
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

    pub(crate) fn is_dir(&self) -> bool {
        if self.alt_stream.read().unwrap().is_some() {
            false
        } else {
            self.entry.is_dir()
        }
    }

    pub(crate) fn update_atime(&self, stat: &mut Stat, atime: SystemTime) {
        if self.atime_enabled.load(Ordering::Relaxed) {
            stat.atime = atime;
        }
    }

    pub(crate) fn update_mtime(&self, stat: &mut Stat, mtime: SystemTime) {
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
