//! The tree of files and directories, and the state of an open file.
//!
//! Each lock covers one node. A function that needs the locks of a directory
//! and of an entry in it takes the lock of the directory first.

use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex, RwLock, Weak,
        atomic::{AtomicU32, Ordering},
    },
    time::SystemTime,
};

use dokan::{
    EntryKind, FileAttributes, FileInfo, FileTimeOperation, FileTimes, NtStatus, OperationResult,
};

use crate::{name::EntryName, security::SecurityDescriptor};

/// The content of a file or of one of its streams.
pub(crate) type Data = Arc<RwLock<Vec<u8>>>;

/// The children of a directory.
pub(crate) type Children = HashMap<EntryName, Arc<Entry>>;

/// The attributes that a file can have here.
pub(crate) const SUPPORTED_ATTRIBUTES: FileAttributes = FileAttributes::ARCHIVE
    .union(FileAttributes::HIDDEN)
    .union(FileAttributes::NOT_CONTENT_INDEXED)
    .union(FileAttributes::OFFLINE)
    .union(FileAttributes::READ_ONLY)
    .union(FileAttributes::SYSTEM)
    .union(FileAttributes::TEMPORARY);

/// The properties of a file or directory.
#[derive(Debug)]
pub(crate) struct Stat {
    pub(crate) attributes: FileAttributes,
    pub(crate) times: FileTimes,
    pub(crate) security: SecurityDescriptor,
    /// The directory of the entry. The root has none.
    pub(crate) parent: Weak<Entry>,
    /// The alternate streams of the entry.
    pub(crate) streams: HashMap<EntryName, Data>,
}

impl Stat {
    pub(crate) fn is_read_only(&self) -> bool {
        self.attributes.contains(FileAttributes::READ_ONLY)
    }

    /// Record a change of the content.
    pub(crate) fn touch(&mut self) {
        let now = SystemTime::now();
        self.times.last_write = now;
        self.times.last_access = now;
    }
}

#[derive(Debug)]
pub(crate) enum Node {
    File(Data),
    Directory(RwLock<Children>),
}

/// A file or directory.
#[derive(Debug)]
pub(crate) struct Entry {
    /// Number that identifies the entry on the volume.
    pub(crate) id: u64,
    pub(crate) node: Node,
    pub(crate) stat: RwLock<Stat>,
    open_handles: AtomicU32,
}

impl Entry {
    pub(crate) fn new(
        id: u64,
        kind: EntryKind,
        attributes: FileAttributes,
        security: SecurityDescriptor,
        parent: Weak<Self>,
    ) -> Self {
        Self {
            id,
            node: match kind {
                EntryKind::File => Node::File(Data::default()),
                EntryKind::Directory => Node::Directory(RwLock::default()),
            },
            stat: RwLock::new(Stat {
                attributes: attributes & SUPPORTED_ATTRIBUTES,
                times: FileTimes::same(SystemTime::now()),
                security,
                parent,
                streams: HashMap::new(),
            }),
            open_handles: AtomicU32::new(0),
        }
    }

    pub(crate) fn is_dir(&self) -> bool {
        matches!(self.node, Node::Directory(_))
    }

    pub(crate) fn is_open(&self) -> bool {
        self.open_handles.load(Ordering::Acquire) != 0
    }

    pub(crate) fn children(&self) -> OperationResult<&RwLock<Children>> {
        match &self.node {
            Node::Directory(children) => Ok(children),
            Node::File(_) => Err(NtStatus::NOT_A_DIRECTORY),
        }
    }

    /// Return the size of the normal content.
    pub(crate) fn size(&self) -> u64 {
        match &self.node {
            Node::File(data) => data.read().unwrap().len() as u64,
            Node::Directory(_) => 0,
        }
    }

    /// Return the information about the normal content.
    pub(crate) fn info(&self) -> FileInfo {
        let stat = self.stat.read().unwrap();
        let mut attributes = stat.attributes;
        attributes.set(FileAttributes::DIRECTORY, self.is_dir());
        FileInfo {
            attributes,
            times: stat.times,
            size: self.size(),
            file_index: self.id,
            ..FileInfo::default()
        }
    }
}

/// Whether later operations of an open file change a time by themselves.
#[derive(Debug)]
pub(crate) struct AutomaticTimes {
    pub(crate) accessed: bool,
    pub(crate) written: bool,
}

/// The state of an open file.
#[derive(Debug)]
pub(crate) struct Handle {
    pub(crate) entry: Arc<Entry>,
    /// The open stream. `None` stands for the normal content or a directory.
    pub(crate) stream: RwLock<Option<Data>>,
    pub(crate) automatic: Mutex<AutomaticTimes>,
}

impl Handle {
    pub(crate) fn new(entry: Arc<Entry>, stream: Option<Data>) -> Self {
        entry.open_handles.fetch_add(1, Ordering::AcqRel);
        Self {
            entry,
            stream: RwLock::new(stream),
            automatic: Mutex::new(AutomaticTimes {
                accessed: true,
                written: true,
            }),
        }
    }

    pub(crate) fn has_stream(&self) -> bool {
        self.stream.read().unwrap().is_some()
    }

    /// Return the content that the handle reads and writes.
    pub(crate) fn data(&self) -> OperationResult<Data> {
        if let Some(stream) = &*self.stream.read().unwrap() {
            return Ok(Arc::clone(stream));
        }
        match &self.entry.node {
            Node::File(data) => Ok(Arc::clone(data)),
            Node::Directory(_) => Err(NtStatus::INVALID_DEVICE_REQUEST),
        }
    }

    /// Record an access through the handle.
    pub(crate) fn update_accessed(&self) {
        if self.automatic.lock().unwrap().accessed {
            self.entry.stat.write().unwrap().times.last_access = SystemTime::now();
        }
    }

    /// Record a write through the handle.
    pub(crate) fn update_written(&self) {
        let now = SystemTime::now();
        let automatic = self.automatic.lock().unwrap();
        let mut stat = self.entry.stat.write().unwrap();
        stat.attributes |= FileAttributes::ARCHIVE;
        if automatic.accessed {
            stat.times.last_access = now;
        }
        if automatic.written {
            stat.times.last_write = now;
        }
    }

    /// Change one time as Windows asks.
    pub(crate) fn change_time(
        operation: FileTimeOperation,
        time: &mut SystemTime,
        automatic: &mut bool,
    ) {
        match operation {
            FileTimeOperation::SetTime(new) => {
                *time = new;
                // A later operation must not replace the time.
                *automatic = false;
            }
            FileTimeOperation::DontChange => {}
            FileTimeOperation::DisableUpdate => *automatic = false,
            FileTimeOperation::ResumeUpdate => *automatic = true,
        }
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        self.entry.open_handles.fetch_sub(1, Ordering::AcqRel);
    }
}
