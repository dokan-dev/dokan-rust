//! The changes that Windows reports for a directory.

use std::{
    fs::{File, OpenOptions},
    io, mem,
    os::windows::{
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    ptr,
};

use windows_sys::Win32::{
    Foundation::{ERROR_IO_PENDING, FALSE, TRUE},
    Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OVERLAPPED, FILE_NOTIFY_CHANGE_ATTRIBUTES,
        FILE_NOTIFY_CHANGE_FILE_NAME, FILE_NOTIFY_INFORMATION, FILE_SHARE_READ,
        ReadDirectoryChangesW,
    },
    System::{
        IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED},
        Threading::CreateEventW,
    },
};

use super::{AlignedBuffer, check, has_code, len_u32};

/// The changes that Windows reports for a directory.
///
/// Windows writes to the buffer and to the overlapped record while a read is
/// pending. The drop cancels the read and waits for its end.
pub(crate) struct DirectoryChanges {
    directory: File,
    event: OwnedHandle,
    buffer: AlignedBuffer,
    overlapped: Box<OVERLAPPED>,
}

impl DirectoryChanges {
    /// Start to watch `path`.
    #[expect(unsafe_code, reason = "std has no function for events")]
    pub(crate) fn watch(path: &str) -> io::Result<Self> {
        let directory = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED)
            .open(path)?;
        // SAFETY: Null stands for the default attributes and for no name.
        let event = unsafe { CreateEventW(ptr::null(), FALSE, FALSE, ptr::null()) };
        if event.is_null() {
            return Err(io::Error::last_os_error());
        }
        let mut changes = Self {
            directory,
            // SAFETY: The event is open, and nothing else owns it.
            event: unsafe { OwnedHandle::from_raw_handle(event) },
            buffer: AlignedBuffer::zeroed(1024),
            overlapped: Box::default(),
        };
        changes.start()?;
        Ok(changes)
    }

    #[expect(unsafe_code, reason = "std has no function for changes")]
    fn start(&mut self) -> io::Result<()> {
        *self.overlapped = OVERLAPPED {
            hEvent: self.event.as_raw_handle(),
            ..OVERLAPPED::default()
        };
        // SAFETY: No read is pending. The buffer and the record are on the
        // heap, and the value keeps them until the read ends.
        let started = check(unsafe {
            ReadDirectoryChangesW(
                self.directory.as_raw_handle(),
                self.buffer.as_mut_ptr(),
                len_u32(self.buffer.len()),
                FALSE,
                FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_ATTRIBUTES,
                ptr::null_mut(),
                &raw mut *self.overlapped,
                None,
            )
        });
        match started {
            Err(error) if !has_code(&error, ERROR_IO_PENDING) => Err(error),
            _ => Ok(()),
        }
    }

    /// Wait for the next changes, and start the next read.
    #[expect(unsafe_code, reason = "std has no function for changes")]
    pub(crate) fn wait(&mut self) -> io::Result<Vec<(u32, String)>> {
        let mut len = 0;
        // SAFETY: The handle is open, and the record is that of the read.
        check(unsafe {
            GetOverlappedResult(
                self.directory.as_raw_handle(),
                &raw const *self.overlapped,
                &raw mut len,
                TRUE,
            )
        })?;
        let changes = parse_changes(&self.buffer.as_bytes()[..len as usize]);
        self.start()?;
        Ok(changes)
    }
}

impl Drop for DirectoryChanges {
    #[expect(unsafe_code, reason = "std has no function for changes")]
    fn drop(&mut self) {
        let directory = self.directory.as_raw_handle();
        let mut len = 0;
        // SAFETY: The handle is open, and the record is that of the last read.
        // After the wait, Windows does not use the buffer or the record.
        unsafe {
            CancelIoEx(directory, &raw const *self.overlapped);
            GetOverlappedResult(directory, &raw const *self.overlapped, &raw mut len, TRUE);
        }
    }
}

/// Decode a list of `FILE_NOTIFY_INFORMATION` records.
fn parse_changes(mut bytes: &[u8]) -> Vec<(u32, String)> {
    let header_len = mem::offset_of!(FILE_NOTIFY_INFORMATION, FileName);
    let word = |bytes: &[u8], offset: usize| {
        let word = bytes[offset..offset + 4].try_into().expect("four bytes");
        u32::from_le_bytes(word)
    };
    let mut changes = Vec::new();
    loop {
        let next = word(bytes, 0) as usize;
        let name_len = word(bytes, 8) as usize;
        let name: Vec<u16> = bytes[header_len..header_len + name_len]
            .chunks_exact(2)
            .map(|unit| u16::from_le_bytes([unit[0], unit[1]]))
            .collect();
        let name = String::from_utf16(&name).expect("the test names are text");
        changes.push((word(bytes, 4), name));
        if next == 0 {
            return changes;
        }
        bytes = &bytes[next..];
    }
}
