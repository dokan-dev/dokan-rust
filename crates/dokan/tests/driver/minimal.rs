//! Tests of a handler that implements only what a small volume needs.
//!
//! The other callbacks are the default ones of the trait.

use std::{
    fs, io,
    sync::{Arc, Mutex},
};

use dokan::{
    CreateFileRequest, CreatedFile, DirectoryFiller, EntryKind, FileInfo, FileSystemHandler,
    FindData, MountOptions, NtStatus, OpenFile, OperationInfo, OperationResult, ReadBuffer,
    Win32CreateFlags, widestring::U16CStr,
};
use windows_sys::Win32::Storage::FileSystem::CREATE_NEW;

use crate::{
    harness::{has_driver, lock_drives, test_flags, wait_until_ready},
    win32,
};

const ROOT: &str = "Y:\\";
const FILE: &str = "Y:\\file.txt";
const CONTENT: &[u8] = b"content of the context";
const NAMES: [&str; 3] = ["file.txt", "caf\u{e9}.txt", "\u{1f600}.txt"];
const UNC_NAME: &str = "\\\\server\\share";

/// What the handler got.
#[derive(Debug, Default)]
struct Seen {
    unc_name: Option<String>,
    /// The owner in the descriptor of the new file, and the parameters.
    created: Option<(Option<String>, Win32CreateFlags)>,
}

/// The state of an open file.
struct Entry {
    kind: EntryKind,
    content: &'static [u8],
}

struct Minimal(Arc<Mutex<Seen>>);

fn info(kind: EntryKind) -> FileInfo {
    FileInfo {
        size: if kind.is_dir() {
            0
        } else {
            CONTENT.len() as u64
        },
        ..FileInfo::default()
    }
}

impl FileSystemHandler for Minimal {
    type Context = Entry;

    fn create_file(&self, request: &CreateFileRequest<'_>) -> OperationResult<CreatedFile<Entry>> {
        let path = request.path.to_string_lossy();
        if path == "\\new.txt" {
            let kind = request.check_missing()?;
            let owner = request
                .security
                .security_descriptor()
                .map(win32::security_descriptor_owner);
            self.0.lock().unwrap().created = Some((owner, request.to_win32()));
            return Ok(CreatedFile::new(Entry { kind, content: &[] }, kind));
        }
        let (kind, content) = match path.strip_prefix('\\') {
            Some("") => (EntryKind::Directory, &[][..]),
            Some(name) if NAMES.contains(&name) => (EntryKind::File, CONTENT),
            _ => return Err(NtStatus::OBJECT_NAME_NOT_FOUND),
        };
        request.check_existing(kind)?;
        Ok(CreatedFile::existing(Entry { kind, content }, kind))
    }

    fn file_information(&self, file: &OpenFile<'_, Entry>) -> OperationResult<FileInfo> {
        Ok(info(file.context().kind))
    }

    fn find_files(
        &self,
        _directory: &OpenFile<'_, Entry>,
        filler: &mut DirectoryFiller<'_>,
    ) -> OperationResult<()> {
        let info = info(EntryKind::File);
        filler.fill(NAMES.map(|name| FindData::new(name, &info)))?;
        Ok(())
    }

    #[expect(unsafe_code, reason = "the test writes as a C function does")]
    fn read_file(
        &self,
        file: &OpenFile<'_, Entry>,
        offset: u64,
        buffer: &mut ReadBuffer<'_>,
    ) -> OperationResult<()> {
        let offset = usize::try_from(offset).map_err(|_| NtStatus::INVALID_PARAMETER)?;
        let bytes = file.context().content.get(offset..).unwrap_or_default();
        let mut len = 0;
        for (target, byte) in buffer.unfilled().iter_mut().zip(bytes) {
            target.write(*byte);
            len += 1;
        }
        // SAFETY: The loop wrote the first `len` bytes.
        unsafe { buffer.advance(len) };
        Ok(())
    }

    fn mounted(&self, _mount_point: &U16CStr, info: &OperationInfo<'_>) {
        self.0.lock().unwrap().unc_name = info.unc_name().map(U16CStr::to_string_lossy);
    }
}

fn with_minimal_drive(scope: impl FnOnce(&Mutex<Seen>)) {
    if !has_driver() {
        return;
    }
    let _guard = lock_drives();
    let seen = Arc::new(Mutex::new(Seen::default()));
    let _volume = MountOptions::new()
        .flags(test_flags())
        .unc_name(UNC_NAME)
        .mount(Minimal(Arc::clone(&seen)), ROOT)
        .unwrap();
    wait_until_ready(ROOT);
    scope(&seen);
}

#[test]
fn a_minimal_handler_serves_its_files() {
    with_minimal_drive(|seen| {
        assert_eq!(fs::read(FILE).unwrap(), CONTENT);
        let mut names: Vec<_> = fs::read_dir(ROOT)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        let mut expected = NAMES.map(str::to_owned);
        expected.sort();
        assert_eq!(names, expected);
        assert_eq!(
            fs::metadata("Y:\\missing").unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        assert_eq!(seen.lock().unwrap().unc_name.as_deref(), Some(UNC_NAME));
    });
}

/// The documentation of the trait states what Dokany does for each of these.
#[test]
fn a_callback_that_is_not_implemented_has_the_documented_result() {
    with_minimal_drive(|_| {
        const MIB: u64 = 1024 * 1024;
        let [available, total, free] = win32::disk_space(ROOT).unwrap();
        assert_eq!([available, total, free], [512 * MIB, 1024 * MIB, 512 * MIB]);
        assert_eq!(win32::volume_information(ROOT).unwrap().name, "DOKAN");
        let mut descriptor = [0; 1024];
        win32::file_owner(FILE, &mut descriptor).1.unwrap();

        let changes: [(&str, io::Result<()>); 5] = [
            ("write", fs::write(FILE, "new")),
            ("remove", fs::remove_file(FILE)),
            ("rename", win32::move_file(FILE, "Y:\\other.txt", false)),
            ("attributes", win32::set_file_attributes(FILE, 2)),
            ("streams", win32::find_streams(FILE).map(drop)),
        ];
        for (name, result) in changes {
            assert!(result.is_err(), "{name} succeeds");
        }
        assert_eq!(fs::read(FILE).unwrap(), CONTENT);
    });
}

#[test]
fn a_handler_gets_the_descriptor_of_a_new_file() {
    with_minimal_drive(|seen| {
        let descriptor = win32::owner_descriptor();
        let (owner, _) = win32::descriptor_owner(descriptor.as_bytes());
        win32::create_with_descriptor("Y:\\new.txt", &descriptor).unwrap();
        let (seen_owner, flags) = seen.lock().unwrap().created.take().unwrap();
        assert_eq!(seen_owner, Some(owner));
        assert_eq!(flags.creation_disposition, CREATE_NEW);
    });
}
