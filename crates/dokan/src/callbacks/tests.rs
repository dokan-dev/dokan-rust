//! Tests that call the C functions without a driver.

use std::{
    mem::MaybeUninit,
    ptr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

use dokan_sys::{BOOL, DOKAN_FILE_INFO, DOKAN_IO_SECURITY_CONTEXT, DOKAN_OPTIONS, FILETIME};
use widestring::{U16CStr, u16cstr};

use super::{Callbacks, Shared};
use crate::{
    AccessRights, CreateDisposition, CreateFileRequest, CreateOptions, CreatedFile, EntryKind,
    FileAttributes, FileSystemHandler, FileTimeOperation, FileTimes, NtStatus, OpenFile,
    OperationInfo, OperationResult, ReadBuffer, SecurityContext, ShareAccess, WritePosition,
};

const PATH: &U16CStr = u16cstr!("\\file");

/// A handler that records what it gets.
#[derive(Default)]
struct Recorder {
    replaced: Mutex<Vec<bool>>,
    written: Mutex<Vec<WritePosition>>,
    dropped: Arc<AtomicUsize>,
}

/// A file context that counts its drops.
struct Context(Arc<AtomicUsize>);

impl Drop for Context {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

impl FileSystemHandler for Recorder {
    type Context = Context;

    fn create_file(
        &self,
        request: &CreateFileRequest<'_>,
    ) -> OperationResult<CreatedFile<Context>> {
        if request.path != PATH {
            return Err(NtStatus::ACCESS_DENIED);
        }
        let context = Context(Arc::clone(&self.dropped));
        Ok(CreatedFile::existing(context, EntryKind::File))
    }

    fn close_file(&self, _file: &OpenFile<'_, Context>) {
        panic!("test close panic");
    }

    fn read_file(
        &self,
        _file: &OpenFile<'_, Context>,
        offset: u64,
        buffer: &mut ReadBuffer<'_>,
    ) -> OperationResult<()> {
        buffer.fill_with(|bytes| {
            assert!(bytes.iter().all(|byte| *byte == 0));
            // The offset selects the count, which can be larger than the buffer.
            usize::try_from(offset).map_err(|_| NtStatus::INVALID_PARAMETER)
        })?;
        Ok(())
    }

    fn write_file(
        &self,
        _file: &OpenFile<'_, Context>,
        position: WritePosition,
        data: &[u8],
    ) -> OperationResult<usize> {
        self.written.lock().unwrap().push(position);
        Ok(data.len())
    }

    fn set_file_time(
        &self,
        _file: &OpenFile<'_, Context>,
        _times: &FileTimes<FileTimeOperation>,
    ) -> OperationResult<()> {
        Ok(())
    }

    fn check_delete(&self, _file: &OpenFile<'_, Context>) -> OperationResult<()> {
        Err(NtStatus::CANNOT_DELETE)
    }

    fn move_file(
        &self,
        _file: &OpenFile<'_, Context>,
        _new_path: &U16CStr,
        replace_if_existing: bool,
    ) -> OperationResult<()> {
        self.replaced.lock().unwrap().push(replace_if_existing);
        Ok(())
    }
}

/// The records that Dokany owns during a call.
struct Native {
    shared: Arc<Shared<Recorder>>,
    options: Box<DOKAN_OPTIONS>,
    info: DOKAN_FILE_INFO,
}

#[expect(unsafe_code, reason = "the tests call the C functions")]
impl Native {
    fn new() -> Self {
        let shared = Arc::new(Shared::new(Recorder::default()));
        // SAFETY: Both records hold only integers, arrays and raw pointers, so
        // zero bytes are valid.
        let (mut options, info) = unsafe {
            (
                Box::new(MaybeUninit::<DOKAN_OPTIONS>::zeroed().assume_init()),
                MaybeUninit::<DOKAN_FILE_INFO>::zeroed().assume_init(),
            )
        };
        options.GlobalContext = Arc::as_ptr(&shared) as u64;
        Self {
            shared,
            options,
            info,
        }
    }

    /// Return the record for one call.
    fn info(&mut self) -> *mut DOKAN_FILE_INFO {
        self.info.DokanOptions = &raw mut *self.options;
        &raw mut self.info
    }

    fn create(&mut self, disposition: u32) -> i32 {
        self.open(PATH, disposition, 0)
    }

    fn open(&mut self, path: &U16CStr, disposition: u32, desired_access: u32) -> i32 {
        // SAFETY: The record holds only integers and raw pointers.
        let mut security: DOKAN_IO_SECURITY_CONTEXT =
            unsafe { MaybeUninit::zeroed().assume_init() };
        security.DesiredAccess = desired_access;
        // SAFETY: Each pointer is valid for the call, and `info` names the
        // handler of this type.
        unsafe {
            Callbacks::<Recorder>::create_file(
                path.as_ptr(),
                &raw mut security,
                desired_access,
                0,
                0,
                disposition,
                0,
                self.info(),
            )
        }
    }

    fn close(&mut self) {
        // SAFETY: Each pointer is valid for the call, and `info` holds the
        // context that `create` stored.
        unsafe { Callbacks::<Recorder>::close_file(PATH.as_ptr(), self.info()) };
    }

    fn rename(&mut self, replace_if_existing: BOOL) -> i32 {
        // SAFETY: As for `close`.
        unsafe {
            Callbacks::<Recorder>::move_file(
                PATH.as_ptr(),
                u16cstr!("\\new").as_ptr(),
                replace_if_existing,
                self.info(),
            )
        }
    }

    /// Read into a buffer of 16 uninitialized bytes.
    fn read(&mut self, count: i64) -> (i32, u32) {
        let mut buffer = [MaybeUninit::<u8>::uninit(); 16];
        let mut read = 0;
        // SAFETY: As for `close`. The length is that of the buffer.
        let status = unsafe {
            Callbacks::<Recorder>::read_file(
                PATH.as_ptr(),
                buffer.as_mut_ptr().cast(),
                16,
                &raw mut read,
                count,
                self.info(),
            )
        };
        (status, read)
    }

    fn write(&mut self, offset: i64) -> i32 {
        let mut written = 0;
        // SAFETY: As for `close`. The length is that of the data.
        unsafe {
            Callbacks::<Recorder>::write_file(
                PATH.as_ptr(),
                b"data".as_ptr().cast(),
                4,
                &raw mut written,
                offset,
                self.info(),
            )
        }
    }

    /// Request a removal through both functions of Dokany.
    fn delete(&mut self) -> [i32; 2] {
        // SAFETY: As for `close`.
        unsafe {
            [
                Callbacks::<Recorder>::delete_file(PATH.as_ptr(), self.info()),
                Callbacks::<Recorder>::delete_directory(PATH.as_ptr(), self.info()),
            ]
        }
    }

    fn set_creation_time(&mut self, time: FILETIME) -> i32 {
        // SAFETY: As for `close`. Null means that a time does not change.
        unsafe {
            Callbacks::<Recorder>::set_file_time(
                PATH.as_ptr(),
                &raw const time,
                ptr::null(),
                ptr::null(),
                self.info(),
            )
        }
    }
}

#[test]
fn a_rename_replaces_for_each_nonzero_flag() {
    let mut native = Native::new();
    assert_eq!(native.create(1), NtStatus::SUCCESS.into_raw());
    // 3 is FILE_RENAME_REPLACE_IF_EXISTS | FILE_RENAME_POSIX_SEMANTICS.
    for flag in [0, 1, 3, -1] {
        assert_eq!(native.rename(flag), NtStatus::SUCCESS.into_raw());
    }
    assert_eq!(
        *native.shared.handler.replaced.lock().unwrap(),
        [false, true, true, true]
    );
    native.close();
}

#[test]
fn a_context_is_dropped_once_also_after_a_panic() {
    let mut native = Native::new();
    let dropped = Arc::clone(&native.shared.handler.dropped);
    assert_eq!(native.create(1), NtStatus::SUCCESS.into_raw());
    // A second create on the same file object replaces the context.
    assert_eq!(native.create(1), NtStatus::SUCCESS.into_raw());
    assert_eq!(dropped.load(Ordering::Relaxed), 1);
    native.close();
    assert_eq!(dropped.load(Ordering::Relaxed), 2);
    native.close();
    assert_eq!(dropped.load(Ordering::Relaxed), 2);
    assert_eq!(native.rename(1), NtStatus::INVALID_HANDLE.into_raw());
}

#[test]
fn an_open_reports_an_existing_file_for_each_disposition_that_can_create() {
    for (disposition, expected) in [
        (0, NtStatus::OBJECT_NAME_COLLISION),
        (1, NtStatus::SUCCESS),
        (3, NtStatus::OBJECT_NAME_COLLISION),
        (4, NtStatus::SUCCESS),
        (5, NtStatus::OBJECT_NAME_COLLISION),
        (6, NtStatus::INVALID_PARAMETER),
    ] {
        let mut native = Native::new();
        assert_eq!(
            native.create(disposition),
            expected.into_raw(),
            "{disposition}"
        );
        native.close();
    }
}

#[test]
fn a_read_gets_zeros_and_cannot_report_more_than_the_buffer() {
    let mut native = Native::new();
    assert_eq!(native.create(1), NtStatus::SUCCESS.into_raw());
    assert_eq!(native.read(16), (NtStatus::SUCCESS.into_raw(), 16));
    assert_eq!(native.read(17), (NtStatus::INTERNAL_ERROR.into_raw(), 0));
    assert_eq!(native.read(-1), (NtStatus::INVALID_PARAMETER.into_raw(), 0));
    native.close();
}

#[test]
fn a_time_outside_the_range_is_an_invalid_parameter() {
    let mut native = Native::new();
    assert_eq!(native.create(1), NtStatus::SUCCESS.into_raw());
    for (high, expected) in [
        (0x01D0_0000, NtStatus::SUCCESS),
        (0x8000_0000, NtStatus::INVALID_PARAMETER),
    ] {
        let time = FILETIME {
            dwLowDateTime: 5,
            dwHighDateTime: high,
        };
        assert_eq!(native.set_creation_time(time), expected.into_raw());
    }
    native.close();
}

#[test]
fn a_write_states_its_position() {
    let mut native = Native::new();
    assert_eq!(native.create(1), NtStatus::SUCCESS.into_raw());
    assert_eq!(native.write(7), NtStatus::SUCCESS.into_raw());
    assert_eq!(native.write(-1), NtStatus::INVALID_PARAMETER.into_raw());
    native.info.WriteToEndOfFile = 1;
    assert_eq!(native.write(-1), NtStatus::SUCCESS.into_raw());
    assert_eq!(
        *native.shared.handler.written.lock().unwrap(),
        [WritePosition::At(7), WritePosition::End]
    );
    native.close();
}

#[test]
fn a_removal_can_be_requested_and_canceled() {
    let mut native = Native::new();
    assert_eq!(native.create(1), NtStatus::SUCCESS.into_raw());
    assert_eq!(native.delete(), [NtStatus::SUCCESS.into_raw(); 2]);
    native.info.DeletePending = 1;
    assert_eq!(native.delete(), [NtStatus::CANNOT_DELETE.into_raw(); 2]);
    native.close();
}

/// WORKAROUND(dokan-dev/dokany#1725): remove this test with the workaround.
#[test]
fn a_denied_open_for_a_removal_has_another_status() {
    let other = u16cstr!("\\other");
    for (access, expected) in [
        (AccessRights::READ_DATA, NtStatus::ACCESS_DENIED),
        (AccessRights::DELETE, NtStatus::CANNOT_DELETE),
        (
            AccessRights::DELETE | AccessRights::READ_DATA,
            NtStatus::CANNOT_DELETE,
        ),
    ] {
        let status = Native::new().open(other, 1, access.bits());
        assert_eq!(status, expected.into_raw(), "{access:?}");
    }
}

#[test]
#[expect(unsafe_code, reason = "the test makes the records of a call")]
fn a_request_states_what_it_can_open_and_create() {
    use CreateDisposition as D;
    use EntryKind::{Directory, File};

    let mut native = Native::new();
    // SAFETY: The record holds only integers and raw pointers.
    let security: DOKAN_IO_SECURITY_CONTEXT = unsafe { MaybeUninit::zeroed().assume_init() };
    // SAFETY: The record is valid, and only this test uses it.
    let info = unsafe { OperationInfo::new(native.info()) };
    let request = |disposition, options| CreateFileRequest {
        path: PATH,
        security: SecurityContext::new(&security),
        desired_access: AccessRights::empty(),
        file_attributes: FileAttributes::empty(),
        share_access: ShareAccess::empty(),
        disposition,
        options,
        info: &info,
    };
    let any = CreateOptions::empty();
    let directory = CreateOptions::DIRECTORY_FILE;
    let not_directory = CreateOptions::NON_DIRECTORY_FILE;

    for (disposition, options, kind, expected) in [
        (D::Open, any, File, Ok(())),
        (D::Open, any, Directory, Ok(())),
        (D::Open, directory, Directory, Ok(())),
        (D::Open, directory, File, Err(NtStatus::NOT_A_DIRECTORY)),
        (
            D::Open,
            not_directory,
            Directory,
            Err(NtStatus::FILE_IS_A_DIRECTORY),
        ),
        (D::Create, any, File, Err(NtStatus::OBJECT_NAME_COLLISION)),
        (D::OverwriteIf, any, File, Ok(())),
        (
            D::Supersede,
            any,
            Directory,
            Err(NtStatus::INVALID_PARAMETER),
        ),
    ] {
        let found = request(disposition, options).check_existing(kind);
        assert_eq!(found, expected, "{disposition:?} {options:?} {kind:?}");
    }
    for (disposition, options, expected) in [
        (D::Open, any, Err(NtStatus::OBJECT_NAME_NOT_FOUND)),
        (D::Overwrite, any, Err(NtStatus::OBJECT_NAME_NOT_FOUND)),
        (D::Create, any, Ok(File)),
        (D::Supersede, any, Ok(File)),
        (D::OpenIf, directory, Ok(Directory)),
        (D::OverwriteIf, directory, Err(NtStatus::INVALID_PARAMETER)),
    ] {
        let found = request(disposition, options).check_missing();
        assert_eq!(found, expected, "{disposition:?} {options:?}");
    }
}
