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

use super::Callbacks;
use crate::{
    CreateFileInfo, CreateFileRequest, FileSystemHandler, FileTimeOperation, OperationInfo,
    OperationResult, status,
};

const PATH: &U16CStr = u16cstr!("\\file");

/// A handler that records what it gets.
#[derive(Default)]
struct Recorder {
    replaced: Mutex<Vec<bool>>,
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
        _request: &CreateFileRequest<'_, Self>,
    ) -> OperationResult<CreateFileInfo<Context>> {
        Ok(CreateFileInfo {
            context: Context(Arc::clone(&self.dropped)),
            is_dir: false,
            new_file_created: false,
        })
    }

    fn close_file(&self, _path: &U16CStr, _info: &OperationInfo<'_, Self>, _context: &Context) {
        panic!("test close panic");
    }

    fn read_file(
        &self,
        _path: &U16CStr,
        offset: u64,
        buffer: &mut [u8],
        _info: &OperationInfo<'_, Self>,
        _context: &Context,
    ) -> OperationResult<u32> {
        assert!(buffer.iter().all(|byte| *byte == 0));
        // The offset selects the count, which can be larger than the buffer.
        u32::try_from(offset).map_err(|_| status::INVALID_PARAMETER)
    }

    fn set_file_time(
        &self,
        _path: &U16CStr,
        _creation: FileTimeOperation,
        _last_access: FileTimeOperation,
        _last_write: FileTimeOperation,
        _info: &OperationInfo<'_, Self>,
        _context: &Context,
    ) -> OperationResult<()> {
        Ok(())
    }

    fn move_file(
        &self,
        _path: &U16CStr,
        _new_path: &U16CStr,
        replace_if_existing: bool,
        _info: &OperationInfo<'_, Self>,
        _context: &Context,
    ) -> OperationResult<()> {
        self.replaced.lock().unwrap().push(replace_if_existing);
        Ok(())
    }
}

/// The records that Dokany owns during a call.
struct Native {
    handler: Box<Recorder>,
    options: Box<DOKAN_OPTIONS>,
    info: DOKAN_FILE_INFO,
}

impl Native {
    fn new() -> Self {
        let handler = Box::<Recorder>::default();
        // SAFETY: Both records hold only integers, arrays and raw pointers, so
        // zero bytes are valid.
        let (mut options, info) = unsafe {
            (
                Box::new(MaybeUninit::<DOKAN_OPTIONS>::zeroed().assume_init()),
                MaybeUninit::<DOKAN_FILE_INFO>::zeroed().assume_init(),
            )
        };
        options.GlobalContext = ptr::from_ref(&*handler).expose_provenance() as u64;
        Self {
            handler,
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
        // SAFETY: The record holds only integers and raw pointers.
        let mut security: DOKAN_IO_SECURITY_CONTEXT =
            unsafe { MaybeUninit::zeroed().assume_init() };
        // SAFETY: Each pointer is valid for the call, and `info` names the
        // handler of this type.
        unsafe {
            Callbacks::<Recorder>::create_file(
                PATH.as_ptr(),
                &raw mut security,
                0,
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
    assert_eq!(native.create(1), status::SUCCESS.into_raw());
    // 3 is FILE_RENAME_REPLACE_IF_EXISTS | FILE_RENAME_POSIX_SEMANTICS.
    for flag in [0, 1, 3, -1] {
        assert_eq!(native.rename(flag), status::SUCCESS.into_raw());
    }
    assert_eq!(
        *native.handler.replaced.lock().unwrap(),
        [false, true, true, true]
    );
    native.close();
}

#[test]
fn a_context_is_dropped_once_also_after_a_panic() {
    let mut native = Native::new();
    let dropped = Arc::clone(&native.handler.dropped);
    assert_eq!(native.create(1), status::SUCCESS.into_raw());
    // A second create on the same file object replaces the context.
    assert_eq!(native.create(1), status::SUCCESS.into_raw());
    assert_eq!(dropped.load(Ordering::Relaxed), 1);
    native.close();
    assert_eq!(dropped.load(Ordering::Relaxed), 2);
    native.close();
    assert_eq!(dropped.load(Ordering::Relaxed), 2);
    assert_eq!(native.rename(1), status::INVALID_HANDLE.into_raw());
}

#[test]
fn an_open_reports_an_existing_file_for_each_disposition_that_can_create() {
    for (disposition, expected) in [
        (0, status::OBJECT_NAME_COLLISION),
        (1, status::SUCCESS),
        (3, status::OBJECT_NAME_COLLISION),
        (4, status::SUCCESS),
        (5, status::OBJECT_NAME_COLLISION),
        (6, status::INVALID_PARAMETER),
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
    assert_eq!(native.create(1), status::SUCCESS.into_raw());
    assert_eq!(native.read(16), (status::SUCCESS.into_raw(), 16));
    assert_eq!(native.read(17), (status::INVALID_PARAMETER.into_raw(), 0));
    assert_eq!(native.read(-1), (status::INVALID_PARAMETER.into_raw(), 0));
    native.close();
}

#[test]
fn a_time_outside_the_range_is_an_invalid_parameter() {
    let mut native = Native::new();
    assert_eq!(native.create(1), status::SUCCESS.into_raw());
    for (high, expected) in [
        (0x01D0_0000, status::SUCCESS),
        (0x8000_0000, status::INVALID_PARAMETER),
    ] {
        let time = FILETIME {
            dwLowDateTime: 5,
            dwHighDateTime: high,
        };
        assert_eq!(native.set_creation_time(time), expected.into_raw());
    }
    native.close();
}
