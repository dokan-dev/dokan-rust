//! Tests that open, read, write, move and remove a file.

use std::{
    fs,
    io::{Read, Write},
};

use dokan::WritePosition;
use dokan_sys::win32::{
    FILE_DISALLOW_EXCLUSIVE, FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_SYNCHRONOUS_IO_NONALERT,
    FILE_WRITE_THROUGH,
};
use windows_sys::Win32::{
    Foundation::{ERROR_ACCESS_DENIED, ERROR_INTERNAL_ERROR},
    Storage::FileSystem::{FILE_ALL_ACCESS, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ},
};

use crate::{
    handler::HandlerSignal,
    harness::with_test_drive,
    win32::{self, has_code, open_file, open_without_access, wide},
};

#[test]
fn a_panic_in_the_handler_becomes_an_error() {
    with_test_drive(|_| {
        let error = open_without_access("Z:\\test_panic").unwrap_err();
        assert!(has_code(&error, ERROR_INTERNAL_ERROR), "{error}");
    });
}

#[test]
fn can_create_file() {
    with_test_drive(|context| {
        drop(open_file("Z:\\test_create_file"));
        let options = FILE_WRITE_THROUGH | FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE;
        let expected = |options| {
            HandlerSignal::CreateFile(
                FILE_ALL_ACCESS,
                FILE_ATTRIBUTE_NORMAL,
                FILE_SHARE_READ,
                FILE_OPEN,
                options,
            )
        };
        let signal = context.signal();
        // `CreateFileW` of newer Windows versions adds the last option.
        assert!(
            signal == expected(options) || signal == expected(options | FILE_DISALLOW_EXCLUSIVE),
            "{signal:?}"
        );
    });
}

#[test]
fn can_close_file() {
    with_test_drive(|context| {
        drop(open_file("Z:\\test_close_file"));
        assert_eq!(context.signal(), HandlerSignal::Cleanup);
        assert_eq!(context.signal(), HandlerSignal::CloseFile);
        assert_eq!(context.signal(), HandlerSignal::ContextDropped);
    });
}

#[test]
fn can_read_from_and_write_to_file() {
    with_test_drive(|context| {
        let mut file = open_file("Z:\\test_file_io");
        let mut buffer = [0; 255];
        let len = file.read(&mut buffer).unwrap();
        assert_eq!(&buffer[..len], b"test data");
        assert_eq!(context.signal(), HandlerSignal::ReadFile(0, buffer.len()));

        assert_eq!(file.write(&buffer[..len]).unwrap(), len);
        assert_eq!(
            context.signal(),
            HandlerSignal::WriteFile(WritePosition::At(len as u64), buffer[..len].to_vec())
        );
        file.sync_all().unwrap();
        assert_eq!(context.signal(), HandlerSignal::FlushFileBuffers);
    });
}

#[test]
fn can_delete_file() {
    with_test_drive(|context| {
        win32::delete_file("Z:\\test_delete_file").unwrap();
        assert_eq!(context.signal(), HandlerSignal::CheckDelete(false));
    });
}

#[test]
fn can_delete_directory() {
    with_test_drive(|context| {
        win32::remove_directory("Z:\\test_delete_directory").unwrap();
        assert_eq!(context.signal(), HandlerSignal::CheckDelete(true));
    });
}

#[test]
fn can_move_file() {
    with_test_drive(|context| {
        for replace in [true, false] {
            win32::move_file("Z:\\test_move_file", "Z:\\test_move_file_new", replace).unwrap();
            assert_eq!(
                context.signal(),
                HandlerSignal::MoveFile(wide("\\test_move_file_new"), replace)
            );
        }
    });
}

/// std renames with `FILE_RENAME_POSIX_SEMANTICS`, for which the driver sends
/// 3 and not 1.
#[test]
fn a_posix_rename_replaces() {
    with_test_drive(|context| {
        fs::rename("Z:\\test_move_file", "Z:\\test_move_file_new").unwrap();
        assert_eq!(
            context.signal(),
            HandlerSignal::MoveFile(wide("\\test_move_file_new"), true)
        );
    });
}

#[test]
fn can_set_end_of_file() {
    with_test_drive(|context| {
        let file = open_file("Z:\\test_set_end_of_file");
        win32::set_valid_data(&file, i64::MAX).unwrap();
        assert_eq!(
            context.signal(),
            HandlerSignal::SetEndOfFile(i64::MAX as u64)
        );
    });
}

#[test]
fn can_set_allocation_size() {
    with_test_drive(|context| {
        let file = open_file("Z:\\test_set_allocation_size");
        let size: u32 = 42;
        let offset = i64::from(size) + (i64::from(size) << 32);
        win32::set_end_of_file(&file, offset).unwrap();
        assert_eq!(
            context.signal(),
            HandlerSignal::SetAllocationSize(u64::from(size) + (u64::from(size) << 32))
        );
    });
}

#[test]
fn can_lock_unlock_file() {
    with_test_drive(|context| {
        let file = open_file("Z:\\test_lock_unlock_file");
        win32::lock_and_unlock(&file, 0, 1).unwrap();
        assert_eq!(context.signal(), HandlerSignal::LockFile(0, 1));
        assert_eq!(context.signal(), HandlerSignal::UnlockFile(0, 1));
    });
}

#[test]
#[ignore = "waits longer than the timeout of the driver"]
fn can_reset_timeout() {
    with_test_drive(|_| {
        open_without_access("Z:\\test_reset_timeout").unwrap();
    });
}

/// Dokany 2.3.1 reports success here if it gets `ACCESS_DENIED` and can open the
/// parent directory (dokan-dev/dokany#1725). Keep this test without the workaround.
#[test]
fn a_denied_open_for_a_removal_does_not_open_the_parent() {
    with_test_drive(|_| {
        for path in ["Z:\\test_denied", "Z:\\test_find_files\\test_denied"] {
            let error = win32::open_to_delete(path).unwrap_err();
            assert!(has_code(&error, ERROR_ACCESS_DENIED), "{error}");
        }
    });
}
