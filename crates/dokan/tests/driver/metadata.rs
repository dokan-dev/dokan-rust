//! Tests of the attributes, the times, the entries and the streams.

use std::{
    process,
    time::{Duration, UNIX_EPOCH},
};

use dokan::{FileTimeOperation, FileTimes};
use windows_sys::Win32::{
    Foundation::FILETIME,
    Storage::FileSystem::{FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_READONLY},
};

use crate::{
    handler::{HandlerSignal, OperationInfoDump},
    harness::{MOUNT_POINT, test_flags, with_test_drive},
    win32::{self, from_buffer, open_file, wide},
};

/// The Unix epoch in units of 100 ns since the epoch of Windows.
const UNIX_EPOCH_TICKS: u64 = 116_444_736_000_000_000;
const TICKS_PER_SECOND: u64 = 10_000_000;

fn ticks(time: FILETIME) -> u64 {
    u64::from(time.dwLowDateTime) | (u64::from(time.dwHighDateTime) << 32)
}

/// Check the three times that the handler reports for each file.
fn assert_test_times(times: [FILETIME; 3]) {
    let expected = [0, 1, 2].map(|seconds| UNIX_EPOCH_TICKS + seconds * TICKS_PER_SECOND);
    assert_eq!(times.map(ticks), expected);
}

#[test]
fn can_get_file_information() {
    with_test_drive(|_| {
        let file = open_file("Z:\\test_get_file_information");
        let info = win32::file_information(&file).unwrap();
        assert_eq!(info.dwFileAttributes, FILE_ATTRIBUTE_NORMAL);
        assert_test_times([
            info.ftCreationTime,
            info.ftLastAccessTime,
            info.ftLastWriteTime,
        ]);
        assert_eq!(info.dwVolumeSerialNumber, 1);
        assert_eq!((info.nFileSizeHigh, info.nFileSizeLow), (1, 2));
        assert_eq!(info.nNumberOfLinks, 2);
        assert_eq!((info.nFileIndexHigh, info.nFileIndexLow), (2, 3));
    });
}

fn assert_entries(pattern: &str, file_name: &str) {
    let entries = win32::find_files(pattern).unwrap();
    let names: Vec<_> = entries
        .iter()
        .map(|entry| from_buffer(&entry.cFileName))
        .collect();
    assert_eq!(names, [".", "..", file_name]);

    let entry = &entries[2];
    assert_eq!(entry.dwFileAttributes, FILE_ATTRIBUTE_NORMAL);
    assert_test_times([
        entry.ftCreationTime,
        entry.ftLastAccessTime,
        entry.ftLastWriteTime,
    ]);
    assert_eq!((entry.nFileSizeHigh, entry.nFileSizeLow), (1, 2));
    assert_eq!((entry.dwReserved0, entry.dwReserved1), (0, 0));
    assert_eq!(from_buffer(&entry.cAlternateFileName), "");
}

#[test]
fn can_find_files() {
    with_test_drive(|context| {
        assert_entries("Z:\\test_find_files\\*", "test_inner_file");
        assert_entries(
            "Z:\\test_find_files_with_pattern\\*",
            "test_inner_file_with_pattern",
        );
        assert_eq!(
            context.signal(),
            HandlerSignal::FindFilesWithPattern(wide("*"))
        );
    });
}

#[test]
fn can_find_streams() {
    with_test_drive(|_| {
        assert_eq!(
            win32::find_streams("Z:\\test_find_streams").unwrap(),
            [(42, "::$DATA".to_owned())]
        );
    });
}

#[test]
fn can_set_file_attributes() {
    with_test_drive(|context| {
        win32::set_file_attributes("Z:\\test_set_file_attributes", FILE_ATTRIBUTE_READONLY)
            .unwrap();
        assert_eq!(
            context.signal(),
            HandlerSignal::SetFileAttributes(FILE_ATTRIBUTE_NORMAL | FILE_ATTRIBUTE_READONLY)
        );
    });
}

#[test]
fn can_set_file_time() {
    with_test_drive(|context| {
        let file = open_file("Z:\\test_set_file_time");
        let times = [0, 1, 2].map(|seconds| UNIX_EPOCH_TICKS + seconds * TICKS_PER_SECOND);
        win32::set_file_time(&file, times).unwrap();
        assert_eq!(
            context.signal(),
            HandlerSignal::SetFileTime(FileTimes {
                creation: FileTimeOperation::SetTime(UNIX_EPOCH),
                last_access: FileTimeOperation::SetTime(UNIX_EPOCH + Duration::from_secs(1)),
                last_write: FileTimeOperation::SetTime(UNIX_EPOCH + Duration::from_secs(2)),
            })
        );
        win32::set_file_time(&file, [0, u64::MAX, u64::MAX - 1]).unwrap();
        assert_eq!(
            context.signal(),
            HandlerSignal::SetFileTime(FileTimes {
                creation: FileTimeOperation::DontChange,
                last_access: FileTimeOperation::DisableUpdate,
                last_write: FileTimeOperation::ResumeUpdate,
            })
        );
    });
}

#[test]
fn can_get_operation_info() {
    with_test_drive(|context| {
        drop(open_file("Z:\\test_operation_info"));
        assert_eq!(
            context.signal(),
            HandlerSignal::OperationInfo(OperationInfoDump {
                pid: process::id(),
                is_dir: false,
                delete_pending: false,
                paging_io: false,
                synchronous_io: false,
                no_cache: false,
                single_thread: true,
                mount_flags: test_flags(),
                mount_point: Some(wide(MOUNT_POINT)),
                unc_name: None,
                timeout: Duration::from_secs(15),
                allocation_unit_size: 1024,
                sector_size: 1024,
            })
        );
    });
}
