//! Tests of the volume and of the list of mount points.

use std::sync::mpsc;

use dokan::{DeviceType, FileSystemMountError, FileSystemMounter, MountOptions, list_mount_points};
use windows_sys::Win32::System::SystemServices::{
    FILE_CASE_PRESERVED_NAMES, FILE_CASE_SENSITIVE_SEARCH, FILE_NAMED_STREAMS, FILE_UNICODE_ON_DISK,
};

use crate::{
    handler::TestHandler,
    harness::{MOUNT_POINT, has_driver, with_test_drive},
    win32::{self, Volume, wide},
};

#[test]
fn can_retrieve_volume_information() {
    with_test_drive(|_| {
        assert_eq!(
            win32::volume_information(MOUNT_POINT).unwrap(),
            Volume {
                name: "Test Drive".to_owned(),
                serial_number: 1,
                max_component_length: 255,
                flags: FILE_CASE_PRESERVED_NAMES
                    | FILE_CASE_SENSITIVE_SEARCH
                    | FILE_UNICODE_ON_DISK
                    | FILE_NAMED_STREAMS,
                fs_name: "TESTFS".to_owned(),
            }
        );
    });
}

#[test]
fn can_retrieve_disk_space() {
    with_test_drive(|_| {
        assert_eq!(
            win32::disk_space(MOUNT_POINT).unwrap(),
            [512 * 1024, 2 * 1024 * 1024, 1024 * 1024]
        );
    });
}

#[test]
fn supports_null_ptrs() {
    with_test_drive(|_| win32::query_volume_without_results(MOUNT_POINT).unwrap());
}

/// Return whether `name` is `\Device\Volume{GUID}` with a lowercase GUID.
fn is_volume_device(name: &str) -> bool {
    let guid = name
        .strip_prefix("\\Device\\Volume{")
        .and_then(|rest| rest.strip_suffix('}'));
    let is_digit = |byte: u8| matches!(byte, b'0'..=b'9' | b'a'..=b'f');
    guid.is_some_and(|guid| {
        guid.split('-').map(str::len).eq([8, 4, 4, 4, 12])
            && guid.bytes().all(|byte| byte == b'-' || is_digit(byte))
    })
}

#[test]
fn can_list_mount_points_for_mounted_filesystem() {
    with_test_drive(|_| {
        let mount_points = list_mount_points(false).unwrap();
        let info = mount_points
            .iter()
            .find(|info| info.mount_point == Some(wide("\\DosDevices\\Z:").as_ref()))
            .expect("the list holds the test drive");
        assert_eq!(info.device_type, DeviceType::Disk);
        assert_eq!(info.unc_name, None);
        let device = info.device_name.to_string_lossy();
        assert!(is_volume_device(&device), "{device}");
        assert_eq!(info.session_id, win32::current_session().unwrap());
    });
}

#[test]
fn invalid_mount_point_fails() {
    if !has_driver() {
        return;
    }
    let (tx, _rx) = mpsc::sync_channel(1);
    let result =
        FileSystemMounter::new(TestHandler::new(tx), wide("0"), MountOptions::default()).mount();
    assert!(matches!(result, Err(FileSystemMountError::Mount)));
}
