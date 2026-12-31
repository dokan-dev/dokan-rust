//! Tests of the volume and of the list of mount points.

use std::{
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::Duration,
};

use dokan::{
    DeviceType, FileSystemHandler, MountError, MountOptions, RequestError, VolumeHandle,
    mount_points, unmount,
};
use windows_sys::Win32::System::SystemServices::{
    FILE_CASE_PRESERVED_NAMES, FILE_CASE_SENSITIVE_SEARCH, FILE_NAMED_STREAMS, FILE_UNICODE_ON_DISK,
};

use crate::{
    handler::{HandlerSignal, TestHandler},
    harness::{MOUNT_POINT, has_driver, lock_drives, with_test_drive},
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
        let info = mount_points()
            .into_iter()
            .find(|info| info.mount_point == Some(wide("\\DosDevices\\Z:")))
            .expect("the list holds the test drive");
        assert_eq!(info.device_type, DeviceType::Disk);
        assert_eq!(info.unc_name, None);
        let device = info.device_name.to_string_lossy();
        assert!(is_volume_device(&device), "{device}");
        assert_eq!(info.session_id, win32::current_session().ok());
    });
}

#[test]
fn invalid_mount_point_fails() {
    if !has_driver() {
        return;
    }
    let (sender, _signals) = mpsc::sync_channel(1);
    let result = MountOptions::new().mount(TestHandler::new(sender), "0");
    assert_eq!(result.unwrap_err(), MountError::Mount);
}

#[test]
fn a_volume_serves_until_an_unmount() {
    if !has_driver() {
        return;
    }
    let _guard = lock_drives();
    let (sender, signals) = mpsc::sync_channel(16);
    let volume = MountOptions::new()
        .mount(TestHandler::new(sender), "Y:\\")
        .unwrap();
    let handle = volume.handle();
    assert!(!volume.wait_timeout(Duration::from_millis(10)));
    let server = thread::spawn(move || volume.wait());
    assert!(handle.is_mounted());
    unmount("Y:\\").unwrap();
    server.join().unwrap();
    assert_eq!(handle.unmount(), Err(RequestError::NotMounted));
    assert_eq!(
        handle.notify_updated("\\file"),
        Err(RequestError::NotMounted)
    );
    assert!(
        signals
            .iter()
            .any(|signal| signal == HandlerSignal::Unmounted)
    );
}

#[test]
fn a_handle_unmounts_its_volume() {
    if !has_driver() {
        return;
    }
    let _guard = lock_drives();
    let (sender, _signals) = mpsc::sync_channel(16);
    let volume = MountOptions::new()
        .mount(TestHandler::new(sender), "Y:")
        .unwrap();
    assert_eq!(volume.mount_point().to_string_lossy(), "Y:");
    let handle = volume.handle();
    let stopper = thread::spawn(move || handle.unmount());
    assert!(volume.wait_timeout(Duration::from_secs(30)));
    stopper.join().unwrap().unwrap();
    assert!(!volume.is_mounted());
}

/// A handler that can notify its own volume, and that reports its drop.
struct Notifier {
    _volume: Arc<OnceLock<VolumeHandle>>,
    dropped: Arc<AtomicBool>,
}

impl FileSystemHandler for Notifier {
    type Context = ();
}

impl Drop for Notifier {
    fn drop(&mut self) {
        self.dropped.store(true, Ordering::SeqCst);
    }
}

#[test]
fn a_handler_with_a_handle_of_its_volume_is_dropped() {
    if !has_driver() {
        return;
    }
    let _guard = lock_drives();
    let own_handle = Arc::new(OnceLock::new());
    let dropped = Arc::new(AtomicBool::new(false));
    let handler = Notifier {
        _volume: Arc::clone(&own_handle),
        dropped: Arc::clone(&dropped),
    };
    let volume = MountOptions::new().mount(handler, "Y:\\").unwrap();
    let handle = volume.handle();
    own_handle.set(volume.handle()).unwrap();
    assert!(!dropped.load(Ordering::SeqCst));

    volume.unmount();
    assert!(dropped.load(Ordering::SeqCst));
    assert_eq!(
        handle.notify_updated("\\file"),
        Err(RequestError::NotMounted)
    );
}
