//! The mount of the test filesystem.

use std::{
    cell::RefCell,
    fs,
    sync::{
        Mutex, PoisonError,
        mpsc::{self, Receiver},
    },
    thread,
    time::{Duration, Instant},
};

use dokan::{
    FileSystemHandle, FileSystemMounter, MountFlags, MountOptions, get_driver_version, init,
    shutdown, unmount,
};

use crate::{
    handler::{HandlerSignal, TestHandler},
    win32::wide,
};

pub(crate) const MOUNT_POINT: &str = "Z:\\";

/// One test at a time uses the drive letter.
static TEST_DRIVE_LOCK: Mutex<()> = Mutex::new(());

pub(crate) struct TestDriveContext<'a> {
    rx_instance: &'a Receiver<FileSystemHandle>,
    rx_signal: &'a Receiver<HandlerSignal>,
    instance: RefCell<Option<FileSystemHandle>>,
}

impl TestDriveContext<'_> {
    pub(crate) fn signal(&self) -> HandlerSignal {
        self.rx_signal.recv().unwrap()
    }

    pub(crate) fn instance(&self) -> FileSystemHandle {
        self.instance
            .borrow_mut()
            .get_or_insert_with(|| self.rx_instance.recv().unwrap())
            .clone()
    }
}

/// Return whether the driver answers, and print a message if it does not.
pub(crate) fn has_driver() -> bool {
    let has_driver = get_driver_version() != 0;
    if !has_driver {
        eprintln!("SKIPPED: this test needs the Dokany driver, which is not installed");
    }
    has_driver
}

/// Set `DOKAN_CONSOLE_DEBUG_LOG=1` to print the messages of Dokany.
pub(crate) fn test_flags() -> MountFlags {
    let mut flags =
        MountFlags::CURRENT_SESSION | MountFlags::FILELOCK_USER_MODE | MountFlags::ALT_STREAM;
    if std::env::var_os("DOKAN_CONSOLE_DEBUG_LOG").is_some_and(|value| value != "0") {
        flags |= MountFlags::DEBUG | MountFlags::STDERR;
    }
    flags
}

/// Wait until Windows sends requests for the drive letter to the volume.
///
/// Dokany calls `mounted` before that. For some milliseconds after a quick
/// unmount and mount, an open fails with `ERROR_INVALID_PARAMETER`.
fn wait_until_ready() {
    let deadline = Instant::now() + Duration::from_secs(10);
    while let Err(error) = fs::metadata(MOUNT_POINT) {
        assert!(Instant::now() < deadline, "the drive is not ready: {error}");
        thread::sleep(Duration::from_millis(10));
    }
}

/// Mount the test filesystem, run `scope`, and unmount it.
///
/// Without a driver, the function prints a message and does not run `scope`.
pub(crate) fn with_test_drive(scope: impl FnOnce(TestDriveContext<'_>)) {
    if !has_driver() {
        return;
    }
    let _guard = TEST_DRIVE_LOCK
        .lock()
        .unwrap_or_else(PoisonError::into_inner);

    init();
    // A failed test can leave the drive mounted.
    let _ = unmount(wide(MOUNT_POINT));

    let (tx_instance, rx_instance) = mpsc::sync_channel(1);
    let (tx_signal, rx_signal) = mpsc::sync_channel(1024);
    let drive_thread = thread::spawn(move || {
        let options = MountOptions {
            single_thread: true,
            flags: test_flags(),
            timeout: Duration::from_secs(15),
            allocation_unit_size: 1024,
            sector_size: 1024,
            ..Default::default()
        };
        let handler = TestHandler::new(tx_signal);
        let volume = FileSystemMounter::new(handler, wide(MOUNT_POINT), options)
            .mount()
            .unwrap();
        tx_instance.send(volume.instance()).unwrap();
        drop(volume);
    });
    assert_eq!(rx_signal.recv().unwrap(), HandlerSignal::Mounted);
    wait_until_ready();

    scope(TestDriveContext {
        rx_signal: &rx_signal,
        rx_instance: &rx_instance,
        instance: RefCell::new(None),
    });

    assert!(unmount(wide(MOUNT_POINT)));
    assert_eq!(rx_signal.recv().unwrap(), HandlerSignal::Unmounted);
    drive_thread.join().unwrap();
    shutdown();
}
