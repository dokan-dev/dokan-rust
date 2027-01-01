//! The mount of the test filesystem.

use std::{
    fs,
    sync::{
        Mutex, MutexGuard, PoisonError,
        mpsc::{self, Receiver},
    },
    thread,
    time::{Duration, Instant},
};

use dokan::{
    FileSystemHandler, MountFlags, MountOptions, MountedVolume, VolumeHandle, driver_version,
    unmount,
};

use crate::handler::{HandlerSignal, TestHandler};

pub(crate) const MOUNT_POINT: &str = "Z:\\";

/// Wait until no other test of this process has a volume.
fn lock_drives() -> MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock().unwrap_or_else(PoisonError::into_inner)
}

pub(crate) struct TestDriveContext {
    signals: Receiver<HandlerSignal>,
    volume: MountedVolume,
}

impl TestDriveContext {
    pub(crate) fn signal(&self) -> HandlerSignal {
        self.signals
            .recv_timeout(Duration::from_secs(30))
            .expect("the handler reports a call")
    }

    pub(crate) fn handle(&self) -> VolumeHandle {
        self.volume.handle()
    }
}

/// Return whether the driver answers, and print a message if it does not.
///
/// Set `DOKAN_REQUIRE_DRIVER=1` to fail without a driver, for example in CI.
pub(crate) fn has_driver() -> bool {
    let has_driver = driver_version().is_some();
    if !has_driver {
        let is_required =
            std::env::var_os("DOKAN_REQUIRE_DRIVER").is_some_and(|value| value != "0");
        assert!(!is_required, "the Dokany driver does not answer");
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
pub(crate) fn wait_until_ready(root: &str) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while let Err(error) = fs::metadata(root) {
        assert!(Instant::now() < deadline, "the drive is not ready: {error}");
        thread::sleep(Duration::from_millis(10));
    }
}

/// Mount a volume, and keep the other tests of this process from the drives.
///
/// Without a driver, the function prints a message and returns `None`.
pub(crate) fn mount(
    options: MountOptions,
    handler: impl FileSystemHandler,
    mount_point: &str,
) -> Option<(MutexGuard<'static, ()>, MountedVolume)> {
    if !has_driver() {
        return None;
    }
    let guard = lock_drives();
    // A killed test can leave the drive mounted.
    let _ = unmount(mount_point);
    let volume = options.mount(handler, mount_point).unwrap();
    Some((guard, volume))
}

/// Mount the test filesystem, run `scope`, and unmount it.
///
/// Without a driver, the function prints a message and does not run `scope`.
pub(crate) fn with_test_drive(scope: impl FnOnce(&TestDriveContext)) {
    let (sender, signals) = mpsc::sync_channel(1024);
    let options = MountOptions::new()
        .single_thread(true)
        .flags(test_flags())
        .timeout(Duration::from_secs(15))
        .allocation_unit_size(1024)
        .sector_size(1024);
    let Some((_guard, volume)) = mount(options, TestHandler::new(sender), MOUNT_POINT) else {
        return;
    };
    let context = TestDriveContext { signals, volume };
    assert_eq!(context.signal(), HandlerSignal::Mounted);
    wait_until_ready(MOUNT_POINT);

    scope(&context);

    let TestDriveContext { signals, volume } = context;
    let handle = volume.handle();
    assert!(handle.is_mounted());
    drop(volume);
    assert!(!handle.is_mounted());
    assert_eq!(signals.recv().unwrap(), HandlerSignal::Unmounted);
}
