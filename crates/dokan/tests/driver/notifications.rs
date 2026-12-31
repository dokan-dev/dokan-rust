//! Tests of the notifications about changes that the handler reports.

use dokan::EntryKind;
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ACTION_ADDED, FILE_ACTION_MODIFIED, FILE_ACTION_REMOVED, FILE_ACTION_RENAMED_NEW_NAME,
    FILE_ACTION_RENAMED_OLD_NAME,
};

use crate::{
    harness::{MOUNT_POINT, with_test_drive},
    win32::{DirectoryChanges, wide},
};

#[test]
fn can_notify() {
    with_test_drive(|context| {
        let mut changes = DirectoryChanges::watch(MOUNT_POINT).unwrap();
        let mut expect = |expected: &[(u32, &str)]| {
            let mut found = Vec::new();
            while found.len() < expected.len() {
                found.extend(changes.wait().unwrap());
            }
            let found: Vec<_> = found
                .iter()
                .map(|(action, name)| (*action, name.as_str()))
                .collect();
            assert_eq!(found, expected);
        };
        let volume = context.handle();
        let file = EntryKind::File;

        volume.notify_created(wide("\\created"), file).unwrap();
        expect(&[(FILE_ACTION_ADDED, "created")]);
        volume.notify_removed(wide("\\removed"), file).unwrap();
        expect(&[(FILE_ACTION_REMOVED, "removed")]);
        volume.notify_updated(wide("\\updated")).unwrap();
        expect(&[(FILE_ACTION_MODIFIED, "updated")]);
        volume.notify_xattr_updated(wide("\\xattr")).unwrap();
        expect(&[(FILE_ACTION_MODIFIED, "xattr")]);
        volume
            .notify_renamed(wide("\\old"), wide("\\new"), file)
            .unwrap();
        expect(&[
            (FILE_ACTION_RENAMED_OLD_NAME, "old"),
            (FILE_ACTION_RENAMED_NEW_NAME, "new"),
        ]);
    });
}
