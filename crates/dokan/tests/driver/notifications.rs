//! Tests of the notifications about changes that the handler reports.

use dokan::{notify_create, notify_delete, notify_rename, notify_update, notify_xattr_update};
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
        let instance = context.instance();

        assert!(notify_create(&instance, wide("Z:\\created"), false));
        expect(&[(FILE_ACTION_ADDED, "created")]);
        assert!(notify_delete(&instance, wide("Z:\\deleted"), false));
        expect(&[(FILE_ACTION_REMOVED, "deleted")]);
        assert!(notify_update(&instance, wide("Z:\\updated")));
        expect(&[(FILE_ACTION_MODIFIED, "updated")]);
        assert!(notify_xattr_update(&instance, wide("Z:\\xattr")));
        expect(&[(FILE_ACTION_MODIFIED, "xattr")]);
        let (old, new) = (wide("Z:\\old"), wide("Z:\\new"));
        assert!(notify_rename(&instance, old, new, false, true));
        expect(&[
            (FILE_ACTION_RENAMED_OLD_NAME, "old"),
            (FILE_ACTION_RENAMED_NEW_NAME, "new"),
        ]);
    });
}
