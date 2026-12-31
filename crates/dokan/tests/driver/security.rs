//! Tests of the security descriptors and of the token of the caller.

use windows_sys::Win32::{
    Foundation::ERROR_INSUFFICIENT_BUFFER, Security::OWNER_SECURITY_INFORMATION,
};

use crate::{
    handler::HandlerSignal,
    harness::with_test_drive,
    win32::{self, User, descriptor_owner, has_code, len_u32, open_file, owner_descriptor},
};

#[test]
fn can_get_file_security() {
    with_test_drive(|context| {
        let path = "Z:\\test_get_file_security";
        let expected = owner_descriptor();
        let (len, result) = win32::file_owner(path, &mut []);
        assert!(has_code(&result.unwrap_err(), ERROR_INSUFFICIENT_BUFFER));
        assert_eq!(
            context.signal(),
            HandlerSignal::GetFileSecurity(OWNER_SECURITY_INFORMATION, 0)
        );

        let mut descriptor = vec![0; len as usize];
        let (written, result) = win32::file_owner(path, &mut descriptor);
        result.unwrap();
        assert_eq!(written, len);
        assert_eq!(
            context.signal(),
            HandlerSignal::GetFileSecurity(OWNER_SECURITY_INFORMATION, len)
        );
        assert_eq!(descriptor, expected.as_bytes());
    });
}

#[test]
fn can_get_file_security_overflow() {
    with_test_drive(|_| {
        let (len, result) = win32::file_owner("Z:\\test_get_file_security_overflow", &mut []);
        assert_eq!(len, 1);
        assert!(has_code(&result.unwrap_err(), ERROR_INSUFFICIENT_BUFFER));
    });
}

#[test]
fn can_set_file_security() {
    with_test_drive(|context| {
        let descriptor = owner_descriptor();
        win32::set_file_owner("Z:\\test_set_file_security", &descriptor).unwrap();
        let (owner, is_default) = descriptor_owner(descriptor.as_bytes());
        assert_eq!(
            context.signal(),
            HandlerSignal::SetFileSecurity(
                len_u32(descriptor.len()),
                OWNER_SECURITY_INFORMATION,
                owner,
                is_default
            )
        );
    });
}

#[test]
fn can_open_requester_token() {
    with_test_drive(|context| {
        drop(open_file("Z:\\test_open_requester_token"));
        let HandlerSignal::OpenRequesterToken(user) = context.signal() else {
            panic!("unexpected signal");
        };
        assert!(user.is_same(&User::current()));
    });
}
