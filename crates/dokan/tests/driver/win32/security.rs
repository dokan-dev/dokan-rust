//! Tokens, and the owners of files and descriptors.

use std::{
    io,
    os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle},
    ptr,
};

use widestring::U16CStr;
use windows_sys::Win32::{
    Foundation::{ERROR_INSUFFICIENT_BUFFER, FALSE, LocalFree},
    Security::{
        Authorization::ConvertSidToStringSidW, EqualSid, GetFileSecurityW,
        GetSecurityDescriptorOwner, GetTokenInformation, InitializeSecurityDescriptor,
        MakeSelfRelativeSD, OWNER_SECURITY_INFORMATION, SECURITY_DESCRIPTOR, SetFileSecurityW,
        SetSecurityDescriptorOwner, TOKEN_QUERY, TOKEN_USER, TokenUser,
    },
    System::{
        SystemServices::SECURITY_DESCRIPTOR_REVISION,
        Threading::{GetCurrentProcess, OpenProcessToken},
    },
};

use super::{AlignedBuffer, check, has_code, len_u32, wide};

/// The user of a token.
#[derive(Debug, Clone, Eq, PartialEq)]
pub(crate) struct User(AlignedBuffer);

impl User {
    #[expect(unsafe_code, reason = "std has no function for a token")]
    pub(crate) fn of_token(token: BorrowedHandle<'_>) -> Self {
        let token = token.as_raw_handle();
        let mut len = 0;
        // SAFETY: The token is open. A length of zero asks for the size.
        let sized = check(unsafe {
            GetTokenInformation(token, TokenUser, ptr::null_mut(), 0, &raw mut len)
        });
        assert!(has_code(&sized.unwrap_err(), ERROR_INSUFFICIENT_BUFFER));
        let mut user = AlignedBuffer::zeroed(len as usize);
        // SAFETY: The token is open, and the buffer has the length `len`.
        check(unsafe {
            GetTokenInformation(token, TokenUser, user.as_mut_ptr(), len, &raw mut len)
        })
        .expect("get the user of the token");
        assert_eq!(len as usize, user.len());
        Self(user)
    }

    /// Return the user of this process.
    #[expect(unsafe_code, reason = "std has no function for a token")]
    pub(crate) fn current() -> Self {
        let mut token = ptr::null_mut();
        // SAFETY: The pseudo handle of the process needs no close.
        check(unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) })
            .expect("open the token of the process");
        // SAFETY: The function above opened the token, and nothing else owns
        // it.
        let token = unsafe { OwnedHandle::from_raw_handle(token) };
        Self::of_token(token.as_handle())
    }

    #[expect(unsafe_code, reason = "Windows wrote the record")]
    fn record(&self) -> TOKEN_USER {
        // SAFETY: `GetTokenInformation` filled the aligned buffer with this
        // record.
        unsafe { self.0.as_ptr::<TOKEN_USER>().read() }
    }

    #[expect(unsafe_code, reason = "Windows compares the SIDs")]
    pub(crate) fn is_same(&self, other: &Self) -> bool {
        let (this, other) = (self.record().User, other.record().User);
        // SAFETY: Both SIDs are in the buffers that the values borrow.
        let same_sid = unsafe { EqualSid(this.Sid, other.Sid) } != FALSE;
        same_sid && this.Attributes == other.Attributes
    }
}

/// Create a self-relative descriptor that holds the current user as the owner.
#[expect(unsafe_code, reason = "Windows builds the descriptor in a buffer")]
pub(crate) fn owner_descriptor() -> AlignedBuffer {
    let user = User::current();
    let mut absolute = SECURITY_DESCRIPTOR::default();
    let descriptor = (&raw mut absolute).cast();
    // SAFETY: `descriptor` names `absolute`, and the SID is in `user`.
    unsafe {
        check(InitializeSecurityDescriptor(
            descriptor,
            SECURITY_DESCRIPTOR_REVISION,
        ))
        .expect("initialize the descriptor");
        check(SetSecurityDescriptorOwner(
            descriptor,
            user.record().User.Sid,
            FALSE,
        ))
        .expect("set the owner");
    }
    let mut len = 0;
    // SAFETY: The descriptor is valid. A length of zero asks for the size.
    let sized = check(unsafe { MakeSelfRelativeSD(descriptor, ptr::null_mut(), &raw mut len) });
    assert!(has_code(&sized.unwrap_err(), ERROR_INSUFFICIENT_BUFFER));
    let mut relative = AlignedBuffer::zeroed(len as usize);
    // SAFETY: The buffer has the length `len`.
    check(unsafe { MakeSelfRelativeSD(descriptor, relative.as_mut_ptr(), &raw mut len) })
        .expect("copy the descriptor");
    assert_eq!(len as usize, relative.len());
    relative
}

/// Return the owner of a valid self-relative descriptor, and whether the owner
/// is a default.
#[expect(unsafe_code, reason = "Windows reads the descriptor")]
pub(crate) fn descriptor_owner(descriptor: &[u8]) -> (String, bool) {
    let (mut sid, mut is_default) = (ptr::null_mut(), FALSE);
    let mut text = ptr::null_mut();
    // SAFETY: The tests pass only descriptors that Windows made or checked.
    // The SID is inside the descriptor.
    unsafe {
        check(GetSecurityDescriptorOwner(
            descriptor.as_ptr().cast_mut().cast(),
            &raw mut sid,
            &raw mut is_default,
        ))
        .expect("get the owner");
        check(ConvertSidToStringSidW(sid, &raw mut text)).expect("convert the SID");
        let owner = U16CStr::from_ptr_str(text).to_string_lossy();
        assert!(LocalFree(text.cast()).is_null());
        (owner, is_default != FALSE)
    }
}

/// Copy the owner of a file to `buffer`, and return the length that it needs.
#[expect(unsafe_code, reason = "std has no function for security")]
pub(crate) fn file_owner(path: &str, buffer: &mut [u8]) -> (u32, io::Result<()>) {
    let mut len = 0;
    // SAFETY: The path is terminated, and the buffer has the stated length.
    let result = check(unsafe {
        GetFileSecurityW(
            wide(path).as_ptr(),
            OWNER_SECURITY_INFORMATION,
            buffer.as_mut_ptr().cast(),
            len_u32(buffer.len()),
            &raw mut len,
        )
    });
    (len, result)
}

#[expect(unsafe_code, reason = "std has no function for security")]
pub(crate) fn set_file_owner(path: &str, descriptor: &AlignedBuffer) -> io::Result<()> {
    // SAFETY: The path is terminated, and Windows made the descriptor.
    check(unsafe {
        SetFileSecurityW(
            wide(path).as_ptr(),
            OWNER_SECURITY_INFORMATION,
            descriptor.as_ptr::<u8>().cast_mut().cast(),
        )
    })
}
