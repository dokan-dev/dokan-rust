//! Security descriptors, and the Windows functions that work on them.

use std::{
    ffi::c_void,
    io, mem,
    os::windows::io::{AsRawHandle, BorrowedHandle},
    ptr,
};

use dokan::{OperationResult, SecurityDescriptorRef, status::STATUS_INVALID_PARAMETER};
use windows_sys::{
    Win32::{
        Foundation::{ERROR_INSUFFICIENT_BUFFER, FALSE, TRUE},
        Security::{
            ACCESS_ALLOWED_ACE, ACL, ACL_REVISION, AddAccessAllowedAceEx, CONTAINER_INHERIT_ACE,
            CreatePrivateObjectSecurity, CreateWellKnownSid, DestroyPrivateObjectSecurity,
            GENERIC_MAPPING, GetPrivateObjectSecurity, GetSecurityDescriptorLength, InitializeAcl,
            InitializeSecurityDescriptor, IsValidSecurityDescriptor, MakeSelfRelativeSD,
            OBJECT_INHERIT_ACE, PSECURITY_DESCRIPTOR, PSID, SECURITY_DESCRIPTOR,
            SECURITY_MAX_SID_SIZE, SEF_AVOID_OWNER_CHECK, SEF_AVOID_PRIVILEGE_CHECK,
            SetPrivateObjectSecurityEx, SetSecurityDescriptorDacl, SetSecurityDescriptorGroup,
            SetSecurityDescriptorOwner, WELL_KNOWN_SID_TYPE, WinAuthenticatedUserSid,
            WinBuiltinAdministratorsSid, WinBuiltinUsersSid, WinLocalSystemSid,
        },
        Storage::FileSystem::{
            DELETE, FILE_ALL_ACCESS, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
        },
        System::{
            Memory::{GetProcessHeap, HeapAlloc, HeapFree},
            SystemServices::SECURITY_DESCRIPTOR_REVISION,
        },
    },
    core::BOOL,
};

static FILE_GENERIC_MAPPING: GENERIC_MAPPING = GENERIC_MAPPING {
    GenericRead: FILE_GENERIC_READ,
    GenericWrite: FILE_GENERIC_WRITE,
    GenericExecute: FILE_GENERIC_EXECUTE,
    GenericAll: FILE_ALL_ACCESS,
};

/// Turn the `BOOL` result of a Windows function into a `Result`.
fn check(result: BOOL) -> io::Result<()> {
    if result == FALSE {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Memory with the alignment that SIDs and ACLs need.
struct AlignedBuffer(Vec<u64>);

impl AlignedBuffer {
    fn zeroed(len: usize) -> Self {
        Self(vec![0; len.div_ceil(mem::size_of::<u64>())])
    }

    fn len(&self) -> usize {
        self.0.len() * mem::size_of::<u64>()
    }

    fn as_mut_ptr<T>(&mut self) -> *mut T {
        self.0.as_mut_ptr().cast()
    }

    /// Return the pointer for a function that only reads the SID.
    fn as_sid(&self) -> PSID {
        self.0.as_ptr().cast_mut().cast()
    }
}

#[expect(unsafe_code, reason = "Windows creates the SID in a buffer")]
fn well_known_sid(kind: WELL_KNOWN_SID_TYPE) -> io::Result<AlignedBuffer> {
    let mut len = SECURITY_MAX_SID_SIZE;
    let mut sid = AlignedBuffer::zeroed(len as usize);
    // SAFETY: The buffer is aligned and has the length that `len` states.
    check(unsafe { CreateWellKnownSid(kind, ptr::null_mut(), sid.as_mut_ptr(), &raw mut len) })?;
    Ok(sid)
}

#[expect(unsafe_code, reason = "Windows builds the ACL in a buffer")]
fn default_dacl() -> io::Result<AlignedBuffer> {
    let flags = CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE;
    let read = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;
    let entries = [
        (WinBuiltinAdministratorsSid, FILE_ALL_ACCESS),
        (WinLocalSystemSid, FILE_ALL_ACCESS),
        (WinAuthenticatedUserSid, read | FILE_GENERIC_WRITE | DELETE),
        (WinBuiltinUsersSid, read),
    ];
    // The size counts the largest SID for each entry.
    let entry_len = mem::size_of::<ACCESS_ALLOWED_ACE>() + SECURITY_MAX_SID_SIZE as usize;
    let mut acl = AlignedBuffer::zeroed(mem::size_of::<ACL>() + entries.len() * entry_len);
    let acl_len = u32::try_from(acl.len()).expect("the ACL is small");
    // SAFETY: The buffer is aligned and has `acl_len` bytes.
    check(unsafe { InitializeAcl(acl.as_mut_ptr(), acl_len, ACL_REVISION) })?;
    for (sid, access) in entries {
        let sid = well_known_sid(sid)?;
        // SAFETY: The ACL is initialized and states its size. The function
        // copies the valid SID.
        check(unsafe {
            AddAccessAllowedAceEx(acl.as_mut_ptr(), ACL_REVISION, flags, access, sid.as_sid())
        })?;
    }
    Ok(acl)
}

/// A self-relative security descriptor on the heap of the process.
///
/// `SetPrivateObjectSecurityEx` can replace the memory of the descriptor, so
/// the memory must come from this heap.
#[derive(Debug)]
pub(crate) struct SecurityDescriptor(PSECURITY_DESCRIPTOR);

// SAFETY: The value owns the memory, and no function of Windows binds it to a
// thread.
#[expect(unsafe_code, reason = "the raw pointer owns heap memory")]
unsafe impl Send for SecurityDescriptor {}

// SAFETY: A change needs `&mut self`.
#[expect(unsafe_code, reason = "the raw pointer owns heap memory")]
unsafe impl Sync for SecurityDescriptor {}

impl SecurityDescriptor {
    #[expect(unsafe_code, reason = "HeapAlloc is a Windows function")]
    fn allocate(len: usize) -> io::Result<Self> {
        // SAFETY: The functions have no precondition.
        let memory = unsafe { HeapAlloc(GetProcessHeap(), 0, len) };
        if memory.is_null() {
            return Err(io::ErrorKind::OutOfMemory.into());
        }
        Ok(Self(memory))
    }

    /// Create the descriptor of a new file from that of its directory.
    #[expect(unsafe_code, reason = "Windows computes the inherited entries")]
    pub(crate) fn new_inherited(
        parent: &Self,
        creator: Option<SecurityDescriptorRef<'_>>,
        token: BorrowedHandle<'_>,
        is_dir: bool,
    ) -> OperationResult<Self> {
        let creator = creator.map_or(ptr::null(), SecurityDescriptorRef::as_ptr);
        // SAFETY: Windows passes the descriptor of the caller, and the
        // reference keeps it alive.
        if !creator.is_null() && unsafe { IsValidSecurityDescriptor(creator.cast_mut()) } == FALSE {
            return Err(STATUS_INVALID_PARAMETER);
        }

        let mut created = ptr::null_mut();
        // SAFETY: Both descriptors are valid, and the token is open. The
        // function only reads them and the mapping.
        check(unsafe {
            CreatePrivateObjectSecurity(
                parent.0,
                creator.cast_mut(),
                &raw mut created,
                is_dir.into(),
                token.as_raw_handle(),
                &raw const FILE_GENERIC_MAPPING,
            )
        })
        .map_err(|error| to_status(&error))?;

        // SAFETY: The function above made a self-relative descriptor.
        let len = unsafe { GetSecurityDescriptorLength(created) } as usize;
        let copy = Self::allocate(len);
        if let Ok(copy) = &copy {
            // SAFETY: Both blocks have `len` bytes and do not overlap.
            unsafe { ptr::copy_nonoverlapping(created.cast::<u8>(), copy.0.cast::<u8>(), len) };
        }
        // SAFETY: `created` comes from `CreatePrivateObjectSecurity`, and
        // nothing uses it after this call.
        unsafe { DestroyPrivateObjectSecurity(&raw const created) };
        copy.map_err(|error| to_status(&error))
    }

    /// Create the descriptor of the root directory.
    #[expect(unsafe_code, reason = "Windows builds the descriptor in a buffer")]
    pub(crate) fn new_default() -> io::Result<Self> {
        let system = well_known_sid(WinLocalSystemSid)?;
        let mut dacl = default_dacl()?;
        let mut absolute = SECURITY_DESCRIPTOR::default();
        let descriptor: PSECURITY_DESCRIPTOR = (&raw mut absolute).cast();
        // SAFETY: `descriptor` names `absolute`, which the first call
        // initializes. The SID and the ACL outlive it.
        unsafe {
            check(InitializeSecurityDescriptor(
                descriptor,
                SECURITY_DESCRIPTOR_REVISION,
            ))?;
            check(SetSecurityDescriptorOwner(
                descriptor,
                system.as_sid(),
                FALSE,
            ))?;
            check(SetSecurityDescriptorGroup(
                descriptor,
                system.as_sid(),
                FALSE,
            ))?;
            check(SetSecurityDescriptorDacl(
                descriptor,
                TRUE,
                dacl.as_mut_ptr(),
                FALSE,
            ))?;
        }

        let mut len = 0;
        // SAFETY: The descriptor is valid. A length of zero asks for the size.
        let sized = check(unsafe { MakeSelfRelativeSD(descriptor, ptr::null_mut(), &raw mut len) });
        if let Err(error) = sized {
            if !is_too_small(&error) {
                return Err(error);
            }
        }
        let relative = Self::allocate(len as usize)?;
        // SAFETY: The block has the length that the first call gave.
        check(unsafe { MakeSelfRelativeSD(descriptor, relative.0, &raw mut len) })?;
        Ok(relative)
    }

    /// Copy the requested parts to `buffer`, and return their length.
    ///
    /// If `buffer` is too small, the function only returns the length.
    #[expect(unsafe_code, reason = "Windows copies the parts of a descriptor")]
    pub(crate) fn get(&self, parts: u32, buffer: &mut [u8]) -> OperationResult<usize> {
        let buffer_len = u32::try_from(buffer.len()).map_err(|_| STATUS_INVALID_PARAMETER)?;
        let mut len = 0;
        // SAFETY: The descriptor is valid, and `buffer` has the stated length.
        let copied = check(unsafe {
            GetPrivateObjectSecurity(
                self.0,
                parts,
                buffer.as_mut_ptr().cast::<c_void>(),
                buffer_len,
                &raw mut len,
            )
        });
        match copied {
            Err(error) if !is_too_small(&error) => Err(to_status(&error)),
            _ => Ok(len as usize),
        }
    }

    /// Replace the stated parts with those of `descriptor`.
    #[expect(unsafe_code, reason = "Windows merges the two descriptors")]
    pub(crate) fn set(&mut self, parts: u32, descriptor: &[u8]) -> OperationResult<()> {
        let descriptor: PSECURITY_DESCRIPTOR = descriptor.as_ptr().cast_mut().cast();
        // SAFETY: The I/O manager of Windows checks that the descriptor is
        // self-relative and inside its buffer.
        if unsafe { IsValidSecurityDescriptor(descriptor) } == FALSE {
            return Err(STATUS_INVALID_PARAMETER);
        }
        // SAFETY: Both descriptors are valid. `self.0` comes from the heap of
        // the process, so the function can replace it.
        check(unsafe {
            SetPrivateObjectSecurityEx(
                parts,
                descriptor,
                &raw mut self.0,
                SEF_AVOID_PRIVILEGE_CHECK | SEF_AVOID_OWNER_CHECK,
                &raw const FILE_GENERIC_MAPPING,
                ptr::null_mut(),
            )
        })
        .map_err(|error| to_status(&error))
    }
}

impl Drop for SecurityDescriptor {
    #[expect(unsafe_code, reason = "HeapFree is a Windows function")]
    fn drop(&mut self) {
        // SAFETY: The memory comes from this heap, and the value owns it.
        unsafe { HeapFree(GetProcessHeap(), 0, self.0) };
    }
}

fn is_too_small(error: &io::Error) -> bool {
    error
        .raw_os_error()
        .and_then(|code| u32::try_from(code).ok())
        == Some(ERROR_INSUFFICIENT_BUFFER)
}

fn to_status(error: &io::Error) -> dokan::NtStatus {
    let code = error
        .raw_os_error()
        .and_then(|code| u32::try_from(code).ok());
    code.map_or(
        dokan::status::STATUS_UNSUCCESSFUL,
        dokan::map_win32_error_to_ntstatus,
    )
}
