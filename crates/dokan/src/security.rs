//! The security information of a request.

use std::{ffi::c_void, fmt, marker::PhantomData, ptr::NonNull};

use bitflags::bitflags;
use dokan_sys::DOKAN_IO_SECURITY_CONTEXT;

use crate::AccessRights;

bitflags! {
    /// Parts of a Windows security descriptor requested by an operation.
    #[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
    pub struct SecurityInformation: u32 {
        /// Owner information.
        const OWNER = 0x0000_0001;
        /// Primary group information.
        const GROUP = 0x0000_0002;
        /// Discretionary access control list.
        const DACL = 0x0000_0004;
        /// System access control list.
        const SACL = 0x0000_0008;
        /// Mandatory integrity label.
        const LABEL = 0x0000_0010;
        /// Resource attributes.
        const ATTRIBUTE = 0x0000_0020;
        /// Central access-policy identifier.
        const SCOPE = 0x0000_0040;
        /// Process trust label.
        const PROCESS_TRUST_LABEL = 0x0000_0080;
        /// Retrieve the descriptor for backup purposes.
        const BACKUP = 0x0001_0000;
        /// Mark the discretionary ACL as protected.
        const PROTECTED_DACL = 0x8000_0000;
        /// Mark the system ACL as protected.
        const PROTECTED_SACL = 0x4000_0000;
        /// Allow the discretionary ACL to inherit from its parent.
        const UNPROTECTED_DACL = 0x2000_0000;
        /// Allow the system ACL to inherit from its parent.
        const UNPROTECTED_SACL = 0x1000_0000;
    }
}

/// A security descriptor that Windows owns.
///
/// The I/O manager made the descriptor or checked it. The value is valid only
/// during the callback that gets it.
#[derive(Copy, Clone)]
pub struct SecurityDescriptorRef<'a> {
    ptr: NonNull<c_void>,
    _marker: PhantomData<&'a c_void>,
}

impl SecurityDescriptorRef<'_> {
    /// Return the `PSECURITY_DESCRIPTOR` for the security functions of Windows.
    ///
    /// The pointer is valid as long as the value that it comes from.
    #[must_use]
    pub const fn as_ptr(self) -> *const c_void {
        self.ptr.as_ptr()
    }
}

impl fmt::Debug for SecurityDescriptorRef<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("SecurityDescriptorRef")
            .field(&self.ptr)
            .finish()
    }
}

/// The security information of an open request.
#[derive(Copy, Clone)]
pub struct SecurityContext<'a> {
    raw: &'a DOKAN_IO_SECURITY_CONTEXT,
}

impl<'a> SecurityContext<'a> {
    pub(crate) const fn new(raw: &'a DOKAN_IO_SECURITY_CONTEXT) -> Self {
        Self { raw }
    }

    /// Return the access rights that the caller asks for.
    #[must_use]
    pub const fn desired_access(self) -> AccessRights {
        AccessRights::from_bits_retain(self.raw.DesiredAccess)
    }

    /// Return the descriptor that the caller sets on a new object.
    #[must_use]
    pub fn security_descriptor(self) -> Option<SecurityDescriptorRef<'a>> {
        NonNull::new(self.raw.AccessState.SecurityDescriptor).map(|ptr| SecurityDescriptorRef {
            ptr: ptr.cast(),
            _marker: PhantomData,
        })
    }
}

impl fmt::Debug for SecurityContext<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecurityContext")
            .field("desired_access", &self.desired_access())
            .field("security_descriptor", &self.security_descriptor())
            .finish_non_exhaustive()
    }
}
