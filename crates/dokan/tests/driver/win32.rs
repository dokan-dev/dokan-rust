//! Safe wrappers of the Windows functions that the tests call.
//!
//! Each function returns the error of Windows, so a test can compare it.

use std::{
    fs::{File, OpenOptions},
    io, mem,
    os::windows::{
        fs::OpenOptionsExt,
        io::{AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle},
    },
    process, ptr, slice,
};

use widestring::{U16CStr, U16CString};
use windows_sys::{
    Win32::{
        Foundation::{
            ERROR_HANDLE_EOF, ERROR_INSUFFICIENT_BUFFER, ERROR_IO_PENDING, ERROR_NO_MORE_FILES,
            FALSE, FILETIME, GENERIC_ALL, INVALID_HANDLE_VALUE, LocalFree, MAX_PATH, TRUE,
        },
        Security::{
            Authorization::ConvertSidToStringSidW, EqualSid, GetFileSecurityW,
            GetSecurityDescriptorOwner, GetTokenInformation, InitializeSecurityDescriptor,
            MakeSelfRelativeSD, OWNER_SECURITY_INFORMATION, SECURITY_DESCRIPTOR, SetFileSecurityW,
            SetSecurityDescriptorOwner, TOKEN_QUERY, TOKEN_USER, TokenUser,
        },
        Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, DeleteFileW, FILE_ATTRIBUTE_NORMAL, FILE_BEGIN,
            FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OVERLAPPED, FILE_FLAG_WRITE_THROUGH,
            FILE_NOTIFY_CHANGE_ATTRIBUTES, FILE_NOTIFY_CHANGE_FILE_NAME, FILE_NOTIFY_INFORMATION,
            FILE_SHARE_READ, FindClose, FindFirstFileW, FindFirstStreamW, FindNextFileW,
            FindNextStreamW, FindStreamInfoStandard, GetDiskFreeSpaceExW,
            GetFileInformationByHandle, GetVolumeInformationW, LockFile, MOVEFILE_REPLACE_EXISTING,
            MoveFileExW, ReadDirectoryChangesW, RemoveDirectoryW, SetEndOfFile, SetFileAttributesW,
            SetFilePointerEx, SetFileTime, SetFileValidData, UnlockFile, WIN32_FIND_DATAW,
            WIN32_FIND_STREAM_DATA,
        },
        System::{
            IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED},
            RemoteDesktop::ProcessIdToSessionId,
            SystemServices::SECURITY_DESCRIPTOR_REVISION,
            Threading::{CreateEventW, GetCurrentProcess, OpenProcessToken},
        },
    },
    core::BOOL,
};

/// Turn the `BOOL` result of a Windows function into a `Result`.
fn check(result: BOOL) -> io::Result<()> {
    if result == FALSE {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Compare an error with a constant of Windows.
pub(crate) fn has_code(error: &io::Error, code: u32) -> bool {
    error
        .raw_os_error()
        .and_then(|value| u32::try_from(value).ok())
        == Some(code)
}

pub(crate) fn wide(text: &str) -> U16CString {
    U16CString::from_str(text).expect("the test text holds no NUL")
}

pub(crate) fn from_buffer(buffer: &[u16]) -> String {
    U16CStr::from_slice_truncate(buffer)
        .expect("Windows terminates the text")
        .to_string_lossy()
}

pub(crate) fn len_u32(len: usize) -> u32 {
    u32::try_from(len).expect("a test buffer is small")
}

/// Bytes with the alignment that a structure of Windows needs.
#[derive(Debug, Clone, Eq, PartialEq)]
pub(crate) struct AlignedBuffer {
    words: Vec<u64>,
    len: usize,
}

impl AlignedBuffer {
    fn zeroed(len: usize) -> Self {
        Self {
            words: vec![0; len.div_ceil(mem::size_of::<u64>())],
            len,
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.len
    }

    fn as_ptr<T>(&self) -> *const T {
        self.words.as_ptr().cast()
    }

    fn as_mut_ptr<T>(&mut self) -> *mut T {
        self.words.as_mut_ptr().cast()
    }

    #[expect(unsafe_code, reason = "std has no safe cast from words to bytes")]
    pub(crate) fn as_bytes(&self) -> &[u8] {
        // SAFETY: The words hold at least `len` initialized bytes.
        unsafe { slice::from_raw_parts(self.as_ptr(), self.len) }
    }
}

/// Open an existing file with all access rights.
pub(crate) fn open_file(path: &str) -> File {
    OpenOptions::new()
        .access_mode(GENERIC_ALL)
        .share_mode(FILE_SHARE_READ)
        .attributes(FILE_ATTRIBUTE_NORMAL)
        .custom_flags(FILE_FLAG_WRITE_THROUGH)
        .open(path)
        .expect("open the test file")
}

/// Open an existing file without an access right.
pub(crate) fn open_without_access(path: &str) -> io::Result<File> {
    OpenOptions::new().access_mode(0).share_mode(0).open(path)
}

#[expect(unsafe_code, reason = "std does not give the raw record")]
pub(crate) fn file_information(file: &File) -> io::Result<BY_HANDLE_FILE_INFORMATION> {
    let mut information = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: The handle is open, and the pointer names a local record.
    check(unsafe { GetFileInformationByHandle(file.as_raw_handle(), &raw mut information) })?;
    Ok(information)
}

/// Return each entry that matches `pattern`.
#[expect(unsafe_code, reason = "std does not give the raw entries")]
pub(crate) fn find_files(pattern: &str) -> io::Result<Vec<WIN32_FIND_DATAW>> {
    let pattern = wide(pattern);
    let mut entry = WIN32_FIND_DATAW::default();
    let mut entries = Vec::new();
    // SAFETY: The pattern is terminated, and the pointer names a local record.
    let search = unsafe { FindFirstFileW(pattern.as_ptr(), &raw mut entry) };
    if search == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    let error = loop {
        entries.push(entry);
        // SAFETY: The search is open, and the pointer names a local record.
        if let Err(error) = check(unsafe { FindNextFileW(search, &raw mut entry) }) {
            break error;
        }
    };
    assert!(has_code(&error, ERROR_NO_MORE_FILES), "{error}");
    // SAFETY: The search is open, and nothing uses it after this call.
    check(unsafe { FindClose(search) })?;
    Ok(entries)
}

/// Return the size and the name of each stream.
#[expect(unsafe_code, reason = "std has no function for streams")]
pub(crate) fn find_streams(path: &str) -> io::Result<Vec<(i64, String)>> {
    let path = wide(path);
    let mut stream = WIN32_FIND_STREAM_DATA::default();
    let mut streams = Vec::new();
    // SAFETY: The path is terminated, and the pointer names a record of the
    // type that the level asks for.
    let search = unsafe {
        FindFirstStreamW(
            path.as_ptr(),
            FindStreamInfoStandard,
            (&raw mut stream).cast(),
            0,
        )
    };
    if search == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    let error = loop {
        streams.push((stream.StreamSize, from_buffer(&stream.cStreamName)));
        // SAFETY: The search is open, and the pointer names a local record.
        if let Err(error) = check(unsafe { FindNextStreamW(search, (&raw mut stream).cast()) }) {
            break error;
        }
    };
    assert!(has_code(&error, ERROR_HANDLE_EOF), "{error}");
    // SAFETY: The search is open, and nothing uses it after this call.
    check(unsafe { FindClose(search) })?;
    Ok(streams)
}

#[expect(unsafe_code, reason = "std can set only the read-only attribute")]
pub(crate) fn set_file_attributes(path: &str, attributes: u32) -> io::Result<()> {
    // SAFETY: The path is terminated.
    check(unsafe { SetFileAttributesW(wide(path).as_ptr(), attributes) })
}

#[expect(unsafe_code, reason = "std does not pass the control values")]
pub(crate) fn set_file_time(file: &File, ticks: [u64; 3]) -> io::Result<()> {
    let [created, accessed, written] = ticks.map(|ticks| FILETIME {
        dwLowDateTime: u32::try_from(ticks & u64::from(u32::MAX)).expect("the mask keeps 32 bits"),
        dwHighDateTime: u32::try_from(ticks >> 32).expect("the shift keeps 32 bits"),
    });
    // SAFETY: The handle is open, and the pointers name local values.
    check(unsafe {
        SetFileTime(
            file.as_raw_handle(),
            &raw const created,
            &raw const accessed,
            &raw const written,
        )
    })
}

#[expect(unsafe_code, reason = "std can use another function for a removal")]
pub(crate) fn delete_file(path: &str) -> io::Result<()> {
    // SAFETY: The path is terminated.
    check(unsafe { DeleteFileW(wide(path).as_ptr()) })
}

#[expect(unsafe_code, reason = "std can use another function for a removal")]
pub(crate) fn remove_directory(path: &str) -> io::Result<()> {
    // SAFETY: The path is terminated.
    check(unsafe { RemoveDirectoryW(wide(path).as_ptr()) })
}

/// Move a file with the flags `MOVEFILE_REPLACE_EXISTING` or 0.
#[expect(unsafe_code, reason = "std renames with POSIX semantics")]
pub(crate) fn move_file(path: &str, new_path: &str, replace: bool) -> io::Result<()> {
    let flags = if replace {
        MOVEFILE_REPLACE_EXISTING
    } else {
        0
    };
    // SAFETY: Both paths are terminated.
    check(unsafe { MoveFileExW(wide(path).as_ptr(), wide(new_path).as_ptr(), flags) })
}

#[expect(unsafe_code, reason = "std has no function for the valid data")]
pub(crate) fn set_valid_data(file: &File, length: i64) -> io::Result<()> {
    // SAFETY: The handle is open.
    check(unsafe { SetFileValidData(file.as_raw_handle(), length) })
}

/// Move the file pointer, and set the end of the file there.
#[expect(unsafe_code, reason = "std sets the size with another function")]
pub(crate) fn set_end_of_file(file: &File, offset: i64) -> io::Result<()> {
    let mut position = 0;
    // SAFETY: The handle is open, and the pointer names a local value.
    unsafe {
        check(SetFilePointerEx(
            file.as_raw_handle(),
            offset,
            &raw mut position,
            FILE_BEGIN,
        ))?;
        assert_eq!(position, offset);
        check(SetEndOfFile(file.as_raw_handle()))
    }
}

/// Lock and unlock a range of a file.
#[expect(unsafe_code, reason = "std locks only the whole file")]
pub(crate) fn lock_and_unlock(file: &File, offset: u32, length: u32) -> io::Result<()> {
    // SAFETY: The handle is open.
    unsafe {
        check(LockFile(file.as_raw_handle(), offset, 0, length, 0))?;
        check(UnlockFile(file.as_raw_handle(), offset, 0, length, 0))
    }
}

/// What `GetVolumeInformationW` returns.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Volume {
    pub(crate) name: String,
    pub(crate) serial_number: u32,
    pub(crate) max_component_length: u32,
    pub(crate) flags: u32,
    pub(crate) fs_name: String,
}

#[expect(unsafe_code, reason = "std has no function for a volume")]
pub(crate) fn volume_information(path: &str) -> io::Result<Volume> {
    let path = wide(path);
    let mut name = [0; MAX_PATH as usize + 1];
    let mut fs_name = name;
    let (mut serial_number, mut max_component_length, mut flags) = (0, 0, 0);
    // SAFETY: The path is terminated. Each pointer names a local value, and
    // each length is that of its buffer.
    check(unsafe {
        GetVolumeInformationW(
            path.as_ptr(),
            name.as_mut_ptr(),
            len_u32(name.len()),
            &raw mut serial_number,
            &raw mut max_component_length,
            &raw mut flags,
            fs_name.as_mut_ptr(),
            len_u32(fs_name.len()),
        )
    })?;
    Ok(Volume {
        name: from_buffer(&name),
        serial_number,
        max_component_length,
        flags,
        fs_name: from_buffer(&fs_name),
    })
}

/// Return the available, the total and the free bytes.
#[expect(unsafe_code, reason = "std has no function for a volume")]
pub(crate) fn disk_space(path: &str) -> io::Result<[u64; 3]> {
    let [mut available, mut total, mut free] = [0; 3];
    // SAFETY: The path is terminated, and the pointers name local values.
    check(unsafe {
        GetDiskFreeSpaceExW(
            wide(path).as_ptr(),
            &raw mut available,
            &raw mut total,
            &raw mut free,
        )
    })?;
    Ok([available, total, free])
}

/// Query the volume without a pointer for a result.
#[expect(unsafe_code, reason = "std has no function for a volume")]
pub(crate) fn query_volume_without_results(path: &str) -> io::Result<()> {
    let path = wide(path);
    // SAFETY: The path is terminated. Both functions accept null for each
    // result.
    unsafe {
        check(GetDiskFreeSpaceExW(
            path.as_ptr(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
        ))?;
        check(GetVolumeInformationW(
            path.as_ptr(),
            ptr::null_mut(),
            0,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        ))
    }
}

/// Return the session of this process.
#[expect(unsafe_code, reason = "std has no function for a session")]
pub(crate) fn current_session() -> io::Result<u32> {
    let mut session = 0;
    // SAFETY: The pointer names a local value.
    check(unsafe { ProcessIdToSessionId(process::id(), &raw mut session) })?;
    Ok(session)
}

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

/// The changes that Windows reports for a directory.
///
/// Windows writes to the buffer and to the overlapped record while a read is
/// pending. The drop cancels the read and waits for its end.
pub(crate) struct DirectoryChanges {
    directory: File,
    event: OwnedHandle,
    buffer: AlignedBuffer,
    overlapped: Box<OVERLAPPED>,
}

impl DirectoryChanges {
    /// Start to watch `path`.
    #[expect(unsafe_code, reason = "std has no function for events")]
    pub(crate) fn watch(path: &str) -> io::Result<Self> {
        let directory = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED)
            .open(path)?;
        // SAFETY: Null stands for the default attributes and for no name.
        let event = unsafe { CreateEventW(ptr::null(), FALSE, FALSE, ptr::null()) };
        if event.is_null() {
            return Err(io::Error::last_os_error());
        }
        let mut changes = Self {
            directory,
            // SAFETY: The event is open, and nothing else owns it.
            event: unsafe { OwnedHandle::from_raw_handle(event) },
            buffer: AlignedBuffer::zeroed(1024),
            overlapped: Box::default(),
        };
        changes.start()?;
        Ok(changes)
    }

    #[expect(unsafe_code, reason = "std has no function for changes")]
    fn start(&mut self) -> io::Result<()> {
        *self.overlapped = OVERLAPPED {
            hEvent: self.event.as_raw_handle(),
            ..OVERLAPPED::default()
        };
        // SAFETY: No read is pending. The buffer and the record are on the
        // heap, and the value keeps them until the read ends.
        let started = check(unsafe {
            ReadDirectoryChangesW(
                self.directory.as_raw_handle(),
                self.buffer.as_mut_ptr(),
                len_u32(self.buffer.len()),
                FALSE,
                FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_ATTRIBUTES,
                ptr::null_mut(),
                &raw mut *self.overlapped,
                None,
            )
        });
        match started {
            Err(error) if !has_code(&error, ERROR_IO_PENDING) => Err(error),
            _ => Ok(()),
        }
    }

    /// Wait for the next changes, and start the next read.
    #[expect(unsafe_code, reason = "std has no function for changes")]
    pub(crate) fn wait(&mut self) -> io::Result<Vec<(u32, String)>> {
        let mut len = 0;
        // SAFETY: The handle is open, and the record is that of the read.
        check(unsafe {
            GetOverlappedResult(
                self.directory.as_raw_handle(),
                &raw const *self.overlapped,
                &raw mut len,
                TRUE,
            )
        })?;
        let changes = parse_changes(&self.buffer.as_bytes()[..len as usize]);
        self.start()?;
        Ok(changes)
    }
}

impl Drop for DirectoryChanges {
    #[expect(unsafe_code, reason = "std has no function for changes")]
    fn drop(&mut self) {
        let directory = self.directory.as_raw_handle();
        let mut len = 0;
        // SAFETY: The handle is open, and the record is that of the last read.
        // After the wait, Windows does not use the buffer or the record.
        unsafe {
            CancelIoEx(directory, &raw const *self.overlapped);
            GetOverlappedResult(directory, &raw const *self.overlapped, &raw mut len, TRUE);
        }
    }
}

/// Decode a list of `FILE_NOTIFY_INFORMATION` records.
fn parse_changes(mut bytes: &[u8]) -> Vec<(u32, String)> {
    let header_len = mem::offset_of!(FILE_NOTIFY_INFORMATION, FileName);
    let word = |bytes: &[u8], offset: usize| {
        let word = bytes[offset..offset + 4].try_into().expect("four bytes");
        u32::from_le_bytes(word)
    };
    let mut changes = Vec::new();
    loop {
        let next = word(bytes, 0) as usize;
        let name_len = word(bytes, 8) as usize;
        let name: Vec<u16> = bytes[header_len..header_len + name_len]
            .chunks_exact(2)
            .map(|unit| u16::from_le_bytes([unit[0], unit[1]]))
            .collect();
        let name = String::from_utf16(&name).expect("the test names are text");
        changes.push((word(bytes, 4), name));
        if next == 0 {
            return changes;
        }
        bytes = &bytes[next..];
    }
}
