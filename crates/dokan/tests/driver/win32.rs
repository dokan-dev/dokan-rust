//! Safe wrappers of the Windows functions that the tests call.
//!
//! Each function returns the error of Windows, so a test can compare it.

mod changes;
mod security;

use std::{
    fs::{File, OpenOptions},
    io, mem,
    os::windows::{fs::OpenOptionsExt, io::AsRawHandle},
    process, ptr, slice,
};

use widestring::{U16CStr, U16CString};
use windows_sys::{
    Win32::{
        Foundation::{
            ERROR_HANDLE_EOF, ERROR_NO_MORE_FILES, FALSE, FILETIME, GENERIC_ALL,
            INVALID_HANDLE_VALUE, MAX_PATH,
        },
        Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, DELETE, DeleteFileW, FILE_ATTRIBUTE_NORMAL, FILE_BEGIN,
            FILE_FLAG_WRITE_THROUGH, FILE_SHARE_READ, FindClose, FindFirstFileW, FindFirstStreamW,
            FindNextFileW, FindNextStreamW, FindStreamInfoStandard, GetDiskFreeSpaceExW,
            GetFileInformationByHandle, GetVolumeInformationW, LockFile, MOVEFILE_REPLACE_EXISTING,
            MoveFileExW, RemoveDirectoryW, SetEndOfFile, SetFileAttributesW, SetFilePointerEx,
            SetFileTime, SetFileValidData, UnlockFile, WIN32_FIND_DATAW, WIN32_FIND_STREAM_DATA,
        },
        System::RemoteDesktop::ProcessIdToSessionId,
    },
    core::BOOL,
};

pub(crate) use changes::DirectoryChanges;
pub(crate) use security::{
    User, create_with_descriptor, descriptor_owner, file_owner, owner_descriptor,
    security_descriptor_owner, set_file_owner,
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

/// Open an object with only the right to remove it.
pub(crate) fn open_to_delete(path: &str) -> io::Result<File> {
    OpenOptions::new().access_mode(DELETE).open(path)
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
