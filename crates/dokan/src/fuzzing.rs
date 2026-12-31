//! The C functions of [`Callbacks`] with generated input.
//!
//! Only a fuzz test compiles this module. It takes the part of Dokany: it makes
//! the records, calls the functions of the table, and checks the output. The
//! handler answers with generated values too, also with invalid ones. No input
//! may cause a panic, because Dokany passes what other programs send.
//!
//! Each buffer has its exact length on the heap, so `AddressSanitizer` finds an
//! access outside.

use std::{
    ffi::{c_int, c_void},
    mem::MaybeUninit,
    ptr,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use dokan_sys::{
    BOOL, DOKAN_FILE_INFO, DOKAN_IO_SECURITY_CONTEXT, DOKAN_OPERATIONS, DOKAN_OPTIONS, FILETIME,
    PDOKAN_FILE_INFO, PVOID,
    win32::{WIN32_FIND_DATAW, WIN32_FIND_STREAM_DATA},
};
use widestring::{U16CStr, U16CString, U16String};

use crate::{
    AccessRights, CreateFileRequest, CreateOptions, CreatedFile, DirectoryFiller, DiskSpace,
    EntryKind, FileAttributes, FileInfo, FileSystemHandler, FileTimeOperation, FileTimes, FindData,
    FindStreamData, NtStatus, OpenFile, OperationInfo, OperationResult, ReadBuffer,
    SecurityInformation, ShareAccess, StreamFiller, VolumeFeatures, VolumeInfo, WritePosition,
    callbacks::{Callbacks, Shared},
};

/// The rest of the input. It gives zeros after its end.
struct Input {
    data: Vec<u8>,
    position: usize,
}

impl Input {
    fn bytes<const N: usize>(&mut self) -> [u8; N] {
        std::array::from_fn(|_| {
            let byte = self.data.get(self.position).copied().unwrap_or_default();
            self.position += 1;
            byte
        })
    }

    fn is_empty(&self) -> bool {
        self.position >= self.data.len()
    }

    fn u8(&mut self) -> u8 {
        self.bytes::<1>()[0]
    }

    fn bool(&mut self) -> bool {
        self.u8() & 1 == 1
    }

    fn u32(&mut self) -> u32 {
        u32::from_le_bytes(self.bytes())
    }

    fn u64(&mut self) -> u64 {
        u64::from_le_bytes(self.bytes())
    }

    fn i64(&mut self) -> i64 {
        i64::from_le_bytes(self.bytes())
    }

    /// Return text that can hold a NUL and unpaired surrogates.
    fn text(&mut self) -> U16String {
        // Some names are longer than Windows permits.
        let len = usize::from(self.u8()) * if self.u8() < 16 { 2 } else { 1 };
        U16String::from_vec((0..len).map(|_| self.u16()).collect::<Vec<_>>())
    }

    fn u16(&mut self) -> u16 {
        // Most units are ASCII, so that the fuzzer finds separators.
        match self.u8() {
            0xFF => u16::from_le_bytes(self.bytes()),
            byte => byte.into(),
        }
    }

    fn path(&mut self) -> U16CString {
        U16CString::from_vec_truncate(self.text().into_vec())
    }

    fn time(&mut self) -> SystemTime {
        let distance = Duration::from_nanos(self.u64()) * u32::from(self.u8());
        let time = if self.bool() {
            UNIX_EPOCH.checked_add(distance)
        } else {
            UNIX_EPOCH.checked_sub(distance)
        };
        time.unwrap_or(UNIX_EPOCH)
    }

    fn info(&mut self) -> FileInfo {
        FileInfo {
            attributes: FileAttributes::from_bits_retain(self.u32()),
            times: FileTimes {
                creation: self.time(),
                last_access: self.time(),
                last_write: self.time(),
            },
            size: self.u64(),
            number_of_links: self.u32(),
            file_index: self.u64(),
        }
    }

    /// Return success, or an error that can have a status of success.
    fn result(&mut self) -> OperationResult<()> {
        match self.u8() {
            0..=199 => Ok(()),
            200..=220 => Err(NtStatus::ACCESS_DENIED),
            _ => Err(NtStatus::from_raw(i32::from_le_bytes(self.bytes()))),
        }
    }
}

/// A handler that answers with generated values.
struct Handler {
    input: Mutex<Input>,
    name: U16String,
    fs_name: String,
    /// Each context holds a reference, so a leak changes the count.
    contexts: Arc<()>,
}

impl Handler {
    fn with<T>(&self, get: impl FnOnce(&mut Input) -> T) -> T {
        get(&mut self.input.lock().expect("no callback panics"))
    }

    fn result(&self) -> OperationResult<()> {
        self.with(Input::result)
    }

    /// Read the parts of the open file as a handler does.
    fn use_file(&self, file: &OpenFile<'_, Arc<()>>) -> OperationResult<()> {
        assert!(Arc::ptr_eq(file.context(), &self.contexts));
        let _ = (file.path().len(), format!("{file:?}"));
        self.result()
    }
}

impl FileSystemHandler for Handler {
    type Context = Arc<()>;

    fn create_file(
        &self,
        request: &CreateFileRequest<'_>,
    ) -> OperationResult<CreatedFile<Self::Context>> {
        let kind = if self.with(Input::bool) {
            EntryKind::Directory
        } else {
            EntryKind::File
        };
        let _ = (request.to_win32(), format!("{request:?}"));
        if self.with(Input::bool) {
            request.check_existing(kind)?;
        } else {
            request.check_missing()?;
        }
        self.result()?;
        let context = Arc::clone(&self.contexts);
        Ok(if self.with(Input::bool) {
            CreatedFile::new(context, kind)
        } else {
            CreatedFile::existing(context, kind)
        })
    }

    fn cleanup(&self, file: &OpenFile<'_, Self::Context>) {
        let _ = self.use_file(file);
    }

    fn close_file(&self, file: &OpenFile<'_, Self::Context>) {
        let _ = self.use_file(file);
    }

    fn read_file(
        &self,
        file: &OpenFile<'_, Self::Context>,
        offset: u64,
        buffer: &mut ReadBuffer<'_>,
    ) -> OperationResult<()> {
        for _ in 0..self.with(Input::u8) % 4 {
            let bytes = self.with(Input::bytes::<16>);
            match bytes[0] % 3 {
                0 => buffer.copy_from(&bytes, offset),
                1 => _ = buffer.append(&bytes[1..]),
                _ => {
                    buffer.fill_with(|free| {
                        let len = usize::from(bytes[1]).min(free.len());
                        free[..len].fill(bytes[2]);
                        Ok::<_, NtStatus>(len)
                    })?;
                }
            }
        }
        self.use_file(file)
    }

    fn write_file(
        &self,
        file: &OpenFile<'_, Self::Context>,
        _position: WritePosition,
        data: &[u8],
    ) -> OperationResult<usize> {
        // Read each byte, so that the sanitizer checks the slice.
        let sum = data.iter().fold(0_u8, |sum, byte| sum.wrapping_add(*byte));
        self.use_file(file)?;
        Ok(if self.with(Input::bool) {
            data.len()
        } else {
            usize::from(sum)
        })
    }

    fn flush_file_buffers(&self, file: &OpenFile<'_, Self::Context>) -> OperationResult<()> {
        self.use_file(file)
    }

    fn file_information(&self, file: &OpenFile<'_, Self::Context>) -> OperationResult<FileInfo> {
        self.use_file(file)?;
        Ok(self.with(Input::info))
    }

    fn find_files(
        &self,
        directory: &OpenFile<'_, Self::Context>,
        filler: &mut DirectoryFiller<'_>,
    ) -> OperationResult<()> {
        for _ in 0..self.with(Input::u8) % 8 {
            let (name, info) = self.with(|input| (input.text(), input.info()));
            if self.with(Input::bool) {
                filler.push(&FindData::new(&name, &info))?;
            } else {
                let _ = filler.push(&FindData::new(&name.to_string_lossy(), &info));
            }
        }
        self.use_file(directory)
    }

    fn find_files_with_pattern(
        &self,
        directory: &OpenFile<'_, Self::Context>,
        pattern: &U16CStr,
        filler: &mut DirectoryFiller<'_>,
    ) -> OperationResult<()> {
        let _ = pattern.len();
        self.find_files(directory, filler)
    }

    fn set_file_attributes(
        &self,
        file: &OpenFile<'_, Self::Context>,
        _attributes: FileAttributes,
    ) -> OperationResult<()> {
        self.use_file(file)
    }

    fn set_file_time(
        &self,
        file: &OpenFile<'_, Self::Context>,
        times: &FileTimes<FileTimeOperation>,
    ) -> OperationResult<()> {
        let _ = times.last_write.new_time();
        self.use_file(file)
    }

    fn check_delete(&self, file: &OpenFile<'_, Self::Context>) -> OperationResult<()> {
        assert!(file.info().delete_pending());
        self.use_file(file)
    }

    fn move_file(
        &self,
        file: &OpenFile<'_, Self::Context>,
        new_path: &U16CStr,
        _replace_if_existing: bool,
    ) -> OperationResult<()> {
        let _ = new_path.len();
        self.use_file(file)
    }

    fn set_end_of_file(
        &self,
        file: &OpenFile<'_, Self::Context>,
        _size: u64,
    ) -> OperationResult<()> {
        self.use_file(file)
    }

    fn set_allocation_size(
        &self,
        file: &OpenFile<'_, Self::Context>,
        _size: u64,
    ) -> OperationResult<()> {
        self.use_file(file)
    }

    fn lock_file(
        &self,
        file: &OpenFile<'_, Self::Context>,
        _offset: u64,
        _length: u64,
    ) -> OperationResult<()> {
        self.use_file(file)
    }

    fn unlock_file(
        &self,
        file: &OpenFile<'_, Self::Context>,
        _offset: u64,
        _length: u64,
    ) -> OperationResult<()> {
        self.use_file(file)
    }

    fn disk_space(&self, _info: &OperationInfo<'_>) -> OperationResult<DiskSpace> {
        self.result()?;
        Ok(self.with(|input| DiskSpace {
            total: input.u64(),
            free: input.u64(),
            available: input.u64(),
        }))
    }

    fn volume_information(&self, _info: &OperationInfo<'_>) -> OperationResult<VolumeInfo<'_>> {
        self.result()?;
        Ok(VolumeInfo {
            name: (&self.name).into(),
            serial_number: self.with(Input::u32),
            max_component_length: self.with(Input::u32),
            features: VolumeFeatures::from_bits_retain(self.with(Input::u32)),
            fs_name: (&self.fs_name).into(),
        })
    }

    fn file_security(
        &self,
        file: &OpenFile<'_, Self::Context>,
        _parts: SecurityInformation,
        buffer: &mut [u8],
    ) -> OperationResult<usize> {
        assert!(buffer.iter().all(|byte| *byte == 0));
        self.use_file(file)?;
        Ok(usize::try_from(self.with(Input::u64)).unwrap_or(usize::MAX))
    }

    fn set_file_security(
        &self,
        file: &OpenFile<'_, Self::Context>,
        _parts: SecurityInformation,
        descriptor: &[u8],
    ) -> OperationResult<()> {
        let _ = descriptor.iter().fold(0_u8, |sum, byte| sum ^ byte);
        self.use_file(file)
    }

    fn find_streams(
        &self,
        file: &OpenFile<'_, Self::Context>,
        filler: &mut StreamFiller<'_>,
    ) -> OperationResult<()> {
        for _ in 0..self.with(Input::u8) % 8 {
            let (name, size) = self.with(|input| (input.text(), input.u64()));
            filler.push(&FindStreamData {
                size,
                name: (&name).into(),
            })?;
        }
        self.use_file(file)
    }
}

/// Take one entry of a directory, as `DokanFillFileData` does.
#[expect(unsafe_code, reason = "the function has the type of a callback")]
unsafe extern "system" fn take_entry(data: *mut WIN32_FIND_DATAW, _: PDOKAN_FILE_INFO) -> c_int {
    // SAFETY: The filler passes a valid entry.
    let data = unsafe { &*data };
    let end = data.cFileName.iter().position(|unit| *unit == 0);
    let end = end.expect("a name has a NUL at its end");
    // Dokany takes each entry. The test also needs a full buffer.
    c_int::from(end % 32 == 31)
}

/// Take one stream, as `DokanFillFindStreamData` does.
#[expect(unsafe_code, reason = "the function has the type of a callback")]
unsafe extern "system" fn take_stream(data: *mut WIN32_FIND_STREAM_DATA, _: PVOID) -> BOOL {
    // SAFETY: The filler passes a valid entry.
    let data = unsafe { &*data };
    let end = data.cStreamName.iter().position(|unit| *unit == 0);
    let end = end.expect("a name has a NUL at its end");
    BOOL::from(end % 32 != 31)
}

/// Memory of an exact length that nothing initialized.
fn buffer<T>(len: u32) -> Box<[MaybeUninit<T>]> {
    Box::new_uninit_slice(len as usize)
}

fn address<T>(buffer: &mut [MaybeUninit<T>]) -> *mut c_void {
    // Dokany passes null for a caller without a buffer.
    if buffer.is_empty() {
        ptr::null_mut()
    } else {
        buffer.as_mut_ptr().cast()
    }
}

/// The records of one mount and of one open file.
struct Native {
    shared: Arc<Shared<Handler>>,
    options: Box<DOKAN_OPTIONS>,
    info: Box<DOKAN_FILE_INFO>,
    table: DOKAN_OPERATIONS,
}

impl Native {
    #[expect(unsafe_code, reason = "the records come from C")]
    fn new(shared: Arc<Shared<Handler>>) -> Self {
        // SAFETY: Both records hold only integers, arrays and raw pointers, so
        // zero bytes are valid.
        let (mut options, info): (Box<DOKAN_OPTIONS>, Box<DOKAN_FILE_INFO>) = unsafe {
            (
                Box::new(MaybeUninit::zeroed().assume_init()),
                Box::new(MaybeUninit::zeroed().assume_init()),
            )
        };
        options.GlobalContext = Arc::as_ptr(&shared) as u64;
        Self {
            shared,
            options,
            info,
            table: Callbacks::<Handler>::TABLE,
        }
    }

    fn with<T>(&self, get: impl FnOnce(&mut Input) -> T) -> T {
        self.shared.handler.with(get)
    }

    /// Return the record for one call, with other flags for each call.
    fn info(&mut self) -> PDOKAN_FILE_INFO {
        let flags = self.with(Input::u8);
        self.info.DeletePending = flags & 1;
        self.info.PagingIo = flags >> 1 & 1;
        // Each nonzero value is true.
        self.info.WriteToEndOfFile = flags & 0b1100;
        self.info.DokanOptions = &raw mut *self.options;
        &raw mut *self.info
    }

    /// Call one function of the table.
    #[expect(unsafe_code, reason = "the table holds C functions")]
    #[expect(clippy::too_many_lines, reason = "each arm calls one function")]
    fn call(&mut self) {
        const TABLE: &str = "the table has each function";

        let (operation, path) = self.with(|input| (input.u8() % 23, input.path()));
        let path = path.as_ptr();
        let len = self.with(Input::u8).into();
        let (first, second) = self.with(|input| (input.i64(), input.i64()));
        let info = self.info();
        let table = &self.table;
        // SAFETY: Each pointer names a live value with the stated length, and
        // the text is terminated. `info` names the handler of this table and a
        // context that only `ZwCreateFile` stored.
        unsafe {
            match operation {
                0..=2 => self.create(path, info),
                3 => table.Cleanup.expect(TABLE)(path, info),
                4 => table.CloseFile.expect(TABLE)(path, info),
                5 | 6 => {
                    let mut data = buffer::<u8>(len);
                    let mut count = u32::MAX;
                    let status = table.ReadFile.expect(TABLE)(
                        path,
                        address(&mut data),
                        len,
                        &raw mut count,
                        first,
                        info,
                    );
                    if status == 0 {
                        assert!(count <= len);
                        // The sanitizer does not find an uninitialized byte,
                        // but Miri does.
                        for byte in &data[..count as usize] {
                            std::hint::black_box(byte.assume_init());
                        }
                    }
                }
                7 => {
                    let data = vec![0xA5_u8; len as usize].into_boxed_slice();
                    let mut count = u32::MAX;
                    let status = table.WriteFile.expect(TABLE)(
                        path,
                        data.as_ptr().cast(),
                        len,
                        &raw mut count,
                        first,
                        info,
                    );
                    assert!(status != 0 || count <= len);
                }
                8 => _ = table.FlushFileBuffers.expect(TABLE)(path, info),
                9 => {
                    let mut record = buffer(1);
                    let status = table.GetFileInformation.expect(TABLE)(
                        path,
                        address::<dokan_sys::win32::BY_HANDLE_FILE_INFORMATION>(&mut record).cast(),
                        info,
                    );
                    if status == 0 {
                        let attributes = record[0].assume_init_ref().dwFileAttributes;
                        let normal = FileAttributes::NORMAL.bits();
                        assert!(attributes != 0);
                        assert!(attributes & normal == 0 || attributes == normal);
                    }
                }
                10 => _ = table.FindFiles.expect(TABLE)(path, Some(take_entry), info),
                11 => {
                    let find = table.FindFilesWithPattern.expect(TABLE);
                    let pattern = self.with(Input::path);
                    find(path, pattern.as_ptr(), Some(take_entry), info);
                }
                12 => _ = table.SetFileAttributesW.expect(TABLE)(path, len, info),
                13 => {
                    let times = self.with(|input| {
                        [(); 3].map(|()| FILETIME {
                            dwLowDateTime: input.u32(),
                            dwHighDateTime: input.u32(),
                        })
                    });
                    let time = |index: usize| {
                        if len >> index & 1 == 0 {
                            &raw const times[index]
                        } else {
                            ptr::null()
                        }
                    };
                    table.SetFileTime.expect(TABLE)(path, time(0), time(1), time(2), info);
                }
                14 => _ = table.DeleteFileW.expect(TABLE)(path, info),
                15 => _ = table.DeleteDirectory.expect(TABLE)(path, info),
                16 => {
                    let new_path = self.with(Input::path);
                    self.table.MoveFileW.expect(TABLE)(
                        path,
                        new_path.as_ptr(),
                        BOOL::from(self.with(Input::u8)),
                        info,
                    );
                }
                17 => {
                    table.SetEndOfFile.expect(TABLE)(path, first, info);
                    table.SetAllocationSize.expect(TABLE)(path, second, info);
                }
                18 => {
                    table.LockFile.expect(TABLE)(path, first, second, info);
                    table.UnlockFile.expect(TABLE)(path, first, second, info);
                }
                19 => {
                    let mut values = buffer::<u64>(3);
                    let base = values.as_mut_ptr().cast::<u64>();
                    let value = |index: usize| {
                        if len >> index & 1 == 0 {
                            base.add(index)
                        } else {
                            ptr::null_mut()
                        }
                    };
                    table.GetDiskFreeSpaceW.expect(TABLE)(value(0), value(1), value(2), info);
                }
                20 => {
                    let mut name = buffer::<u16>(len);
                    let mut fs_name = buffer::<u16>(len / 2);
                    let mut value = 0;
                    let status = table.GetVolumeInformationW.expect(TABLE)(
                        address(&mut name).cast(),
                        len,
                        &raw mut value,
                        ptr::null_mut(),
                        &raw mut value,
                        address(&mut fs_name).cast(),
                        len / 2,
                        info,
                    );
                    if status == 0 {
                        for text in [&name, &fs_name] {
                            let is_nul = |unit: &MaybeUninit<u16>| unit.assume_init() == 0;
                            assert!(text.is_empty() || text.iter().any(is_nul));
                        }
                    }
                }
                21 => {
                    let mut parts = len;
                    let mut needed = u32::MAX;
                    let mut data = buffer::<u8>(len);
                    let data = address(&mut data);
                    let get = table.GetFileSecurityW.expect(TABLE);
                    let status = get(path, &raw mut parts, data, len, &raw mut needed, info);
                    assert!(status != 0 || needed <= len);
                    if status == 0 {
                        let set = self.table.SetFileSecurityW.expect(TABLE);
                        set(path, &raw mut parts, data, len, info);
                    }
                }
                _ => {
                    let find = table.FindStreams.expect(TABLE);
                    find(path, Some(take_stream), ptr::null_mut(), info);
                }
            }
        }
    }

    /// Open a file, also over one that is open.
    #[expect(unsafe_code, reason = "the table holds C functions")]
    unsafe fn create(&self, path: *const u16, info: PDOKAN_FILE_INFO) {
        // SAFETY: The record holds only integers and raw pointers.
        let mut security: DOKAN_IO_SECURITY_CONTEXT =
            unsafe { MaybeUninit::zeroed().assume_init() };
        let (access, attributes, share, options) =
            self.with(|input| (input.u32(), input.u32(), input.u32(), input.u32()));
        security.DesiredAccess = access;
        let disposition = self.with(Input::u8) % 8;
        let create = self.table.ZwCreateFile.expect("the table has the function");
        // SAFETY: The caller passes the arguments of a call, and `security`
        // lives until the function returns.
        let status = unsafe {
            create(
                path,
                &raw mut security,
                AccessRights::from_bits_retain(access).bits(),
                FileAttributes::from_bits_retain(attributes).bits(),
                ShareAccess::from_bits_retain(share).bits(),
                disposition.into(),
                CreateOptions::from_bits_retain(options).bits(),
                info,
            )
        };
        // WORKAROUND(dokan-dev/dokany#1725): Dokany must not get this status.
        let deletes = AccessRights::from_bits_retain(access).contains(AccessRights::DELETE);
        assert!(!deletes || status != NtStatus::ACCESS_DENIED.into_raw());
        // SAFETY: The function returned, so nothing else uses the record.
        let has_context = unsafe { (*info).Context } != 0;
        assert!(has_context || status != 0);
        assert_eq!(
            Arc::strong_count(&self.shared.handler.contexts),
            1 + usize::from(has_context)
        );
    }
}

/// Call the C functions as `data` states.
///
/// # Panics
///
/// Panics if the crate breaks the contract with Dokany.
#[expect(unsafe_code, reason = "the table holds C functions")]
pub fn call_callbacks(data: &[u8]) {
    let mut input = Input {
        data: data.to_vec(),
        position: 0,
    };
    let handler = Handler {
        name: input.text(),
        fs_name: input.text().to_string_lossy(),
        input: Mutex::new(input),
        contexts: Arc::new(()),
    };
    let mut native = Native::new(Arc::new(Shared::new(handler)));
    let mount_point = native.with(Input::path);
    let info = native.info();
    // SAFETY: The text is terminated, and `info` names the handler.
    unsafe {
        native.table.Mounted.expect("the table has the function")(mount_point.as_ptr(), info)
    };
    for _ in 0..64 {
        if native.with(|input| input.is_empty()) {
            break;
        }
        native.call();
    }
    let info = native.info();
    // SAFETY: As above. Dokany closes each open file before the unmount.
    unsafe {
        native.table.CloseFile.expect("the table has the function")(mount_point.as_ptr(), info);
        native.table.Unmounted.expect("the table has the function")(info);
    }
    assert_eq!(native.info.Context, 0);
    assert_eq!(Arc::strong_count(&native.shared.handler.contexts), 1);
}
