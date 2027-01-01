//! A handler that reports each call to the test.

use std::{
    os::windows::io::AsHandle,
    process,
    sync::mpsc::SyncSender,
    thread,
    time::{Duration, UNIX_EPOCH},
};

use dokan::{
    CreateFileRequest, CreatedFile, DirectoryFiller, DiskSpace, EntryKind, FileAttributes,
    FileInfo, FileSystemHandler, FileTimeOperation, FileTimes, FindData, FindStreamData,
    MountFlags, NtStatus, OpenFile, OperationInfo, OperationResult, ReadBuffer,
    SecurityInformation, StreamFiller, VolumeFeatures, VolumeInfo, WritePosition,
};
use widestring::{U16CStr, U16CString};

use crate::win32::{User, descriptor_owner, len_u32, owner_descriptor};

pub(crate) struct TestContext {
    tx: SyncSender<HandlerSignal>,
}

impl Drop for TestContext {
    fn drop(&mut self) {
        self.tx.send(HandlerSignal::ContextDropped).unwrap();
    }
}

#[derive(Debug, Clone, Eq, PartialEq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "the test snapshots independent Dokany operation flags"
)]
pub(crate) struct OperationInfoDump {
    pub(crate) pid: u32,
    pub(crate) is_dir: bool,
    pub(crate) delete_pending: bool,
    pub(crate) paging_io: bool,
    pub(crate) synchronous_io: bool,
    pub(crate) no_cache: bool,
    pub(crate) single_thread: bool,
    pub(crate) mount_flags: MountFlags,
    pub(crate) mount_point: Option<U16CString>,
    pub(crate) unc_name: Option<U16CString>,
    pub(crate) timeout: Duration,
    pub(crate) allocation_unit_size: u32,
    pub(crate) sector_size: u32,
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub(crate) enum HandlerSignal {
    Mounted,
    Unmounted,
    CreateFile(u32, u32, u32, u32, u32),
    Cleanup,
    CloseFile,
    ContextDropped,
    ReadFile(u64, usize),
    WriteFile(WritePosition, Vec<u8>),
    FlushFileBuffers,
    FindFilesWithPattern(U16CString),
    SetFileAttributes(u32),
    SetFileTime(FileTimes<FileTimeOperation>),
    /// Whether the object is a directory.
    CheckDelete(bool),
    MoveFile(U16CString, bool),
    SetEndOfFile(u64),
    SetAllocationSize(u64),
    LockFile(u64, u64),
    UnlockFile(u64, u64),
    GetFileSecurity(u32, u32),
    SetFileSecurity(u32, u32, String, bool),
    OpenRequesterToken(User),
    OperationInfo(OperationInfoDump),
}

#[derive(Debug)]
pub(crate) struct TestHandler {
    tx: SyncSender<HandlerSignal>,
}

impl TestHandler {
    pub(crate) fn new(tx: SyncSender<HandlerSignal>) -> Self {
        Self { tx }
    }

    /// Report a call for the file `expected`, and refuse each other file.
    fn report(
        &self,
        file: &OpenFile<'_, Option<TestContext>>,
        expected: &str,
        signal: HandlerSignal,
    ) -> OperationResult<()> {
        check_process(file)?;
        if file.path().to_string_lossy() != expected {
            return Err(NtStatus::ACCESS_DENIED);
        }
        self.tx.send(signal).unwrap();
        Ok(())
    }
}

fn test_times() -> FileTimes {
    FileTimes {
        creation: UNIX_EPOCH,
        last_access: UNIX_EPOCH + Duration::from_secs(1),
        last_write: UNIX_EPOCH + Duration::from_secs(2),
    }
}

/// The entry that each test directory holds.
fn test_entry(name: &str) -> FindData<'_> {
    FindData {
        attributes: FileAttributes::empty(),
        times: test_times(),
        size: (1 << 32) + 2,
        name: name.into(),
    }
}

fn check_process(file: &OpenFile<'_, Option<TestContext>>) -> OperationResult<()> {
    if file.info().process_id() == process::id() {
        Ok(())
    } else {
        Err(NtStatus::ACCESS_DENIED)
    }
}

impl FileSystemHandler for TestHandler {
    type Context = Option<TestContext>;

    fn create_file(
        &self,
        request: &CreateFileRequest<'_>,
    ) -> OperationResult<CreatedFile<Self::Context>> {
        let file_name = request.path;
        let desired_access = request.desired_access.bits();
        let file_attributes = request.file_attributes.bits();
        let share_access = request.share_access.bits();
        let create_disposition = request.disposition as u32;
        let create_options = request.options.bits();
        let info = request.info;
        let file_name = file_name.to_string_lossy();
        match file_name.as_str() {
            "\\test_file_io"
            | "\\test_get_file_information"
            | "\\test_set_file_attributes"
            | "\\test_set_file_time"
            | "\\test_delete_file"
            | "\\test_move_file"
            | "\\test_set_end_of_file"
            | "\\test_set_allocation_size"
            | "\\test_lock_unlock_file"
            | "\\test_get_file_security"
            | "\\test_set_file_security"
            | "\\test_find_streams" => Ok(CreatedFile::existing(None, EntryKind::File)),
            "\\"
            | "\\test_delete_directory"
            | "\\test_find_files"
            | "\\test_find_files_with_pattern" => {
                Ok(CreatedFile::existing(None, EntryKind::Directory))
            }
            "\\test_open_requester_token" => {
                let token = info.requester_token().unwrap();
                self.tx
                    .send(HandlerSignal::OpenRequesterToken(User::of_token(
                        token.as_handle(),
                    )))
                    .unwrap();
                Ok(CreatedFile::existing(None, EntryKind::File))
            }
            "\\test_reset_timeout" => {
                thread::sleep(Duration::from_secs(14));
                info.reset_timeout(Duration::from_secs(10)).unwrap();
                thread::sleep(Duration::from_secs(7));
                Ok(CreatedFile::existing(None, EntryKind::File))
            }
            "\\test_operation_info" => {
                self.tx
                    .send(HandlerSignal::OperationInfo(OperationInfoDump {
                        pid: info.process_id(),
                        is_dir: info.is_dir(),
                        delete_pending: info.delete_pending(),
                        paging_io: info.is_paging_io(),
                        synchronous_io: info.is_synchronous_io(),
                        no_cache: info.is_uncached(),
                        single_thread: info.is_single_threaded(),
                        mount_flags: info.mount_flags(),
                        mount_point: info.mount_point().map(std::borrow::ToOwned::to_owned),
                        unc_name: info.unc_name().map(std::borrow::ToOwned::to_owned),
                        timeout: info.timeout(),
                        allocation_unit_size: info.allocation_unit_size(),
                        sector_size: info.sector_size(),
                    }))
                    .unwrap();
                Ok(CreatedFile::existing(None, EntryKind::File))
            }
            "\\test_create_file" => {
                self.tx
                    .send(HandlerSignal::CreateFile(
                        desired_access,
                        file_attributes,
                        share_access,
                        create_disposition,
                        create_options,
                    ))
                    .unwrap();
                Ok(CreatedFile::existing(None, EntryKind::File))
            }
            "\\test_panic" => panic!(),
            "\\test_close_file" => Ok(CreatedFile::existing(
                Some(TestContext {
                    tx: self.tx.clone(),
                }),
                EntryKind::File,
            )),
            _ => Err(NtStatus::ACCESS_DENIED),
        }
    }

    fn cleanup(&self, file: &OpenFile<'_, Self::Context>) {
        let path = file.path().to_string_lossy();
        if path == "\\test_close_file" {
            self.tx.send(HandlerSignal::Cleanup).unwrap();
        }
    }

    fn close_file(&self, file: &OpenFile<'_, Self::Context>) {
        let path = file.path().to_string_lossy();
        if path == "\\test_close_file" {
            self.tx.send(HandlerSignal::CloseFile).unwrap();
        }
    }

    fn read_file(
        &self,
        file: &OpenFile<'_, Self::Context>,
        offset: u64,
        buffer: &mut ReadBuffer<'_>,
    ) -> OperationResult<()> {
        let signal = HandlerSignal::ReadFile(offset, buffer.capacity());
        self.report(file, "\\test_file_io", signal)?;
        assert_eq!(buffer.append(b"test data"), 9);
        Ok(())
    }

    fn write_file(
        &self,
        file: &OpenFile<'_, Self::Context>,
        position: WritePosition,
        data: &[u8],
    ) -> OperationResult<usize> {
        let signal = HandlerSignal::WriteFile(position, data.to_vec());
        self.report(file, "\\test_file_io", signal)?;
        Ok(data.len())
    }

    fn flush_file_buffers(&self, file: &OpenFile<'_, Self::Context>) -> OperationResult<()> {
        self.report(file, "\\test_file_io", HandlerSignal::FlushFileBuffers)
    }

    fn file_information(&self, file: &OpenFile<'_, Self::Context>) -> OperationResult<FileInfo> {
        check_process(file)?;
        Ok(FileInfo {
            // The crate adds `DIRECTORY` and `NORMAL`.
            attributes: FileAttributes::empty(),
            times: test_times(),
            size: (1 << 32) + 2,
            number_of_links: 2,
            file_index: (2 << 32) + 3,
        })
    }

    fn find_files(
        &self,
        file: &OpenFile<'_, Self::Context>,
        filler: &mut DirectoryFiller<'_>,
    ) -> OperationResult<()> {
        check_process(file)?;
        if file.path().to_string_lossy() != "\\test_find_files" {
            return Err(NtStatus::ACCESS_DENIED);
        }
        filler.push(&test_entry("test_inner_file"))?;
        Ok(())
    }

    fn find_files_with_pattern(
        &self,
        file: &OpenFile<'_, Self::Context>,
        pattern: &U16CStr,
        filler: &mut DirectoryFiller<'_>,
    ) -> OperationResult<()> {
        if file.path().to_string_lossy() == "\\test_find_files" {
            return Err(NtStatus::NOT_IMPLEMENTED);
        }
        let signal = HandlerSignal::FindFilesWithPattern(pattern.to_owned());
        self.report(file, "\\test_find_files_with_pattern", signal)?;
        filler.push(&test_entry("test_inner_file_with_pattern"))?;
        Ok(())
    }

    fn set_file_attributes(
        &self,
        file: &OpenFile<'_, Self::Context>,
        attributes: FileAttributes,
    ) -> OperationResult<()> {
        // Dokany calls this function also before `set_file_time`.
        if file.path().to_string_lossy() == "\\test_set_file_time" {
            return Ok(());
        }
        let signal = HandlerSignal::SetFileAttributes(attributes.bits());
        self.report(file, "\\test_set_file_attributes", signal)
    }

    fn set_file_time(
        &self,
        file: &OpenFile<'_, Self::Context>,
        times: &FileTimes<FileTimeOperation>,
    ) -> OperationResult<()> {
        // Dokany calls this function also after `set_file_attributes`.
        if file.path().to_string_lossy() == "\\test_set_file_attributes" {
            return Ok(());
        }
        let signal = HandlerSignal::SetFileTime(*times);
        self.report(file, "\\test_set_file_time", signal)
    }

    fn check_delete(&self, file: &OpenFile<'_, Self::Context>) -> OperationResult<()> {
        let expected = if file.is_dir() {
            "\\test_delete_directory"
        } else {
            "\\test_delete_file"
        };
        self.report(file, expected, HandlerSignal::CheckDelete(file.is_dir()))
    }

    fn move_file(
        &self,
        file: &OpenFile<'_, Self::Context>,
        new_path: &U16CStr,
        replace_if_existing: bool,
    ) -> OperationResult<()> {
        let signal = HandlerSignal::MoveFile(new_path.to_owned(), replace_if_existing);
        self.report(file, "\\test_move_file", signal)
    }

    fn set_end_of_file(
        &self,
        file: &OpenFile<'_, Self::Context>,
        size: u64,
    ) -> OperationResult<()> {
        // `SetEndOfFile` of Windows changes both sizes.
        if file.path().to_string_lossy() == "\\test_set_allocation_size" {
            return Ok(());
        }
        self.report(
            file,
            "\\test_set_end_of_file",
            HandlerSignal::SetEndOfFile(size),
        )
    }

    fn set_allocation_size(
        &self,
        file: &OpenFile<'_, Self::Context>,
        size: u64,
    ) -> OperationResult<()> {
        let signal = HandlerSignal::SetAllocationSize(size);
        self.report(file, "\\test_set_allocation_size", signal)
    }

    fn lock_file(
        &self,
        file: &OpenFile<'_, Self::Context>,
        offset: u64,
        length: u64,
    ) -> OperationResult<()> {
        let signal = HandlerSignal::LockFile(offset, length);
        self.report(file, "\\test_lock_unlock_file", signal)
    }

    fn unlock_file(
        &self,
        file: &OpenFile<'_, Self::Context>,
        offset: u64,
        length: u64,
    ) -> OperationResult<()> {
        let signal = HandlerSignal::UnlockFile(offset, length);
        self.report(file, "\\test_lock_unlock_file", signal)
    }

    fn disk_space(&self, _info: &OperationInfo<'_>) -> OperationResult<DiskSpace> {
        Ok(DiskSpace {
            total: 2 * 1024 * 1024,
            free: 1024 * 1024,
            available: 512 * 1024,
        })
    }

    fn volume_information(&self, _info: &OperationInfo<'_>) -> OperationResult<VolumeInfo<'_>> {
        Ok(VolumeInfo {
            name: "Test Drive".into(),
            serial_number: 1,
            max_component_length: 255,
            features: VolumeFeatures::CASE_PRESERVED_NAMES
                | VolumeFeatures::CASE_SENSITIVE_SEARCH
                | VolumeFeatures::UNICODE_ON_DISK
                | VolumeFeatures::NAMED_STREAMS,
            fs_name: "TESTFS".into(),
        })
    }

    fn mounted(&self, _mount_point: &U16CStr, _info: &OperationInfo<'_>) {
        self.tx.send(HandlerSignal::Mounted).unwrap();
    }

    fn unmounted(&self, _info: &OperationInfo<'_>) {
        self.tx.send(HandlerSignal::Unmounted).unwrap();
    }

    fn file_security(
        &self,
        file: &OpenFile<'_, Self::Context>,
        parts: SecurityInformation,
        buffer: &mut [u8],
    ) -> OperationResult<usize> {
        let descriptor = owner_descriptor();
        // Windows Server also asks for the resource attributes of a file that
        // it opens. The test asks only for the owner.
        if parts != SecurityInformation::ATTRIBUTE {
            let signal = HandlerSignal::GetFileSecurity(parts.bits(), len_u32(buffer.len()));
            self.report(file, "\\test_get_file_security", signal)?;
        }
        if let Some(target) = buffer.get_mut(..descriptor.len()) {
            target.copy_from_slice(descriptor.as_bytes());
        }
        Ok(descriptor.len())
    }

    fn set_file_security(
        &self,
        file: &OpenFile<'_, Self::Context>,
        parts: SecurityInformation,
        descriptor: &[u8],
    ) -> OperationResult<()> {
        let (sid, owner_defaulted) = descriptor_owner(descriptor);
        let len = len_u32(descriptor.len());
        let signal = HandlerSignal::SetFileSecurity(len, parts.bits(), sid, owner_defaulted);
        self.report(file, "\\test_set_file_security", signal)
    }

    fn find_streams(
        &self,
        file: &OpenFile<'_, Self::Context>,
        filler: &mut StreamFiller<'_>,
    ) -> OperationResult<()> {
        check_process(file)?;
        if file.path().to_string_lossy() != "\\test_find_streams" {
            return Err(NtStatus::ACCESS_DENIED);
        }
        filler.push(&FindStreamData {
            size: 42,
            name: "::$DATA".into(),
        })?;
        Ok(())
    }
}
