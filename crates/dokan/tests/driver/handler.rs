//! A handler that reports each call to the test.

use std::{
    os::windows::io::AsHandle,
    process,
    sync::mpsc::SyncSender,
    thread,
    time::{Duration, UNIX_EPOCH},
};

use dokan::status::{STATUS_ACCESS_DENIED, STATUS_NOT_IMPLEMENTED};
use dokan::{
    CreateFileInfo, DirectoryFiller, DiskSpaceInfo, FileInfo, FileSystemHandler, FileTimeOperation,
    FindData, FindStreamData, MountFlags, OperationInfo, OperationResult, SecurityInformation,
    StreamFiller, VolumeInfo,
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
    pub(crate) write_to_eof: bool,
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
    WriteFile(i64, Vec<u8>),
    FlushFileBuffers,
    FindFilesWithPattern(U16CString),
    SetFileAttributes(u32),
    SetFileTime(FileTimeOperation, FileTimeOperation, FileTimeOperation),
    DeleteFile(bool),
    DeleteDirectory(bool),
    MoveFile(U16CString, bool),
    SetEndOfFile(i64),
    SetAllocationSize(i64),
    LockFile(i64, i64),
    UnlockFile(i64, i64),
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
}

pub(crate) fn check_pid(pid: u32) -> OperationResult<()> {
    if process::id() == pid {
        Ok(())
    } else {
        Err(STATUS_ACCESS_DENIED)
    }
}

impl FileSystemHandler for TestHandler {
    type Context = Option<TestContext>;

    #[expect(
        clippy::too_many_lines,
        reason = "the integration handler routes all create-path scenarios in one callback"
    )]
    fn create_file(
        &self,
        request: &dokan::CreateFileRequest<'_, Self>,
    ) -> OperationResult<CreateFileInfo<Self::Context>> {
        let file_name = request.path;
        let desired_access = request.desired_access.bits();
        let file_attributes = request.file_attributes.bits();
        let share_access = request.share_access.bits();
        let create_disposition = request.disposition as u32;
        let create_options = request.options.bits();
        let info = request.operation;
        let file_name = file_name.to_string_lossy();
        match file_name.as_ref() {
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
            | "\\test_get_file_security_overflow"
            | "\\test_set_file_security"
            | "\\test_find_streams" => Ok(CreateFileInfo {
                context: None,
                is_dir: false,
                new_file_created: false,
            }),
            "\\"
            | "\\test_delete_directory"
            | "\\test_find_files"
            | "\\test_find_files_with_pattern" => Ok(CreateFileInfo {
                context: None,
                is_dir: true,
                new_file_created: false,
            }),
            "\\test_open_requester_token" => {
                let token = info.requester_token().unwrap();
                self.tx
                    .send(HandlerSignal::OpenRequesterToken(User::of_token(
                        token.as_handle(),
                    )))
                    .unwrap();
                Ok(CreateFileInfo {
                    context: None,
                    is_dir: false,
                    new_file_created: false,
                })
            }
            "\\test_reset_timeout" => {
                thread::sleep(Duration::from_secs(14));
                assert!(info.reset_timeout(Duration::from_secs(10)));
                thread::sleep(Duration::from_secs(7));
                Ok(CreateFileInfo {
                    context: None,
                    is_dir: false,
                    new_file_created: false,
                })
            }
            "\\test_operation_info" => {
                self.tx
                    .send(HandlerSignal::OperationInfo(OperationInfoDump {
                        pid: info.pid(),
                        is_dir: info.is_dir(),
                        delete_pending: info.delete_pending(),
                        paging_io: info.paging_io(),
                        synchronous_io: info.synchronous_io(),
                        no_cache: info.no_cache(),
                        write_to_eof: info.write_to_eof(),
                        single_thread: info.single_thread(),
                        mount_flags: info.mount_flags(),
                        mount_point: info.mount_point().map(std::borrow::ToOwned::to_owned),
                        unc_name: info.unc_name().map(std::borrow::ToOwned::to_owned),
                        timeout: info.timeout(),
                        allocation_unit_size: info.allocation_unit_size(),
                        sector_size: info.sector_size(),
                    }))
                    .unwrap();
                Ok(CreateFileInfo {
                    context: None,
                    is_dir: false,
                    new_file_created: false,
                })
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
                Ok(CreateFileInfo {
                    context: None,
                    is_dir: false,
                    new_file_created: false,
                })
            }
            "\\test_panic" => panic!(),
            "\\test_close_file" => Ok(CreateFileInfo {
                context: Some(TestContext {
                    tx: self.tx.clone(),
                }),
                is_dir: false,
                new_file_created: false,
            }),
            _ => Err(STATUS_ACCESS_DENIED),
        }
    }

    fn cleanup(
        &self,
        file_name: &U16CStr,
        _info: &OperationInfo<'_, Self>,
        _context: &Self::Context,
    ) {
        let file_name = file_name.to_string_lossy();
        if &file_name == "\\test_close_file" {
            self.tx.send(HandlerSignal::Cleanup).unwrap();
        }
    }

    fn close_file(
        &self,
        file_name: &U16CStr,
        _info: &OperationInfo<'_, Self>,
        _context: &Self::Context,
    ) {
        let file_name = file_name.to_string_lossy();
        if &file_name == "\\test_close_file" {
            self.tx.send(HandlerSignal::CloseFile).unwrap();
        }
    }

    fn read_file(
        &self,
        file_name: &U16CStr,
        offset: u64,
        buffer: &mut [u8],
        info: &OperationInfo<'_, Self>,
        _context: &Self::Context,
    ) -> OperationResult<u32> {
        check_pid(info.pid())?;
        let file_name = file_name.to_string_lossy();
        if &file_name == "\\test_file_io" {
            let data = "test data".as_bytes();
            assert!(data.len() <= buffer.len());
            buffer[..data.len()].copy_from_slice(data);
            self.tx
                .send(HandlerSignal::ReadFile(offset, buffer.len()))
                .unwrap();
            Ok(len_u32(data.len()))
        } else {
            Err(STATUS_ACCESS_DENIED)
        }
    }

    fn write_file(
        &self,
        file_name: &U16CStr,
        offset: i64,
        buffer: &[u8],
        info: &OperationInfo<'_, Self>,
        _context: &Self::Context,
    ) -> OperationResult<u32> {
        check_pid(info.pid())?;
        let file_name = file_name.to_string_lossy();
        if &file_name == "\\test_file_io" {
            self.tx
                .send(HandlerSignal::WriteFile(offset, Vec::from(buffer)))
                .unwrap();
            Ok(len_u32(buffer.len()))
        } else {
            Err(STATUS_ACCESS_DENIED)
        }
    }

    fn flush_file_buffers(
        &self,
        file_name: &U16CStr,
        info: &OperationInfo<'_, Self>,
        _context: &Self::Context,
    ) -> OperationResult<()> {
        check_pid(info.pid())?;
        let file_name = file_name.to_string_lossy();
        if &file_name == "\\test_file_io" {
            self.tx.send(HandlerSignal::FlushFileBuffers).unwrap();
            Ok(())
        } else {
            Err(STATUS_ACCESS_DENIED)
        }
    }

    fn get_file_information(
        &self,
        _file_name: &U16CStr,
        info: &OperationInfo<'_, Self>,
        _context: &Self::Context,
    ) -> OperationResult<FileInfo> {
        check_pid(info.pid())?;
        Ok(FileInfo {
            attributes: if info.is_dir() {
                dokan::FileAttributes::DIRECTORY
            } else {
                dokan::FileAttributes::NORMAL
            },
            creation_time: UNIX_EPOCH,
            last_access_time: UNIX_EPOCH + Duration::from_secs(1),
            last_write_time: UNIX_EPOCH + Duration::from_secs(2),
            file_size: (1 << 32) + 2,
            number_of_links: 2,
            file_index: (2 << 32) + 3,
        })
    }

    fn find_files(
        &self,
        file_name: &U16CStr,
        filler: &mut DirectoryFiller<'_>,
        info: &OperationInfo<'_, Self>,
        _context: &Self::Context,
    ) -> OperationResult<()> {
        check_pid(info.pid())?;
        let file_name = file_name.to_string_lossy();
        match file_name.as_ref() {
            "\\test_find_files" => filler
                .push(&FindData {
                    attributes: dokan::FileAttributes::NORMAL,
                    creation_time: UNIX_EPOCH,
                    last_access_time: UNIX_EPOCH + Duration::from_secs(1),
                    last_write_time: UNIX_EPOCH + Duration::from_secs(2),
                    file_size: (1 << 32) + 2,
                    file_name: "test_inner_file".into(),
                })
                .map(|_| ())
                .map_err(Into::into),
            _ => Err(STATUS_ACCESS_DENIED),
        }
    }

    fn find_files_with_pattern(
        &self,
        file_name: &U16CStr,
        pattern: &U16CStr,
        filler: &mut DirectoryFiller<'_>,
        info: &OperationInfo<'_, Self>,
        _context: &Self::Context,
    ) -> OperationResult<()> {
        check_pid(info.pid())?;
        let file_name = file_name.to_string_lossy();
        match file_name.as_ref() {
            "\\test_find_files" => Err(STATUS_NOT_IMPLEMENTED),
            "\\test_find_files_with_pattern" => filler
                .push(&FindData {
                    attributes: dokan::FileAttributes::NORMAL,
                    creation_time: UNIX_EPOCH,
                    last_access_time: UNIX_EPOCH + Duration::from_secs(1),
                    last_write_time: UNIX_EPOCH + Duration::from_secs(2),
                    file_size: (1 << 32) + 2,
                    file_name: "test_inner_file_with_pattern".into(),
                })
                .map(|_| {
                    self.tx
                        .send(HandlerSignal::FindFilesWithPattern(pattern.to_owned()))
                        .unwrap();
                })
                .map_err(Into::into),
            _ => Err(STATUS_ACCESS_DENIED),
        }
    }

    fn set_file_attributes(
        &self,
        file_name: &U16CStr,
        file_attributes: dokan::FileAttributes,
        info: &OperationInfo<'_, Self>,
        _context: &Self::Context,
    ) -> OperationResult<()> {
        check_pid(info.pid())?;
        let file_name = file_name.to_string_lossy();
        match file_name.as_ref() {
            "\\test_set_file_attributes" => {
                self.tx
                    .send(HandlerSignal::SetFileAttributes(file_attributes.bits()))
                    .unwrap();
                Ok(())
            }
            "\\test_set_file_time" => Ok(()),
            _ => Err(STATUS_ACCESS_DENIED),
        }
    }

    fn set_file_time(
        &self,
        file_name: &U16CStr,
        creation_time: FileTimeOperation,
        last_access_time: FileTimeOperation,
        last_write_time: FileTimeOperation,
        info: &OperationInfo<'_, Self>,
        _context: &Self::Context,
    ) -> OperationResult<()> {
        check_pid(info.pid())?;
        let file_name = file_name.to_string_lossy();
        match file_name.as_ref() {
            "\\test_set_file_time" => {
                self.tx
                    .send(HandlerSignal::SetFileTime(
                        creation_time,
                        last_access_time,
                        last_write_time,
                    ))
                    .unwrap();
                Ok(())
            }
            "\\test_set_file_attributes" => Ok(()),
            _ => Err(STATUS_ACCESS_DENIED),
        }
    }

    fn delete_file(
        &self,
        file_name: &U16CStr,
        info: &OperationInfo<'_, Self>,
        _context: &Self::Context,
    ) -> OperationResult<()> {
        check_pid(info.pid())?;
        let file_name = file_name.to_string_lossy();
        if &file_name == "\\test_delete_file" {
            self.tx
                .send(HandlerSignal::DeleteFile(info.delete_pending()))
                .unwrap();
            Ok(())
        } else {
            Err(STATUS_ACCESS_DENIED)
        }
    }

    fn delete_directory(
        &self,
        file_name: &U16CStr,
        info: &OperationInfo<'_, Self>,
        _context: &Self::Context,
    ) -> OperationResult<()> {
        check_pid(info.pid())?;
        let file_name = file_name.to_string_lossy();
        if &file_name == "\\test_delete_directory" {
            self.tx
                .send(HandlerSignal::DeleteDirectory(info.delete_pending()))
                .unwrap();
            Ok(())
        } else {
            Err(STATUS_ACCESS_DENIED)
        }
    }

    fn move_file(
        &self,
        file_name: &U16CStr,
        new_file_name: &U16CStr,
        replace_if_existing: bool,
        info: &OperationInfo<'_, Self>,
        _context: &Self::Context,
    ) -> OperationResult<()> {
        check_pid(info.pid())?;
        let file_name = file_name.to_string_lossy();
        if &file_name == "\\test_move_file" {
            self.tx
                .send(HandlerSignal::MoveFile(
                    new_file_name.to_owned(),
                    replace_if_existing,
                ))
                .unwrap();
            Ok(())
        } else {
            Err(STATUS_ACCESS_DENIED)
        }
    }

    fn set_end_of_file(
        &self,
        file_name: &U16CStr,
        offset: i64,
        info: &OperationInfo<'_, Self>,
        _context: &Self::Context,
    ) -> OperationResult<()> {
        check_pid(info.pid())?;
        let file_name = file_name.to_string_lossy();
        match file_name.as_ref() {
            "\\test_set_end_of_file" => {
                self.tx.send(HandlerSignal::SetEndOfFile(offset)).unwrap();
                Ok(())
            }
            "\\test_set_allocation_size" => Ok(()),
            _ => Err(STATUS_ACCESS_DENIED),
        }
    }

    fn set_allocation_size(
        &self,
        file_name: &U16CStr,
        alloc_size: i64,
        info: &OperationInfo<'_, Self>,
        _context: &Self::Context,
    ) -> OperationResult<()> {
        check_pid(info.pid())?;
        let file_name = file_name.to_string_lossy();
        if &file_name == "\\test_set_allocation_size" {
            self.tx
                .send(HandlerSignal::SetAllocationSize(alloc_size))
                .unwrap();
            Ok(())
        } else {
            Err(STATUS_ACCESS_DENIED)
        }
    }

    fn lock_file(
        &self,
        file_name: &U16CStr,
        offset: i64,
        length: i64,
        info: &OperationInfo<'_, Self>,
        _context: &Self::Context,
    ) -> OperationResult<()> {
        check_pid(info.pid())?;
        let file_name = file_name.to_string_lossy();
        if &file_name == "\\test_lock_unlock_file" {
            self.tx
                .send(HandlerSignal::LockFile(offset, length))
                .unwrap();
            Ok(())
        } else {
            Err(STATUS_ACCESS_DENIED)
        }
    }

    fn unlock_file(
        &self,
        file_name: &U16CStr,
        offset: i64,
        length: i64,
        info: &OperationInfo<'_, Self>,
        _context: &Self::Context,
    ) -> OperationResult<()> {
        check_pid(info.pid())?;
        let file_name = file_name.to_string_lossy();
        if &file_name == "\\test_lock_unlock_file" {
            self.tx
                .send(HandlerSignal::UnlockFile(offset, length))
                .unwrap();
            Ok(())
        } else {
            Err(STATUS_ACCESS_DENIED)
        }
    }

    fn get_disk_free_space(
        &self,
        _info: &OperationInfo<'_, Self>,
    ) -> OperationResult<DiskSpaceInfo> {
        Ok(DiskSpaceInfo {
            byte_count: 2 * 1024 * 1024,
            free_byte_count: 1024 * 1024,
            available_byte_count: 512 * 1024,
        })
    }

    fn get_volume_information(
        &self,
        _info: &OperationInfo<'_, Self>,
    ) -> OperationResult<VolumeInfo<'_>> {
        Ok(VolumeInfo {
            name: "Test Drive".into(),
            serial_number: 1,
            max_component_length: 255,
            features: dokan::VolumeFeatures::CASE_PRESERVED_NAMES
                | dokan::VolumeFeatures::CASE_SENSITIVE_SEARCH
                | dokan::VolumeFeatures::UNICODE_ON_DISK
                | dokan::VolumeFeatures::NAMED_STREAMS,
            fs_name: "TESTFS".into(),
        })
    }

    fn mounted(
        &self,
        _mount_point: &U16CStr,
        _info: &OperationInfo<'_, Self>,
    ) -> OperationResult<()> {
        self.tx.send(HandlerSignal::Mounted).unwrap();
        Ok(())
    }

    fn unmounted(&self, _info: &OperationInfo<'_, Self>) -> OperationResult<()> {
        self.tx.send(HandlerSignal::Unmounted).unwrap();
        Ok(())
    }

    fn get_file_security(
        &self,
        file_name: &U16CStr,
        security_information: SecurityInformation,
        security_descriptor: &mut [u8],
        info: &OperationInfo<'_, Self>,
        _context: &Self::Context,
    ) -> OperationResult<usize> {
        check_pid(info.pid())?;
        let file_name = file_name.to_string_lossy();
        match file_name.as_ref() {
            "\\test_get_file_security" => {
                self.tx
                    .send(HandlerSignal::GetFileSecurity(
                        security_information.bits(),
                        len_u32(security_descriptor.len()),
                    ))
                    .unwrap();
                let desc = owner_descriptor();
                let result = Ok(desc.len());
                if desc.len() <= security_descriptor.len() {
                    security_descriptor[..desc.len()].copy_from_slice(desc.as_bytes());
                }
                result
            }
            "\\test_get_file_security_overflow" => Ok(security_descriptor.len() + 1),
            _ => Err(STATUS_ACCESS_DENIED),
        }
    }

    fn set_file_security(
        &self,
        file_name: &U16CStr,
        security_information: SecurityInformation,
        security_descriptor: &[u8],
        info: &OperationInfo<'_, Self>,
        _context: &Self::Context,
    ) -> OperationResult<()> {
        check_pid(info.pid())?;
        let file_name = file_name.to_string_lossy();
        if &file_name == "\\test_set_file_security" {
            let (sid, owner_defaulted) = descriptor_owner(security_descriptor);
            self.tx
                .send(HandlerSignal::SetFileSecurity(
                    len_u32(security_descriptor.len()),
                    security_information.bits(),
                    sid,
                    owner_defaulted,
                ))
                .unwrap();
            Ok(())
        } else {
            Err(STATUS_ACCESS_DENIED)
        }
    }

    fn find_streams(
        &self,
        file_name: &U16CStr,
        filler: &mut StreamFiller<'_>,
        info: &OperationInfo<'_, Self>,
        _context: &Self::Context,
    ) -> OperationResult<()> {
        check_pid(info.pid())?;
        let file_name = file_name.to_string_lossy();
        if &file_name == "\\test_find_streams" {
            filler
                .push(&FindStreamData {
                    size: 42,
                    name: "::$DATA".into(),
                })
                .map(|_| ())
                .map_err(Into::into)
        } else {
            Err(STATUS_ACCESS_DENIED)
        }
    }
}
