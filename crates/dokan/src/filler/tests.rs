//! Tests of the fillers with C functions of the tests.

use std::{
    ptr,
    sync::atomic::{AtomicUsize, Ordering},
    time::SystemTime,
};

use super::{
    entry::{MAX_PATH, MAX_STREAM_NAME},
    *,
};
use crate::FileAttributes;

static CALLBACK_COUNT: AtomicUsize = AtomicUsize::new(0);

#[expect(unsafe_code, reason = "the type of the callback is unsafe")]
unsafe extern "system" fn full_directory_callback(
    _data: *mut WIN32_FIND_DATAW,
    _info: PDOKAN_FILE_INFO,
) -> c_int {
    CALLBACK_COUNT.fetch_add(1, Ordering::Relaxed);
    1
}

#[expect(unsafe_code, reason = "the type of the callback is unsafe")]
unsafe extern "system" fn accepting_stream_callback(
    data: *mut WIN32_FIND_STREAM_DATA,
    _context: PVOID,
) -> BOOL {
    let expected = [
        u16::from(b':'),
        u16::from(b':'),
        u16::from(b'$'),
        u16::from(b'D'),
        u16::from(b'A'),
        u16::from(b'T'),
        u16::from(b'A'),
        0,
    ];
    // SAFETY: The filler passes a valid entry.
    let data = unsafe { &*data };
    i32::from(data.cStreamName.starts_with(&expected))
}

fn find_data(name: &str) -> FindData<'_> {
    FindData {
        attributes: FileAttributes::NORMAL,
        creation_time: SystemTime::UNIX_EPOCH,
        last_access_time: SystemTime::UNIX_EPOCH,
        last_write_time: SystemTime::UNIX_EPOCH,
        size: u64::MAX,
        name: name.into(),
    }
}

#[test]
fn find_data_accepts_the_largest_terminated_name() {
    let file_name = "a".repeat(MAX_PATH - 1);
    let raw = find_data(&file_name)
        .to_raw_struct()
        .expect("a MAX_PATH-sized terminated name must fit");

    assert_eq!(raw.cFileName[MAX_PATH - 1], 0);
    assert_eq!(raw.nFileSizeLow, u32::MAX);
    assert_eq!(raw.nFileSizeHigh, u32::MAX);
}

#[test]
fn find_data_rejects_invalid_names() {
    let too_large = "a".repeat(MAX_PATH);
    assert!(matches!(
        find_data(&too_large).to_raw_struct(),
        Err(FillDataError::NameTooLong)
    ));
    assert!(matches!(
        find_data("a\0b").to_raw_struct(),
        Err(FillDataError::EmbeddedNul)
    ));
}

#[test]
fn stream_data_checks_its_independent_name_limit() {
    let largest = "s".repeat(MAX_STREAM_NAME - 1);
    let too_large = "s".repeat(MAX_STREAM_NAME);

    assert!(
        FindStreamData {
            size: i64::MAX as u64,
            name: largest.as_str().into(),
        }
        .to_raw_struct()
        .is_ok()
    );
    assert!(matches!(
        FindStreamData {
            size: 0,
            name: too_large.as_str().into(),
        }
        .to_raw_struct(),
        Err(FillDataError::NameTooLong)
    ));
}

#[expect(unsafe_code, reason = "the test makes a filler")]
#[test]
fn directory_filler_stops_after_the_native_buffer_is_full() {
    CALLBACK_COUNT.store(0, Ordering::Relaxed);
    // SAFETY: The test functions do not use the argument.
    let mut filler =
        unsafe { DirectoryFiller::new(Some(full_directory_callback), ptr::null_mut()) }
            .expect("callback is present");
    let data = find_data("entry");

    assert_eq!(filler.fill([data, data]), Ok(FillDataStatus::BufferFull));
    assert_eq!(filler.push(&data), Ok(FillDataStatus::BufferFull));
    assert_eq!(CALLBACK_COUNT.load(Ordering::Relaxed), 1);
}

#[expect(unsafe_code, reason = "the test makes a filler")]
#[test]
fn stream_filler_encodes_and_submits_a_borrowed_name() {
    // SAFETY: The test functions do not use the argument.
    let mut filler = unsafe { StreamFiller::new(Some(accepting_stream_callback), ptr::null_mut()) }
        .expect("callback is present");
    let data = FindStreamData {
        size: 42,
        name: "::$DATA".into(),
    };

    assert_eq!(filler.push(&data), Ok(FillDataStatus::Continue));
    assert!(!filler.is_full());
}

#[test]
fn a_stream_size_must_fit() {
    let stream = FindStreamData {
        size: 1 << 63,
        name: "::$DATA".into(),
    };
    assert!(matches!(
        stream.to_raw_struct(),
        Err(FillDataError::SizeTooLarge)
    ));
}
