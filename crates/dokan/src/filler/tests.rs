//! Tests of the fillers with C functions of the tests.

use std::{
    ptr,
    sync::atomic::{AtomicUsize, Ordering},
};

use super::{
    entry::{MAX_PATH, MAX_STREAM_NAME},
    *,
};
use crate::{FileAttributes, FileTimes};

static CALLBACK_COUNT: AtomicUsize = AtomicUsize::new(0);
static STREAM_COUNT: AtomicUsize = AtomicUsize::new(0);

#[expect(unsafe_code, reason = "the type of the callback is unsafe")]
unsafe extern "system" fn full_directory_callback(
    _data: *mut WIN32_FIND_DATAW,
    _info: PDOKAN_FILE_INFO,
) -> c_int {
    CALLBACK_COUNT.fetch_add(1, Ordering::Relaxed);
    1
}

/// Accept one stream. In contrast to a directory, zero means that the buffer is
/// full.
#[expect(unsafe_code, reason = "the type of the callback is unsafe")]
unsafe extern "system" fn one_stream_callback(
    _data: *mut WIN32_FIND_STREAM_DATA,
    _context: PVOID,
) -> BOOL {
    BOOL::from(STREAM_COUNT.fetch_add(1, Ordering::Relaxed) == 0)
}

fn find_data(name: &str) -> FindData<'_> {
    FindData {
        attributes: FileAttributes::NORMAL,
        times: FileTimes::default(),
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
fn stream_data_checks_its_own_limits() {
    let largest = "s".repeat(MAX_STREAM_NAME - 1);
    let too_large = "s".repeat(MAX_STREAM_NAME);
    let max_size = i64::MAX.unsigned_abs();
    for (size, name, expected) in [
        (max_size, &largest, Ok(())),
        (0, &too_large, Err(FillDataError::NameTooLong)),
        (max_size + 1, &largest, Err(FillDataError::SizeTooLarge)),
    ] {
        let name = name.as_str().into();
        let raw = FindStreamData { size, name }.to_raw_struct();
        assert_eq!(raw.map(drop), expected);
    }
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

    assert_eq!(filler.fill([data, data]), Ok(()));
    assert!(filler.is_full());
    assert_eq!(filler.push(&data), Ok(()));
    assert_eq!(CALLBACK_COUNT.load(Ordering::Relaxed), 1);
}

#[expect(unsafe_code, reason = "the test makes a filler")]
#[test]
fn stream_filler_stops_after_the_native_buffer_is_full() {
    // SAFETY: The test functions do not use the argument.
    let mut filler = unsafe { StreamFiller::new(Some(one_stream_callback), ptr::null_mut()) }
        .expect("callback is present");
    let data = FindStreamData {
        size: 42,
        name: "::$DATA".into(),
    };

    assert_eq!(filler.push(&data), Ok(()));
    assert!(!filler.is_full());
    assert_eq!(filler.fill([data, data]), Ok(()));
    assert!(filler.is_full());
    assert_eq!(STREAM_COUNT.load(Ordering::Relaxed), 2);
}
