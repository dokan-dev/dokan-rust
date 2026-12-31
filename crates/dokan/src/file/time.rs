//! The conversion between `SystemTime` and `FILETIME`.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use dokan_sys::FILETIME;

/// The time from 1601-01-01, the epoch of `FILETIME`, to the Unix epoch.
const FILETIME_OFFSET: Duration = Duration::from_secs(11_644_473_600);

/// Return the low and the high half of a number.
pub(crate) const fn split(value: u64) -> (u32, u32) {
    let bytes = value.to_le_bytes();
    (
        u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
        u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
    )
}

/// Convert a time to units of 100 nanoseconds since 1601.
///
/// A time before 1601 becomes zero.
pub(crate) fn to_filetime(time: SystemTime) -> FILETIME {
    let ticks = time
        .duration_since(UNIX_EPOCH - FILETIME_OFFSET)
        .map_or(0, |duration| duration.as_nanos() / 100);
    let (low, high) = split(u64::try_from(ticks).unwrap_or(u64::MAX));
    FILETIME {
        dwLowDateTime: low,
        dwHighDateTime: high,
    }
}

/// The three times of a file.
///
/// The fields hold a [`SystemTime`] in a [`FileInfo`](crate::FileInfo) and a
/// [`FileTimeOperation`] in
/// [`set_file_time`](crate::FileSystemHandler::set_file_time).
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct FileTimes<T = SystemTime> {
    /// Time of the creation.
    pub creation: T,
    /// Time of the last access.
    pub last_access: T,
    /// Time of the last write.
    pub last_write: T,
}

impl<T: Copy> FileTimes<T> {
    /// Use one value for the three times.
    #[must_use]
    pub const fn same(time: T) -> Self {
        Self {
            creation: time,
            last_access: time,
            last_write: time,
        }
    }
}

/// The Unix epoch, for a file system without times.
impl Default for FileTimes {
    fn default() -> Self {
        Self::same(UNIX_EPOCH)
    }
}

/// What to do with one time of a file.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum FileTimeOperation {
    /// Set this time.
    SetTime(SystemTime),
    /// Do not change the time.
    DontChange,
    /// Do not change the time, and do not update it for later operations of
    /// this open file.
    DisableUpdate,
    /// Do not change the time, and again update it for later operations of this
    /// open file.
    ResumeUpdate,
}

impl FileTimeOperation {
    /// Return the time to set, or `None` if the time does not change.
    #[must_use]
    pub const fn new_time(self) -> Option<SystemTime> {
        match self {
            Self::SetTime(time) => Some(time),
            Self::DontChange | Self::DisableUpdate | Self::ResumeUpdate => None,
        }
    }

    /// Convert the optional time that Dokany passes.
    ///
    /// Return `None` for a time that Windows cannot represent.
    pub(crate) fn from_raw(time: Option<&FILETIME>) -> Option<Self> {
        let Some(time) = time else {
            return Some(Self::DontChange);
        };
        let ticks = u64::from(time.dwLowDateTime) | (u64::from(time.dwHighDateTime) << 32);
        Some(match ticks {
            0 => Self::DontChange,
            u64::MAX => Self::DisableUpdate,
            value if value == u64::MAX - 1 => Self::ResumeUpdate,
            _ => {
                let since_epoch =
                    Duration::from_micros(ticks / 10) + Duration::from_nanos(ticks % 10 * 100);
                Self::SetTime((UNIX_EPOCH - FILETIME_OFFSET).checked_add(since_epoch)?)
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn from_ticks(ticks: u64) -> Option<FileTimeOperation> {
        let (low, high) = split(ticks);
        FileTimeOperation::from_raw(Some(&FILETIME {
            dwLowDateTime: low,
            dwHighDateTime: high,
        }))
    }

    fn ticks(time: SystemTime) -> u64 {
        let time = to_filetime(time);
        u64::from(time.dwLowDateTime) | (u64::from(time.dwHighDateTime) << 32)
    }

    #[test]
    fn control_values_are_not_times() {
        assert_eq!(
            FileTimeOperation::from_raw(None),
            Some(FileTimeOperation::DontChange)
        );
        assert_eq!(from_ticks(0), Some(FileTimeOperation::DontChange));
        assert_eq!(from_ticks(u64::MAX), Some(FileTimeOperation::DisableUpdate));
        assert_eq!(
            from_ticks(u64::MAX - 1),
            Some(FileTimeOperation::ResumeUpdate)
        );
    }

    #[test]
    fn ticks_count_from_the_windows_epoch() {
        let unix_epoch = FILETIME_OFFSET.as_secs() * 10_000_000;
        for (ticks, time) in [
            (unix_epoch, UNIX_EPOCH),
            (unix_epoch + 1, UNIX_EPOCH + Duration::from_nanos(100)),
        ] {
            assert_eq!(from_ticks(ticks), Some(FileTimeOperation::SetTime(time)));
        }
    }

    #[test]
    fn a_time_out_of_range_is_none() {
        assert_eq!(from_ticks(1 << 63), None);
    }

    #[test]
    fn a_time_becomes_ticks() {
        let epoch = UNIX_EPOCH - FILETIME_OFFSET;
        for (time, expected) in [
            (epoch, 0),
            (epoch + Duration::from_nanos(99), 0),
            (epoch + Duration::from_nanos(100), 1),
            (UNIX_EPOCH, FILETIME_OFFSET.as_secs() * 10_000_000),
        ] {
            assert_eq!(ticks(time), expected);
        }
        if let Some(earlier) = epoch.checked_sub(Duration::from_secs(1)) {
            assert_eq!(ticks(earlier), 0);
        }
    }

    #[test]
    fn a_split_keeps_both_halves() {
        assert_eq!(split(0xFEDC_BA98_7654_3210), (0x7654_3210, 0xFEDC_BA98));
        assert_eq!(split(u64::MAX), (u32::MAX, u32::MAX));
    }
}
