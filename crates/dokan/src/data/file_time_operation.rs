use std::time::{Duration, SystemTime, UNIX_EPOCH};

use dokan_sys::FILETIME;

use crate::to_file_time::FILETIME_OFFSET;

/// Operation to perform on a file's corresponding time information.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum FileTimeOperation {
    /// Set corresponding time information of the file.
    SetTime(SystemTime),
    /// Don't change corresponding time information of the file.
    DontChange,
    /// Disable update of corresponding time information caused by further operations on the file handle.
    DisableUpdate,
    /// Resume update of corresponding time information caused by further operations on the file handle.
    ResumeUpdate,
}

impl FileTimeOperation {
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
    use crate::to_file_time::split_u64;

    fn from_ticks(ticks: u64) -> Option<FileTimeOperation> {
        let (low, high) = split_u64(ticks);
        FileTimeOperation::from_raw(Some(&FILETIME {
            dwLowDateTime: low,
            dwHighDateTime: high,
        }))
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
}
