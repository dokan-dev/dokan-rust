//! The patterns of a directory search.

use dokan_sys::DokanIsNameInExpression;
use widestring::U16CStr;

/// Return whether a name matches a pattern of a directory search.
///
/// Use it in
/// [`find_files_with_pattern`](crate::FileSystemHandler::find_files_with_pattern).
/// The function follows `FsRtlIsNameInExpression` of the kernel. Besides `*` and
/// `?`, a pattern can hold the wildcards `<`, `>` and `"` of DOS.
///
/// ```
/// use dokan::is_name_in_expression;
/// use widestring::u16cstr;
///
/// assert!(is_name_in_expression(u16cstr!("*.TXT"), u16cstr!("notes.txt"), true));
/// assert!(!is_name_in_expression(u16cstr!("*.TXT"), u16cstr!("notes.txt"), false));
/// ```
#[must_use]
#[expect(unsafe_code, reason = "the comparison is a C function")]
pub fn is_name_in_expression(
    expression: impl AsRef<U16CStr>,
    name: impl AsRef<U16CStr>,
    ignore_case: bool,
) -> bool {
    // SAFETY: Both texts are terminated, and the function only reads them.
    unsafe {
        DokanIsNameInExpression(
            expression.as_ref().as_ptr(),
            name.as_ref().as_ptr(),
            ignore_case.into(),
        ) != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pattern_selects_names() {
        use widestring::u16cstr;

        for (pattern, name, ignore_case, expected) in [
            (u16cstr!("foo"), u16cstr!("foo"), true, true),
            (u16cstr!("*"), u16cstr!("foo"), true, true),
            (u16cstr!("?"), u16cstr!("x"), true, true),
            (u16cstr!("?"), u16cstr!("foo"), true, false),
            (u16cstr!("F*"), u16cstr!("foo"), true, true),
            (u16cstr!("F*"), u16cstr!("foo"), false, false),
        ] {
            assert_eq!(is_name_in_expression(pattern, name, ignore_case), expected);
        }
    }
}
