//! Host path spelling rules for a cache file and its dot-suffixed side files.
#[inline]
pub(super) fn contains(name: &[u8], base: &[u8]) -> bool {
    #[cfg(not(windows))]
    {
        name == base
            || name
                .strip_prefix(base)
                .is_some_and(|tail| tail.starts_with(b"."))
    }
    #[cfg(windows)]
    {
        if name.is_ascii() && base.is_ascii() {
            return name.eq_ignore_ascii_case(base)
                || (name.get(base.len()) == Some(&b'.')
                    && name[..base.len()].eq_ignore_ascii_case(base));
        }
        let name = wide(name);
        let base = wide(base);
        ordinal(&name, &base)
            || (name.get(base.len()) == Some(&u16::from(b'.'))
                && ordinal(&name[..base.len()], &base))
    }
}
#[cfg(windows)]
#[cold]
fn wide(bytes: &[u8]) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt as _;
    // SAFETY: callers supply encoded OsStr bytes or a filename tail cut at an
    // ASCII separator; neither operation splits a WTF-8 code point.
    unsafe { std::ffi::OsStr::from_encoded_bytes_unchecked(bytes) }
        .encode_wide()
        .collect()
}
#[cfg(windows)]
#[cold]
fn ordinal(left: &[u16], right: &[u16]) -> bool {
    let (Ok(left_len), Ok(right_len)) = (i32::try_from(left.len()), i32::try_from(right.len()))
    else {
        return false;
    };
    // SAFETY: both UTF-16 buffers remain live for their explicit lengths.
    unsafe {
        windows_sys::Win32::Globalization::CompareStringOrdinal(
            left.as_ptr(),
            left_len,
            right.as_ptr(),
            right_len,
            1,
        ) == windows_sys::Win32::Globalization::CSTR_EQUAL
    }
}
