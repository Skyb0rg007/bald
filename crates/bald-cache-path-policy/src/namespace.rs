//! Host path spelling rules for a cache file and its dot-suffixed side files.
#[inline]
pub(super) fn contains(name: &[u8], base: &[u8]) -> bool {
    #[cfg(not(windows))]
    {
        if let (Some(name_head), Some(base_head)) =
            (name.first_chunk::<4>(), base.first_chunk::<4>())
            && name_head != base_head
        {
            return false;
        }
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

#[cfg(all(test, not(windows)))]
mod tests {
    use super::contains;

    fn previous(name: &[u8], base: &[u8]) -> bool {
        name == base
            || name
                .strip_prefix(base)
                .is_some_and(|tail| tail.starts_with(b"."))
    }

    #[test]
    fn namespace_prefix_filter_preserves_empty_short_unicode_and_dot_boundaries() {
        for base in ["", "c", "abc", "abcd", "cache", "cache.db", "é", "ééx"] {
            for suffix in ["", ".", ".inputs", ".victim.o", "-neighbor", "next"] {
                let name = format!("{base}{suffix}");
                assert_eq!(
                    contains(name.as_bytes(), base.as_bytes()),
                    previous(name.as_bytes(), base.as_bytes())
                );
                assert_eq!(
                    contains(b"s0000.o", base.as_bytes()),
                    previous(b"s0000.o", base.as_bytes())
                );
            }
        }
    }

    #[test]
    fn namespace_prefix_filter_matches_the_original_for_arbitrary_native_bytes() {
        let mut state = 17u64;
        for case in 0..8192 {
            let mut byte = || {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                (state >> 32) as u8
            };
            let base: Vec<_> = (0..case % 17).map(|_| byte()).collect();
            let mut name: Vec<_> = (0..case % 31).map(|_| byte()).collect();
            if case % 3 == 0 {
                name.splice(.., base.iter().copied().chain([b'.', byte()]));
            }
            assert_eq!(
                contains(&name, &base),
                previous(&name, &base),
                "case {case}"
            );
        }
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
