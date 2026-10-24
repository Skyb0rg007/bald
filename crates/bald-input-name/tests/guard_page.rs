//! Exercise name scanning and hashing beside inaccessible Linux pages.
#![cfg(target_os = "linux")]

use bald_input_name::{NameHashContext, c_str, c_str_hash2, find_nul, name_confirm};

#[test]
fn terminated_and_unterminated_names_stop_at_the_mapping_boundary() {
    // SAFETY: sysconf reads a scalar process property.
    let page = usize::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).unwrap();
    // SAFETY: create an owned anonymous reservation; no live memory is replaced.
    let mapping = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            page * 4,
            libc::PROT_NONE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    assert_ne!(mapping, libc::MAP_FAILED);
    struct Reservation(*mut libc::c_void, usize);
    impl Drop for Reservation {
        fn drop(&mut self) {
            // SAFETY: this guard uniquely owns the entire retained reservation.
            assert_eq!(unsafe { libc::munmap(self.0, self.1) }, 0);
        }
    }
    let _reservation = Reservation(mapping, page * 4);
    // SAFETY: the middle two pages is inside the owned reservation.
    let middle = unsafe { mapping.cast::<u8>().add(page) };
    // SAFETY: enable access only to the middle two pages, keeping both guards intact.
    assert_eq!(
        unsafe { libc::mprotect(middle.cast(), page * 2, libc::PROT_READ | libc::PROT_WRITE) },
        0
    );
    // SAFETY: this uniquely borrowed middle two pages is now readable and writable.
    let bytes = unsafe { std::slice::from_raw_parts_mut(middle, page * 2) };
    let end = bytes.len();
    let context = NameHashContext::default();
    let keys = context.keys();
    bytes.fill(b'x');
    for terminated in [true, false] {
        bytes[end - 1] = if terminated { 0 } else { b'x' };
        for len in 0..=end {
            let suffix = &bytes[end - len..];
            let expected = if terminated && len > 0 { len - 1 } else { len };
            assert_eq!(c_str(suffix, 0), &suffix[..expected]);
            assert_eq!(find_nul(suffix), (expected < len).then_some(expected));
            if len <= 1024 || len.is_multiple_of(4096) || len == end {
                let (name, _, confirm) = c_str_hash2(keys, suffix, 0);
                assert_eq!(name, &suffix[..expected]);
                assert_eq!(confirm, name_confirm(keys, name));
            }
        }
    }
}
