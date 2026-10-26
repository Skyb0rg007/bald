use crate::copy_streaming;

#[test]
fn public_streaming_copies_cover_the_cutoff_and_preserve_neighbors() {
    let bytes: Vec<_> = (0..(4 << 20) + 256usize)
        .map(|i| (i.wrapping_mul(0x9e37_79b1).rotate_left(13) >> 17) as u8)
        .collect();
    let mut out = vec![91; bytes.len()];
    for len in [
        0,
        1,
        63,
        64,
        65,
        257,
        (4 << 20) - 1,
        4 << 20,
        (4 << 20) + 63,
    ] {
        for offset in 0..64 {
            out.fill(91);
            let source = (offset * 13) & 63;
            let start = offset + 64;
            copy_streaming(&mut out[start..start + len], &bytes[source..source + len]);
            assert_eq!(&out[start..start + len], &bytes[source..source + len]);
            assert!(
                out[..start]
                    .iter()
                    .chain(&out[start + len..])
                    .all(|&b| b == 91)
            );
        }
    }
}

#[test]
#[should_panic]
fn mismatched_streaming_copy_lengths_are_refused() {
    copy_streaming(&mut [0; 8], &[1; 7]);
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn native_streaming_loads_stop_at_a_guard_page_for_every_short_tail() {
    if !std::is_x86_feature_detected!("avx512f") {
        return;
    }
    struct Guard(*mut libc::c_void, usize);
    impl Drop for Guard {
        fn drop(&mut self) {
            // SAFETY: this test owns the complete mapping and all slices expired.
            assert_eq!(unsafe { libc::munmap(self.0, self.1 * 2) }, 0);
        }
    }
    // SAFETY: query the page size, then allocate two private anonymous pages.
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
    assert!(page > 256 && page < 1 << 20);
    let pointer = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            page * 2,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    assert_ne!(pointer, libc::MAP_FAILED);
    let guard = Guard(pointer, page);
    // SAFETY: initialize only the first writable page; the second guards reads.
    unsafe {
        std::slice::from_raw_parts_mut(guard.0.cast::<u8>(), page).fill(37);
        assert_eq!(
            libc::mprotect(guard.0.cast::<u8>().add(page).cast(), page, libc::PROT_NONE),
            0
        );
    }
    let mut out = vec![91; page + 128];
    for len in (0..=257).chain([page - 1, page]) {
        // SAFETY: this exact slice ends at the first page's readable boundary.
        let source =
            unsafe { std::slice::from_raw_parts(guard.0.cast::<u8>().add(page - len), len) };
        for offset in 0..64 {
            out.fill(91);
            // SAFETY: feature support, disjoint storage, and equal lengths hold.
            unsafe { crate::streaming::copy(&mut out[offset..offset + len], source) };
            assert_eq!(&out[offset..offset + len], source);
            assert!(
                out[..offset]
                    .iter()
                    .chain(&out[offset + len..])
                    .all(|&b| b == 91)
            );
        }
    }
}
