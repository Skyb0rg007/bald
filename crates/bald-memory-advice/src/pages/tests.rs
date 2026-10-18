use super::*;
use std::fs::File;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::FileExt;

#[test]
fn input_discard_coalesces_owned_pages_without_crossing_gaps() {
    assert_eq!(
        input_discard_chunks(vec![(0x4000, 1), (0x1000, 1), (0x2000, 4095)], 4096),
        [(0x1000, 8192), (0x4000, 4096)]
    );
    assert_eq!(
        input_discard_chunks(vec![(0x1000, 8192), (0x2000, 8192)], 4096),
        [(0x1000, 12288)]
    );
    assert_eq!(
        input_discard_chunks(vec![(0x1000, 1), (0x3000, 1)], 4096),
        [(0x1000, 4096), (0x3000, 4096)]
    );
    assert_eq!(
        input_discard_chunks(vec![(0x1000, 1), (0x2000, 1)], 0),
        [(0x1000, 1), (0x2000, 1)]
    );
    for page in [4096usize, 65536] {
        let start = 2 * page;
        assert_eq!(
            input_discard_chunks(vec![(start, 32 << 20), (start + (32 << 20), 1)], page),
            [(start, 32 << 20), (start + (32 << 20), page)]
        );
    }
}

#[test]
fn coalesced_discard_refaults_adjacent_files_with_partial_last_pages() {
    let page = usize::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).unwrap();
    let mut files = Vec::new();
    for i in 0..2usize {
        let fd =
            unsafe { libc::memfd_create(c"bald-adjacent-discard".as_ptr(), libc::MFD_CLOEXEC) };
        assert!(fd >= 0);
        let file = unsafe { File::from_raw_fd(fd) };
        file.set_len((page - 1) as u64).unwrap();
        file.write_all_at(&[17 + i as u8], 0).unwrap();
        file.write_all_at(&[31 + i as u8], (page - 2) as u64)
            .unwrap();
        files.push(file);
    }
    // Reserve the complete interval first: MAP_FIXED replaces only pages
    // this test owns, never another thread's mappings.
    let base = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            2 * page,
            libc::PROT_NONE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    assert_ne!(base, libc::MAP_FAILED);
    struct Owned(*mut libc::c_void, usize);
    impl Drop for Owned {
        fn drop(&mut self) {
            unsafe {
                libc::munmap(self.0, self.1);
            }
        }
    }
    let owned = Owned(base, 2 * page);
    let mut maps = Vec::new();
    for (i, file) in files.iter().enumerate() {
        let at = (base as usize + i * page) as *mut libc::c_void;
        let map = unsafe {
            libc::mmap(
                at,
                page,
                libc::PROT_READ,
                libc::MAP_FIXED | libc::MAP_PRIVATE,
                file.as_raw_fd(),
                0,
            )
        };
        assert_eq!(map, at);
        maps.push(map.cast::<u8>());
    }
    let check = || {
        for (i, map) in maps.iter().enumerate() {
            assert_eq!(unsafe { **map }, 17 + i as u8);
            assert_eq!(unsafe { *map.add(page - 2) }, 31 + i as u8);
        }
    };
    check();
    let chunks = input_discard_chunks(maps.iter().map(|p| (*p as usize, page - 1)).collect(), page);
    assert_eq!(chunks, [(base as usize, 2 * page)]);
    assert_eq!(
        unsafe { libc::madvise(base, 2 * page, libc::MADV_DONTNEED) },
        0
    );
    check();
    drop(owned);
}
