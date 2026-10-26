//! Page-discard advice preserves bytes loaded through the public API.
#![cfg(all(target_os = "linux", target_pointer_width = "64"))]
use bald_input_cache_state as cache;
use bald_input_load::{InputContext, mmap_input_meta};
use bald_input_storage::LinkStorage;
use std::fs::File;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::FileExt;
use std::path::PathBuf;

#[test]
fn discarding_input_ptes_preserves_mappings_and_file_bytes() {
    // Sparse memfd exercises multiple work chunks and an incomplete tail
    // without allocating gigabytes of physical memory or filesystem space.
    let fd = unsafe { libc::memfd_create(c"bald-discard-test".as_ptr(), libc::MFD_CLOEXEC) };
    assert!(fd >= 0);
    let file = unsafe { File::from_raw_fd(fd) };
    for len in [(256u64 << 20) + 1, (2u64 << 30) + 1] {
        file.set_len(len).unwrap();
        let positions = [0, (128 << 20) - 1, 128 << 20, len - 1];
        for (i, &offset) in positions.iter().enumerate() {
            file.write_all_at(&[i as u8 + 17], offset).unwrap();
        }
        let storage = LinkStorage::new();
        let context = InputContext::new(
            &storage,
            cache::CacheHandles::new(None).recorder(),
            false,
            false,
            None,
        );
        let path = PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()));
        let (map, _) = mmap_input_meta(&context, &path).unwrap();
        for workers in [1, 4, 16] {
            for (i, &offset) in positions.iter().enumerate() {
                assert_eq!(map[offset as usize], i as u8 + 17);
            }
            context.discard_input_pages(workers);
            for (i, &offset) in positions.iter().enumerate() {
                assert_eq!(map[offset as usize], i as u8 + 17);
                let mut byte = [0];
                file.read_exact_at(&mut byte, offset).unwrap();
                assert_eq!(byte[0], i as u8 + 17);
            }
        }
        context.retain_executor(
            rayon::ThreadPoolBuilder::new()
                .num_threads(2)
                .build()
                .unwrap(),
        );
        context.discard_input_pages(16);
        for (i, &offset) in positions.iter().enumerate() {
            assert_eq!(map[offset as usize], i as u8 + 17);
        }
    }
}
