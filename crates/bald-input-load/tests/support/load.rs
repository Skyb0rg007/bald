use super::*;
use std::os::fd::AsRawFd;
use std::os::fd::FromRawFd;
use std::os::unix::fs::FileExt;

#[test]
fn size_hints_never_change_the_bytes_read() {
    let dir = tempfile::tempdir().unwrap();
    let storage = LinkStorage::new();
    let context = InputContext::new(
        &storage,
        cache::CacheHandles::new(None).recorder(),
        false,
        false,
        None,
    );
    for len in [0usize, 100, 4096, 70_000, 300_000] {
        let path = dir.path().join(format!("f{len}"));
        let bytes: Vec<u8> = (0..len).map(|i| (i * 7 + len) as u8).collect();
        std::fs::write(&path, &bytes).unwrap();
        for hint in [0, len / 2, len, len + 1, 2 * len + 10, 200_000] {
            let (data, _) = mmap_input_meta_hinted(&context, &path, hint).unwrap();
            assert_eq!(data, bytes.as_slice(), "len {len} hint {hint}");
        }
    }
}

#[test]
fn repeated_large_inputs_share_bytes_but_preserve_occurrences_and_identity() {
    fn input() -> File {
        let fd = unsafe { libc::memfd_create(c"bald-shared-test".as_ptr(), libc::MFD_CLOEXEC) };
        assert!(fd >= 0);
        let file = unsafe { File::from_raw_fd(fd) };
        file.set_len(1 << 20).unwrap();
        file.write_all_at(b"input", 0).unwrap();
        file
    }
    let file = input();
    let meta = file.metadata().unwrap();
    let storage = LinkStorage::new();
    let context = InputContext::new(
        &storage,
        cache::CacheHandles::new(None).recorder(),
        true,
        false,
        None,
    );
    let pointers = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..16)
            .map(|_| {
                scope.spawn(|| {
                    let data = mmap_opened(
                        &context,
                        Path::new("first"),
                        &file,
                        Some(1 << 20),
                        Some(&meta),
                    )
                    .unwrap();
                    assert_eq!(&data[..5], b"input");
                    data.as_ptr() as usize
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .collect::<Vec<_>>()
    });
    assert!(pointers.iter().all(|p| *p == pointers[0]));
    let alias = file.try_clone().unwrap();
    let data = mmap_opened(
        &context,
        Path::new("alias"),
        &alias,
        Some(1 << 20),
        Some(&alias.metadata().unwrap()),
    )
    .unwrap();
    assert_eq!(data.as_ptr() as usize, pointers[0]);
    let unknown_length = mmap_opened(&context, Path::new("alias"), &alias, None, None).unwrap();
    assert_eq!(unknown_length.as_ptr(), data.as_ptr());
    assert_eq!(
        context
            .mapped_inputs
            .iter()
            .map(|m| m.lock().unwrap().len())
            .sum::<usize>(),
        1
    );
    assert_eq!(
        context.dependencies(),
        [PathBuf::from("first"), PathBuf::from("alias")]
    );
    let other = input();
    let distinct = mmap_opened(
        &context,
        Path::new("first"),
        &other,
        Some(1 << 20),
        Some(&other.metadata().unwrap()),
    )
    .unwrap();
    assert_ne!(distinct.as_ptr(), data.as_ptr());
    file.set_len(2 << 20).unwrap();
    let grown = mmap_opened(
        &context,
        Path::new("first"),
        &file,
        Some(2 << 20),
        Some(&file.metadata().unwrap()),
    )
    .unwrap();
    assert_eq!(grown.len(), 2 << 20);
    assert_ne!(grown.as_ptr(), data.as_ptr());
    assert_eq!(
        context
            .mapped_inputs
            .iter()
            .map(|m| m.lock().unwrap().len())
            .sum::<usize>(),
        3
    );
}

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
        let map = unsafe { Mmap::map(&file) }.unwrap();
        let storage = LinkStorage::new();
        let context = InputContext::new(
            &storage,
            cache::CacheHandles::new(None).recorder(),
            false,
            false,
            None,
        );
        context.mapped_inputs[0].lock().unwrap().push(&map);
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
