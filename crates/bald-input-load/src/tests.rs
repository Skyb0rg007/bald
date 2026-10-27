use super::*;
use std::os::fd::FromRawFd;
use std::os::unix::fs::FileExt;
fn context(storage: &LinkStorage, dependencies: bool) -> InputContext<'_> {
    let cache = cache::CacheHandles::new(None);
    InputContext::new(storage, cache.recorder(), dependencies, false, None)
}
fn mapped<'a>(context: &InputContext<'a>, path: &str, file: &File, length: usize) -> &'a [u8] {
    let metadata = file.metadata().unwrap();
    mmap_opened(
        context,
        Path::new(path),
        file,
        Some(length),
        Some(&metadata),
    )
    .unwrap()
}
fn mapped_count(context: &InputContext<'_>) -> usize {
    context
        .mapped_inputs
        .iter()
        .map(|m| m.lock().unwrap().len())
        .sum()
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
    let storage = LinkStorage::new();
    let context = context(&storage, true);
    let pointers = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..16)
            .map(|_| {
                scope.spawn(|| {
                    let data = mapped(&context, "first", &file, 1 << 20);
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
    assert!(context.has_mapped_inputs.load(Ordering::Acquire));
    let alias = file.try_clone().unwrap();
    let data = mapped(&context, "alias", &alias, 1 << 20);
    assert_eq!(data.as_ptr() as usize, pointers[0]);
    let unknown_length = mmap_opened(&context, Path::new("alias"), &alias, None, None).unwrap();
    assert_eq!(unknown_length.as_ptr(), data.as_ptr());
    assert_eq!(mapped_count(&context), 1);
    assert_eq!(
        context.dependencies(),
        [PathBuf::from("first"), PathBuf::from("alias")]
    );
    let other = input();
    let distinct = mapped(&context, "first", &other, 1 << 20);
    assert_ne!(distinct.as_ptr(), data.as_ptr());
    file.set_len(2 << 20).unwrap();
    let grown = mapped(&context, "first", &file, 2 << 20);
    assert_eq!(grown.len(), 2 << 20);
    assert_ne!(grown.as_ptr(), data.as_ptr());
    assert_eq!(mapped_count(&context), 3);
}
#[test]
fn no_mappings_skip_the_shard_locks() {
    let storage = LinkStorage::new();
    let context = context(&storage, false);
    let guards = context
        .mapped_inputs
        .iter()
        .map(|shard| shard.lock().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(context.input_page_chunks(), (Vec::new(), 0));
    drop(guards);
}
#[test]
fn forced_small_and_parallel_mappings_publish_presence_before_return() {
    for parallel in [false, true] {
        let storage = LinkStorage::new();
        let context = context(&storage, false);
        let publish = || {
            let file = tempfile::tempfile().unwrap();
            file.set_len(8192).unwrap();
            let bytes = map_large(&context, Path::new("forced-small"), &file, Some(8192)).unwrap();
            assert_eq!(bytes.len(), 8192);
            assert!(context.has_mapped_inputs.load(Ordering::Acquire));
        };
        if parallel {
            std::thread::scope(|scope| {
                for _ in 0..16 {
                    scope.spawn(publish);
                }
            });
        } else {
            publish();
        }
        assert_eq!(context.input_page_chunks(), (Vec::new(), 0));
    }
}
