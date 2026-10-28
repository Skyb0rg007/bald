use bald_input_cache_state as cache;
use bald_input_load::{InputContext, mmap_archive_member};
use bald_input_storage::LinkStorage;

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
            let (data, _) = mmap_archive_member(&context, &path, Some(hint), 0).unwrap();
            assert_eq!(data, bytes.as_slice(), "len {len} hint {hint}");
        }
    }
}
