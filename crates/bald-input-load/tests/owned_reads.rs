//! Private reads retain the generation actually loaded, despite path rewrites.
#![cfg(unix)]
use bald_env::CacheMode;
use bald_input_cache_state::{CacheHandles, open_for_output};
use bald_input_load::{InputContext, mmap_input_meta};
use bald_input_storage::LinkStorage;
use std::os::unix::fs::FileExt as _;

#[test]
fn private_reads_certify_immutable_generations_on_linux_and_darwin() {
    for size in [32, 4096, 4097, 65536, 262144, 262145, 4 << 20] {
        let dir = tempfile::tempdir().unwrap();
        let input = dir.path().join("input");
        std::fs::write(&input, vec![7; size]).unwrap();
        let storage = LinkStorage::new();
        let mode = CacheMode::Path(dir.path().join("cache"));
        let session = open_for_output(&storage, &mode, &dir.path().join("out"), 1, 2, 0, false);
        let handles = CacheHandles::new(session.as_ref());
        let context = InputContext::new(&storage, handles.recorder(), false, false, None);
        let (data, _) = mmap_input_meta(&context, &input).unwrap();
        let notes = context.cache_read().recorded_inputs();
        assert_eq!(notes.len(), 1);
        let note = &notes[0];
        assert_eq!(
            note.stable,
            cfg!(any(target_os = "linux", target_os = "macos")) && size <= 262144
        );
        assert_eq!(note.content_hash.is_some(), note.racy && !note.stable);
        assert_eq!(note.data.as_ptr(), data.as_ptr());
        std::fs::File::options()
            .write(true)
            .open(&input)
            .unwrap()
            .write_all_at(&[9], 0)
            .unwrap();
        assert_eq!(data[0], if size <= 262144 { 7 } else { 9 });
    }
}
