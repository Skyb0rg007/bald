#![cfg(unix)]
use bald_cache_path_policy::CachePaths;
use bald_env::CacheMode;
use bald_input_cache_state::CacheHandles;
use bald_input_load::{InputContext, mmap_input};
use bald_input_storage::LinkStorage;

#[test]
fn disabled_recording_still_protects_cache_inputs_and_aliases() {
    let directory = tempfile::tempdir().unwrap();
    let cache_path = directory.path().join("record");
    let bytes = b"BALDHCE\0\0\0\0\0";
    std::fs::write(&cache_path, bytes).unwrap();
    let hard = directory.path().join("hard.o");
    let sym = directory.path().join("sym.o");
    std::fs::hard_link(&cache_path, &hard).unwrap();
    std::os::unix::fs::symlink(&cache_path, &sym).unwrap();
    let storage = LinkStorage::new();
    let handles = CacheHandles::new(None);
    let context = InputContext::new(&storage, handles.recorder(), false, false, None)
        .with_cache_paths(CachePaths::explicit(&CacheMode::Path(cache_path.clone())));
    for path in [&cache_path, &hard, &sym] {
        let error = mmap_input(&context, path).unwrap_err();
        assert!(bald_cache_path_policy::conflict::is(error.as_ref()));
        assert_eq!(std::fs::read(path).unwrap(), bytes);
    }
    let ordinary = directory.path().join("ordinary.o");
    std::fs::write(&ordinary, b"object").unwrap();
    assert_eq!(mmap_input(&context, &ordinary).unwrap(), b"object");
}
