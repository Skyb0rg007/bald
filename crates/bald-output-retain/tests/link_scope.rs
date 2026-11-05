#![cfg(any(target_os = "linux", target_vendor = "apple"))]
use bald_input_cache_state::{CacheHandles, open_for_output};

#[test]
fn a_restore_is_remembered_only_by_the_link_that_made_it() {
    let dir = tempfile::tempdir().unwrap();
    let output = dir.path().join("out");
    let cache = dir.path().join("cache");
    std::fs::write(&output, b"the output as linked").unwrap();
    bald_output_retain::retain(&output, &cache);
    let expected = bald_input_name::metadata_identity(&std::fs::metadata(&output).unwrap());
    std::fs::remove_file(&output).unwrap();

    let storage = bald_input_storage::LinkStorage::new();
    let mode = bald_env::CacheMode::Path(cache.clone());
    let first = open_for_output(&storage, &mode, &output, 1, 1, 0, false).unwrap();
    let first = CacheHandles::new(Some(&first)).commit().read();
    assert!(!bald_output_retain::restored(first, &output));
    assert!(bald_output_retain::restore_in_link(first, &output, &cache, expected));
    assert!(bald_output_retain::restored(first, &output));

    // A later link in the same process must prove the output afresh.
    let second = open_for_output(&storage, &mode, &output, 1, 1, 0, false).unwrap();
    let second = CacheHandles::new(Some(&second)).commit().read();
    assert!(!bald_output_retain::restored(second, &output));
}
