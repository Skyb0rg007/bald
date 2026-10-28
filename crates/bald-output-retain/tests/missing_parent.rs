use bald_output_retain::side::save_bytes;

#[test]
fn a_side_cache_does_not_create_the_missing_output_parent() {
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("absent/output.bald-cache.elf-layout-reuse");
    assert!(save_bytes(&cache, b"cache").is_none());
    assert!(!dir.path().join("absent").exists());
}
