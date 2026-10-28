#![cfg(windows)]
use bald_cache_path_policy::CachePaths;
use bald_env::CacheMode;

#[test]
fn missing_case_variant_outputs_and_side_files_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().join("CACHE.EXE");
    let guard = CachePaths::explicit(&CacheMode::Path(base.clone())).unwrap();
    for name in ["cache.exe", "cache.EXE.elf-render-reuse"] {
        let output = dir.path().join(name);
        assert!(guard.check_declared(&output).is_err());
        assert!(!output.exists());
    }
    assert!(!base.exists());
    guard.check(&dir.path().join("cache.exe-neighbor")).unwrap();
}

#[test]
fn unicode_case_variants_use_windows_ordinal_comparison() {
    let dir = tempfile::tempdir().unwrap();
    let guard = CachePaths::explicit(&CacheMode::Path(dir.path().join("ÄCACHE"))).unwrap();
    for name in ["äcache", "äCACHE.parser"] {
        assert!(guard.check_declared(&dir.path().join(name)).is_err());
    }
    guard.check(&dir.path().join("äcache-neighbor")).unwrap();
}
