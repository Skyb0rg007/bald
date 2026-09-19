use std::{collections::BTreeMap, ffi::OsString, path::Path, time::SystemTime};

/// Ignore pruning timestamps; retain bytes and write times to distinguish hits
/// from a backend rerun. Native helpers namespace entries by compiler/options.
pub fn cache_snapshot(path: &Path) -> BTreeMap<OsString, (SystemTime, Vec<u8>)> {
    let mut result = BTreeMap::new();
    for entry in std::fs::read_dir(path).unwrap().map(Result::unwrap) {
        if entry.file_type().unwrap().is_dir() {
            for (name, value) in cache_snapshot(&entry.path()) {
                result.insert(
                    Path::new(&entry.file_name()).join(name).into_os_string(),
                    value,
                );
            }
        } else if entry
            .file_name()
            .to_string_lossy()
            .starts_with("llvmcache-")
        {
            result.insert(
                entry.file_name(),
                (
                    entry.metadata().unwrap().modified().unwrap(),
                    std::fs::read(entry.path()).unwrap(),
                ),
            );
        }
    }
    result
}

/// Require the helper built with the test lane's llvm-config toolchain.
pub fn native_helper(binary: &Path) -> std::path::PathBuf {
    let path = std::env::var_os("BALD_TEST_LTO_ADAPTER")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            binary.with_file_name(if cfg!(windows) {
                "bald-lto.dll"
            } else if cfg!(target_os = "macos") {
                "libbald-lto.dylib"
            } else {
                "libbald-lto.so"
            })
        });
    assert!(
        path.is_file(),
        "missing native LTO helper {}: run scripts/build-lto-adapter.py with the matching llvm-config and --output, or set BALD_TEST_LTO_ADAPTER",
        path.display()
    );
    path
}
