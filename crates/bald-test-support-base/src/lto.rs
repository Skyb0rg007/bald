use std::{collections::BTreeMap, ffi::OsString, path::Path, time::SystemTime};

/// Ignore LLVM's pruning timestamp; retain object bytes and write times so tests
/// distinguish cache hits from a backend rerun that replaces identical output.
pub fn cache_snapshot(path: &Path) -> BTreeMap<OsString, (SystemTime, Vec<u8>)> {
    std::fs::read_dir(path)
        .unwrap()
        .map(Result::unwrap)
        .filter(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with("llvmcache-")
        })
        .map(|entry| {
            (
                entry.file_name(),
                (
                    entry.metadata().unwrap().modified().unwrap(),
                    std::fs::read(entry.path()).unwrap(),
                ),
            )
        })
        .collect()
}
