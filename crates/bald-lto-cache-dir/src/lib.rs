//! The ThinLTO cache an `--incremental` link keeps when its command line
//! names none, so an edit recompiles only the modules it reaches rather
//! than all of them. It sits beside the relink cache, so `BALD_CACHE=0`
//! means none, and the cache bald chose is pruned with [`POLICY`].
use std::path::{Path, PathBuf};

/// LLVM's pruning syntax: a week unused, and at most a tenth of the free
/// space or 8 GiB (libLTO's C API takes at most 4 GiB). LLVM's default may
/// take three quarters of the disk.
pub const POLICY: &str = "prune_after=168h:cache_size=10%:cache_size_bytes=8g";

/// `<relink cache>.thinlto`, made if missing, for a link that `wants` one:
/// an incremental link naming no cache, and not one that only writes an
/// index or LTO's own output. `None` when the directory cannot be made.
pub fn beside(wants: bool, relink_cache: Option<&Path>) -> Option<PathBuf> {
    beside_as(wants, relink_cache, ".thinlto")
}

/// [`beside`] for another compiler's cache, named by `suffix`.
pub fn beside_as(wants: bool, relink_cache: Option<&Path>, suffix: &str) -> Option<PathBuf> {
    let directory = bald_input_cache_io::side_file(relink_cache.filter(|_| wants)?, suffix);
    std::fs::create_dir_all(&directory).ok()?;
    Some(directory)
}

#[cfg(test)]
mod tests {
    use super::beside;

    #[test]
    fn only_a_link_that_wants_one_with_a_relink_cache_gets_a_directory() {
        let temp = tempfile::tempdir().unwrap();
        let cache = temp.path().join("out.bald-cache");
        assert_eq!(beside(false, Some(&cache)), None);
        assert_eq!(beside(true, None), None);
        let made = beside(true, Some(&cache)).unwrap();
        assert_eq!(made, temp.path().join("out.bald-cache.thinlto"));
        assert!(made.is_dir());
        let blocked = temp.path().join("file");
        std::fs::write(&blocked, b"").unwrap();
        assert_eq!(beside(true, Some(&blocked.join("cache"))), None, "a directory that cannot be made means none");
    }
}
