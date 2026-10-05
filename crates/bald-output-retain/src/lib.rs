//! A copy of an incremental link's output, kept beside its relink cache.
//!
//! rustc deletes its output before every link, so that a hard link cargo
//! made of it is not written through; a linker that patches its last
//! output then finds nothing to patch. The copy is a clone where the file
//! system has them, sharing the output's blocks, and the next link restores
//! it when the output is gone. On Windows it is a hard link: the output
//! keeps its identity, and a patch writes through to the uplifted copy cargo
//! is about to replace with the same bytes anyway.

use std::path::{Path, PathBuf};

/// Where the copy of the output a cache describes is kept.
pub fn path_beside(cache: &Path) -> PathBuf {
    named_beside(cache, ".output")
}

fn named_beside(cache: &Path, suffix: &str) -> PathBuf {
    let mut path = cache.as_os_str().to_owned();
    path.push(suffix);
    PathBuf::from(path)
}

#[cfg(target_vendor = "apple")]
fn clone(from: &Path, to: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt as _;
    let (Ok(from), Ok(to)) = (
        std::ffi::CString::new(from.as_os_str().as_bytes()),
        std::ffi::CString::new(to.as_os_str().as_bytes()),
    ) else {
        return false;
    };
    // SAFETY: two NUL-terminated paths; clonefile reads them and copies
    // the file, its attributes included, sharing its blocks.
    unsafe { libc::clonefile(from.as_ptr(), to.as_ptr(), 0) == 0 }
}

#[cfg(windows)]
fn clone(from: &Path, to: &Path) -> bool {
    std::fs::hard_link(from, to).is_ok()
}

#[cfg(not(any(target_vendor = "apple", windows)))]
fn clone(_from: &Path, _to: &Path) -> bool {
    false
}

/// Keep a copy of `output` beside `cache`, replacing any older one. Where
/// a copy would cost a full write, there is none.
pub fn retain(output: &Path, cache: &Path) {
    let kept = path_beside(cache);
    let _ = std::fs::remove_file(&kept);
    clone(output, &kept);
}

/// Put the kept copy back at `output`, which must be gone, if it is the
/// output the cache describes: `size` bytes, modified at `mtime_ns`.
pub fn restore(output: &Path, cache: &Path, size: u64, mtime_ns: u64) -> bool {
    if std::fs::symlink_metadata(output).is_ok() {
        return false;
    }
    let kept = path_beside(cache);
    let Ok(metadata) = std::fs::metadata(&kept) else {
        return false;
    };
    let kept_mtime = metadata
        .modified()
        .ok()
        .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|since| since.as_nanos());
    metadata.len() == size && kept_mtime == Some(u128::from(mtime_ns)) && clone(&kept, output)
}

/// Drop the kept copy, when the cache it belongs to is no longer good.
pub fn forget(cache: &Path) {
    let _ = std::fs::remove_file(path_beside(cache));
}

/// Keep a copy of a side output, such as a PDB, beside `cache` under `suffix`.
pub fn retain_side(output: &Path, cache: &Path, suffix: &str) {
    let kept = named_beside(cache, suffix);
    let _ = std::fs::remove_file(&kept);
    clone(output, &kept);
}

/// Put a side output's kept copy back at `output` if it is gone. The caller
/// proves the result is the side output it recorded before using it.
pub fn restore_side(output: &Path, cache: &Path, suffix: &str) -> bool {
    std::fs::symlink_metadata(output).is_err() && clone(&named_beside(cache, suffix), output)
}
