//! Query only device/inode, avoiding conversion into full timestamp metadata.
use std::path::Path;
#[cfg(all(unix, target_pointer_width = "64"))]
#[expect(
    clippy::unnecessary_cast,
    reason = "stat field widths differ by Unix target"
)]
pub(super) fn file_identity(path: &Path) -> Option<(u64, u64)> {
    use std::os::unix::ffi::OsStrExt;
    let bytes = path.as_os_str().as_bytes();
    if bytes.len() >= 512 {
        let metadata = std::fs::metadata(path).ok()?;
        let identity = bald_input_name::metadata_identity(&metadata);
        return Some((identity.device, identity.inode));
    }
    if bytes.contains(&0) {
        return None;
    }
    let mut name = std::mem::MaybeUninit::<[u8; 512]>::uninit();
    // SAFETY: the checked length leaves room for NUL, and libc reads only
    // this initialized prefix through its terminating NUL.
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), name.as_mut_ptr().cast(), bytes.len());
        name.as_mut_ptr().cast::<u8>().add(bytes.len()).write(0);
    }
    let mut metadata = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: name is NUL-terminated and metadata points to writable storage.
    if unsafe { libc::stat(name.as_ptr().cast(), metadata.as_mut_ptr()) } != 0 {
        return None;
    }
    // SAFETY: a successful stat initialized every field read below.
    let metadata = unsafe { metadata.assume_init() };
    Some((metadata.st_dev as u64, metadata.st_ino as u64))
}
#[cfg(all(unix, not(target_pointer_width = "64")))]
pub(super) fn file_identity(path: &Path) -> Option<(u64, u64)> {
    let identity = bald_input_name::metadata_identity(&std::fs::metadata(path).ok()?);
    Some((identity.device, identity.inode))
}
#[cfg(windows)]
pub(super) fn file_identity(path: &Path) -> Option<(u64, u64)> {
    let file = std::fs::File::open(path).ok()?;
    let identity = bald_input_name::file_identity(&file, &file.metadata().ok()?)?;
    Some((identity.device, identity.inode))
}

#[cfg(all(test, unix))]
mod tests {
    use super::file_identity;
    use std::os::unix::ffi::OsStrExt;
    #[test]
    fn stack_boundary_and_long_path_fallback_keep_hardlink_identity() {
        let dir = tempfile::tempdir().unwrap();
        let original = dir.path().join("original");
        std::fs::write(&original, b"input").unwrap();
        let expected = file_identity(&original).unwrap();
        let mut parent = dir.path().to_path_buf();
        while parent.as_os_str().as_bytes().len() < 350 {
            parent.push("x".repeat(90));
        }
        std::fs::create_dir_all(&parent).unwrap();
        for length in [511, 512, 600] {
            let name = "a".repeat(length - parent.as_os_str().as_bytes().len() - 1);
            let alias = parent.join(name);
            std::fs::hard_link(&original, &alias).unwrap();
            assert_eq!(file_identity(&alias), Some(expected));
        }
        let alias = dir.path().join("symlink");
        std::os::unix::fs::symlink(&original, &alias).unwrap();
        assert_eq!(file_identity(&alias), Some(expected));
    }
    #[test]
    fn embedded_nul_and_missing_paths_never_alias_a_prefix() {
        let dir = tempfile::tempdir().unwrap();
        let original = dir.path().join("input");
        std::fs::write(&original, b"input").unwrap();
        let mut bytes = original.as_os_str().as_bytes().to_vec();
        bytes.extend_from_slice(b"\0not-part-of-the-path");
        let invalid = std::path::Path::new(std::ffi::OsStr::from_bytes(&bytes));
        assert_eq!(file_identity(invalid), None);
        assert_eq!(file_identity(&dir.path().join("missing")), None);
    }
}
