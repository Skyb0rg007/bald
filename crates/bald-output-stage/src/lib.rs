//! Outputs are written under a working name beside their final path and
//! renamed into place once complete, so the final path only ever names a
//! whole file: the previous output, the new one, or (when the previous
//! output's storage was reused for the new one) nothing. A link killed
//! outright, even by SIGKILL, cannot leave a torn file there.
//!
//! Publishing never renames over an existing file. On ext4 that forces the
//! new file's data to disk inside the rename (`auto_da_alloc`): measured at
//! 0.01-2.9 s per link. A swap (`RENAME_EXCHANGE`, `RENAME_SWAP`) or moving
//! the old file aside first costs microseconds.

pub mod cleanup;

use std::borrow::Cow;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// The working file for `path` in this process: `.<name>.bald-<pid>` beside
/// it, so links racing on one output each write their own, and the fork
/// parent can name its child's without scanning the directory. A link and
/// its parent both killed outright leave it behind, as mold leaves its
/// `.<name>.<pid>`. `None` for a path without a file name.
pub fn working_path(path: &Path) -> Option<PathBuf> {
    working_path_of(path, std::process::id())
}

/// `working_path` for the link process `pid`.
pub fn working_path_of(path: &Path, pid: u32) -> Option<PathBuf> {
    suffixed(path, &format!(".bald-{pid}"))
}

/// Where the process `pid` moves a previous output that it cannot swap
/// atomically with the new one.
pub fn aside_path_of(path: &Path, pid: u32) -> Option<PathBuf> {
    suffixed(path, &format!(".bald-old-{pid}"))
}

fn suffixed(path: &Path, suffix: &str) -> Option<PathBuf> {
    let mut name = std::ffi::OsString::from(".");
    name.push(path.file_name()?);
    name.push(suffix);
    Some(path.with_file_name(name))
}

/// Outputs being written, from final path to working file.
static STAGED: Mutex<Vec<(PathBuf, PathBuf)>> = Mutex::new(Vec::new());

fn staged() -> std::sync::MutexGuard<'static, Vec<(PathBuf, PathBuf)>> {
    STAGED
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Record that `path` is being written at `working` until it is published.
pub fn stage(path: &Path, working: &Path) {
    let mut staged = staged();
    staged.retain(|(final_path, previous)| {
        let other = final_path != path;
        if !other {
            cleanup::forget(previous);
        }
        other
    });
    cleanup::remember(working);
    staged.push((path.to_owned(), working.to_owned()));
}

pub fn unstage(path: &Path) {
    staged().retain(|(final_path, working)| {
        let other = final_path != path;
        if !other {
            cleanup::forget(working);
        }
        other
    });
}

/// The file to open for `path` now: its working file while it is staged.
/// Steps that reopen an output by name between writing and publishing (debug
/// indexes, binary conversion, permissions, recorded identities) go through
/// this.
pub fn resolve(path: &Path) -> Cow<'_, Path> {
    match staged().iter().find(|(final_path, _)| final_path == path) {
        Some((_, working)) => Cow::Owned(working.clone()),
        None => Cow::Borrowed(path),
    }
}

/// After the link process `pid` died: put back a previous output it had
/// moved aside, if its place is empty, and remove its working file.
pub fn clear_leftovers(path: &Path, pid: u32) {
    if let Some(aside) = aside_path_of(path, pid)
        && std::fs::symlink_metadata(&aside).is_ok()
    {
        if std::fs::symlink_metadata(path).is_err() {
            let _ = std::fs::rename(&aside, path);
        } else {
            let _ = std::fs::remove_file(&aside);
        }
    }
    if let Some(working) = working_path_of(path, pid)
        && std::fs::symlink_metadata(&working).is_ok_and(|md| !md.is_dir())
    {
        let _ = std::fs::remove_file(&working);
    }
}

/// Rename `working` to `path`. If `path` names a file, the two are swapped
/// atomically where the platform can, else the old file is moved aside
/// first (the path is briefly absent, never torn). Returns where the
/// previous output now is, for deletion once the link is reported done.
pub fn publish(working: &Path, path: &Path) -> std::io::Result<Option<PathBuf>> {
    match std::fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            std::fs::rename(working, path)?;
            return Ok(None);
        }
        Err(error) => return Err(error),
        Ok(metadata) if metadata.is_dir() => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::IsADirectory,
                format!("{} is a directory", path.display()),
            ));
        }
        Ok(_) => {}
    }
    if exchange(working, path).is_ok() {
        return Ok(Some(working.to_owned()));
    }
    let aside = aside_path_of(path, std::process::id())
        .ok_or_else(|| std::io::Error::other("output has no file name"))?;
    std::fs::rename(path, &aside)?;
    if let Err(error) = std::fs::rename(working, path) {
        let _ = std::fs::rename(&aside, path);
        return Err(error);
    }
    Ok(Some(aside))
}

#[cfg(windows)]
fn exchange(_a: &Path, _b: &Path) -> std::io::Result<()> {
    Err(std::io::ErrorKind::Unsupported.into())
}

#[cfg(unix)]
fn exchange(a: &Path, b: &Path) -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt as _;
    let c = |path: &Path| std::ffi::CString::new(path.as_os_str().as_bytes());
    let (a, b) = (c(a)?, c(b)?);
    #[cfg(target_os = "linux")]
    // SAFETY: two NUL-terminated paths; renameat2 reads them only.
    let result = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            a.as_ptr(),
            libc::AT_FDCWD,
            b.as_ptr(),
            libc::RENAME_EXCHANGE,
        ) as libc::c_int
    };
    #[cfg(target_os = "macos")]
    // SAFETY: two NUL-terminated paths; renamex_np reads them only.
    let result = unsafe { libc::renamex_np(a.as_ptr(), b.as_ptr(), libc::RENAME_SWAP) };
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let result = {
        let _ = (a, b);
        return Err(std::io::ErrorKind::Unsupported.into());
    };
    if result == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// Whether this link may overwrite an existing output in place; see
/// `reuse_in_place_only_when_unused`.
static REUSE_IN_PLACE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);

/// Overwrite an existing output in place only while no other process has it
/// open or mapped (shared libraries); call before the output is opened.
/// Overwriting keeps its page-cache storage, but every process with the old
/// file mapped sees the new bytes: a running executable is protected
/// (writing to it fails with ETXTBSY), a loaded shared library is not.
pub fn reuse_in_place_only_when_unused() {
    REUSE_IN_PLACE.store(false, std::sync::atomic::Ordering::Relaxed);
}

/// Whether the opened existing output `file` may be overwritten in place.
/// A write lease is refused while any other process has the file open, and
/// a mapping (a loaded library, its descriptor long closed) keeps it open;
/// the lease is released at once, so it is only this probe.
pub fn may_overwrite(file: &std::fs::File) -> bool {
    if REUSE_IN_PLACE.load(std::sync::atomic::Ordering::Relaxed) {
        return true;
    }
    #[cfg(target_os = "linux")]
    // SAFETY: fcntl on a descriptor this file owns.
    unsafe {
        use std::os::fd::AsRawFd as _;
        let fd = file.as_raw_fd();
        libc::fcntl(fd, libc::F_SETLEASE, libc::F_WRLCK) == 0
            && libc::fcntl(fd, libc::F_SETLEASE, libc::F_UNLCK) == 0
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = file;
        false
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FileIdentity(pub u64, pub u64);

/// Whether an existing output's metadata allows overwriting it in place: a
/// regular file with one link, and an executable's usual mode.
#[cfg(unix)]
pub fn reusable_metadata(metadata: &std::fs::Metadata, executable: bool) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    metadata.is_file()
        && (!executable || metadata.mode() & 0o7777 == 0o755)
        && metadata.nlink() == 1
}

#[cfg(windows)]
pub fn reusable_metadata(metadata: &std::fs::Metadata, _executable: bool) -> bool {
    use std::os::windows::fs::MetadataExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
    metadata.is_file() && metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0
}

#[cfg(unix)]
pub fn reusable_handle(_file: &std::fs::File) -> bool {
    // Unix link count was checked in reusable_metadata.
    true
}

#[cfg(windows)]
pub fn reusable_handle(file: &std::fs::File) -> bool {
    windows_single_link(file)
}

#[cfg(unix)]
pub fn file_identity(_file: &std::fs::File, metadata: &std::fs::Metadata) -> Option<FileIdentity> {
    use std::os::unix::fs::MetadataExt as _;
    Some(FileIdentity(metadata.dev(), metadata.ino()))
}

#[cfg(windows)]
pub fn file_identity(file: &std::fs::File, _metadata: &std::fs::Metadata) -> Option<FileIdentity> {
    bald_input_name::windows_file_identity(file)
        .map(|identity| FileIdentity(identity.device, identity.inode))
}

#[cfg(windows)]
pub fn windows_single_link(file: &std::fs::File) -> bool {
    bald_input_name::windows_file_identity(file).is_some_and(|identity| identity.links == 1)
}

/// Remove `path` if it is still the file `identity` names.
pub fn remove_if_same_file(path: &Path, identity: FileIdentity) {
    let same = std::fs::File::open(path).is_ok_and(|file| {
        file.metadata()
            .is_ok_and(|metadata| file_identity(&file, &metadata) == Some(identity))
    });
    if same {
        drop(std::fs::remove_file(path));
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt as _;

    #[test]
    fn publishing_swaps_without_replacing_and_resolve_follows_staging() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("out");
        let working = working_path(&path).unwrap();
        let name = format!(".out.bald-{}", std::process::id());
        assert_eq!(working, directory.path().join(name));
        std::fs::write(&path, b"old").unwrap();
        std::fs::write(&working, b"new").unwrap();
        let new_inode = std::fs::metadata(&working).unwrap().ino();

        stage(&path, &working);
        assert_eq!(resolve(&path), working.as_path());
        let previous = publish(&working, &path).unwrap().unwrap();
        unstage(&path);
        assert_eq!(resolve(&path), path.as_path());
        assert_eq!(std::fs::read(&path).unwrap(), b"new");
        assert_eq!(std::fs::metadata(&path).unwrap().ino(), new_inode);
        assert_eq!(std::fs::read(&previous).unwrap(), b"old");

        // Nothing to replace: a plain rename.
        std::fs::remove_file(&previous).unwrap();
        let fresh = directory.path().join("fresh");
        let fresh_working = working_path(&fresh).unwrap();
        std::fs::write(&fresh_working, b"x").unwrap();
        assert!(publish(&fresh_working, &fresh).unwrap().is_none());
        assert!(!fresh_working.exists());
    }

    #[test]
    fn leftovers_of_a_killed_link_are_cleared() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("out");
        // Killed between moving the old output aside and publishing.
        let pid = 4_000_000;
        std::fs::write(aside_path_of(&path, pid).unwrap(), b"old").unwrap();
        std::fs::write(working_path_of(&path, pid).unwrap(), b"torn").unwrap();
        clear_leftovers(&path, pid);
        assert_eq!(std::fs::read(&path).unwrap(), b"old");
        assert!(!working_path_of(&path, pid).unwrap().exists());
        assert!(!aside_path_of(&path, pid).unwrap().exists());
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;

    #[test]
    fn input_and_output_identity_agree_for_hardlinks() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("output");
        let peer = directory.path().join("peer");
        std::fs::write(&path, b"original").unwrap();
        std::fs::hard_link(&path, &peer).unwrap();
        let file = std::fs::File::open(&path).unwrap();
        let metadata = file.metadata().unwrap();
        let input = bald_input_name::file_identity(&file, &metadata).unwrap();
        let output = file_identity(&file, &metadata).unwrap();
        assert_eq!(output, FileIdentity(input.device, input.inode));
        let peer = std::fs::File::open(&peer).unwrap();
        assert_eq!(
            file_identity(&peer, &peer.metadata().unwrap()),
            Some(output)
        );
        assert!(!windows_single_link(&file));
        drop(peer);
        std::fs::remove_file(directory.path().join("peer")).unwrap();
        assert!(windows_single_link(&file));
    }
}
