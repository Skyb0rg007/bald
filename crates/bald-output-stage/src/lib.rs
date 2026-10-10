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
pub mod staging;

use std::path::{Path, PathBuf};

/// The working file of `path` for the link process `pid`, or for the first
/// of several links of `path` in one process: `.<name>.bald-<pid>` beside
/// it, so links racing on one output each write their own, and the fork
/// parent can name its child's without scanning the directory. A link and
/// its parent both killed outright leave it behind, as mold leaves its
/// `.<name>.<pid>`. `None` for a path without a file name. See
/// `staging::Staging::working_path`.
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

/// Where publishing `working` moves the previous output of `path` aside when
/// it cannot swap the two: tagged like the working file (`<pid>` or
/// `<pid>-<n>`), so two links of one output in one process never share it.
fn aside_path(path: &Path, working: &Path) -> Option<PathBuf> {
    let mut prefix = std::ffi::OsString::from(".");
    prefix.push(path.file_name()?);
    prefix.push(".bald-");
    let tag = working
        .file_name()
        .and_then(|name| name.to_str())
        .zip(prefix.to_str())
        .and_then(|(name, prefix)| name.strip_prefix(prefix));
    match tag {
        Some(tag) => suffixed(path, &format!(".bald-old-{tag}")),
        None => aside_path_of(path, std::process::id()),
    }
}

/// After the link process `pid` died: put back a previous output it had
/// moved aside, if its place is empty, and remove its working file.
pub fn clear_leftovers(path: &Path, pid: u32) {
    clear(path, aside_path_of(path, pid), working_path_of(path, pid));
}

/// `clear_leftovers` for whatever earlier holder of the working name
/// `working` left behind.
pub(crate) fn clear_leftovers_of(path: &Path, working: &Path) {
    clear(path, aside_path(path, working), Some(working.to_owned()));
}

fn clear(path: &Path, aside: Option<PathBuf>, working: Option<PathBuf>) {
    if let Some(aside) = aside
        && std::fs::symlink_metadata(&aside).is_ok()
    {
        if std::fs::symlink_metadata(path).is_err() {
            let _ = std::fs::rename(&aside, path);
        } else {
            let _ = std::fs::remove_file(&aside);
        }
    }
    if let Some(working) = working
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
    let aside = aside_path(path, working)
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FileIdentity(pub u64, pub u64);

/// The process's file mode creation mask, read once. Linux reports it in
/// `/proc`; elsewhere reading it means setting it, which a thread creating
/// a file meanwhile would see, so `main` reads it before any thread starts.
#[cfg(unix)]
pub fn umask() -> u32 {
    static UMASK: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
    *UMASK.get_or_init(|| {
        #[cfg(target_os = "linux")]
        if let Some(mask) = std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|status| {
                let line = status
                    .lines()
                    .find_map(|line| line.strip_prefix("Umask:"))?;
                u32::from_str_radix(line.trim(), 8).ok()
            })
        {
            return mask & 0o777;
        }
        // SAFETY: umask only swaps the process's mask; the old one goes
        // straight back. 022 meanwhile is the usual mask.
        let mask: libc::mode_t = unsafe {
            let old = libc::umask(0o022);
            libc::umask(old);
            old
        };
        // A u16 on macOS.
        mask as u32 & 0o777
    })
}

/// The mode a full link creates an output with: 0777, or 0666 for one that
/// is not executable, less the umask, as GNU ld, lld, ld64 and wasm-ld have
/// it.
#[cfg(unix)]
pub fn output_mode(executable: bool) -> u32 {
    (if executable { 0o777 } else { 0o666 }) & !umask()
}

/// Whether an existing output's metadata allows overwriting it in place: a
/// regular file with one link, and the mode a full link would create it with.
#[cfg(unix)]
pub fn reusable_metadata(metadata: &std::fs::Metadata, executable: bool) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    metadata.is_file()
        && metadata.mode() & 0o7777 == output_mode(executable)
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
        let staging = staging::Staging::default();
        let working = staging.working_path(&path).unwrap();
        let name = format!(".out.bald-{}", std::process::id());
        assert_eq!(working, directory.path().join(name));
        std::fs::write(&path, b"old").unwrap();
        std::fs::write(&working, b"new").unwrap();
        let new_inode = std::fs::metadata(&working).unwrap().ino();

        staging.stage(&path, &working);
        assert_eq!(staging.resolve(&path), working.as_path());
        let previous = publish(&working, &path).unwrap().unwrap();
        staging.unstage(&path);
        assert_eq!(staging.resolve(&path), path.as_path());
        assert_eq!(std::fs::read(&path).unwrap(), b"new");
        assert_eq!(std::fs::metadata(&path).unwrap().ino(), new_inode);
        assert_eq!(std::fs::read(&previous).unwrap(), b"old");

        // Nothing to replace: a plain rename.
        std::fs::remove_file(&previous).unwrap();
        let fresh = directory.path().join("fresh");
        let fresh_working = staging.working_path(&fresh).unwrap();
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
