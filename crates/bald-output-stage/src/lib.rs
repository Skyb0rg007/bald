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
fn clear_leftovers_of(path: &Path, working: &Path) {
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
    let aside = aside_path(path, working).ok_or_else(|| std::io::Error::other("output has no file name"))?;
    std::fs::rename(path, &aside)?;
    if let Err(error) = std::fs::rename(working, path) {
        let _ = std::fs::rename(&aside, path);
        return Err(error);
    }
    Ok(Some(aside))
}

#[cfg(windows)]
/// Atomically exchange two path entries where supported; never emulates a swap.
pub fn exchange(_a: &Path, _b: &Path) -> std::io::Result<()> {
    Err(std::io::ErrorKind::Unsupported.into())
}

#[cfg(unix)]
/// Atomically exchange two path entries where supported; never emulates a swap.
pub fn exchange(a: &Path, b: &Path) -> std::io::Result<()> {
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
    if result == 0 { Ok(()) } else { Err(std::io::Error::last_os_error()) }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FileIdentity(u64, u64);

/// The process's file mode creation mask, read once. Linux reports it in
/// `/proc`; elsewhere reading it means setting it, which a thread creating
/// a file meanwhile would see, so `main` reads it before any thread starts.
#[cfg(unix)]
pub fn umask() -> u32 {
    if let Some(mask) = bald_execution::mask() {
        return mask;
    }
    static UMASK: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
    *UMASK.get_or_init(|| {
        #[cfg(target_os = "linux")]
        if let Some(mask) = std::fs::read_to_string("/proc/self/status").ok().and_then(|status| {
            let line = status.lines().find_map(|line| line.strip_prefix("Umask:"))?;
            u32::from_str_radix(line.trim(), 8).ok()
        }) {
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
    metadata.is_file() && metadata.mode() & 0o7777 == output_mode(executable) && metadata.nlink() == 1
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

/// `reusable_handle`, also when the file's only other name is `peer`:
/// bald's own kept hard link of the output (`bald_output_retain`), which a
/// patch writes through by design. Unix keeps a copy there, not a link.
#[cfg(unix)]
pub fn reusable_handle_beside(file: &std::fs::File, _peer: &Path) -> bool {
    reusable_handle(file)
}

#[cfg(windows)]
pub fn reusable_handle_beside(file: &std::fs::File, peer: &Path) -> bool {
    bald_input_name::windows_file_identity(file).is_some_and(|identity| {
        identity.links == 1
            || identity.links == 2
                && entry_identity(peer).is_ok_and(|kept| kept == FileIdentity(identity.device, identity.inode))
    })
}

#[cfg(unix)]
pub fn file_identity(_file: &std::fs::File, metadata: &std::fs::Metadata) -> Option<FileIdentity> {
    use std::os::unix::fs::MetadataExt as _;
    Some(FileIdentity(metadata.dev(), metadata.ino()))
}

#[cfg(windows)]
pub fn file_identity(file: &std::fs::File, _metadata: &std::fs::Metadata) -> Option<FileIdentity> {
    bald_input_name::windows_file_identity(file).map(|identity| FileIdentity(identity.device, identity.inode))
}

#[cfg(windows)]
pub fn windows_single_link(file: &std::fs::File) -> bool {
    bald_input_name::windows_file_identity(file).is_some_and(|identity| identity.links == 1)
}

/// Identify a directory entry without following a replacement symlink.
pub fn entry_identity(path: &Path) -> std::io::Result<FileIdentity> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let metadata = std::fs::symlink_metadata(path)?;
        Ok(FileIdentity(metadata.dev(), metadata.ino()))
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        let file = std::fs::OpenOptions::new().read(true).custom_flags(0x0020_0000).open(path)?; // FILE_FLAG_OPEN_REPARSE_POINT
        file_identity(&file, &file.metadata()?).ok_or_else(|| std::io::Error::other("unknown file identity"))
    }
}

/// Identify the file a path opens, following symbolic links.
pub fn followed_identity(path: &Path) -> std::io::Result<FileIdentity> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let metadata = std::fs::metadata(path)?;
        Ok(FileIdentity(metadata.dev(), metadata.ino()))
    }
    #[cfg(windows)]
    {
        let file = std::fs::File::open(path)?;
        file_identity(&file, &file.metadata()?).ok_or_else(|| std::io::Error::other("unknown file identity"))
    }
}

/// Restore a saved entry without replacing a concurrently created destination.
/// On Unix, link creation is atomic and never replaces an existing name.
pub fn restore_absent(saved: &Path, destination: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        std::fs::hard_link(saved, destination)?;
        std::fs::remove_file(saved)
    }
    #[cfg(windows)]
    {
        // Windows rename refuses an occupied destination.
        std::fs::rename(saved, destination)
    }
}

/// Remove `path` if it is still the file `identity` names.
pub fn remove_if_same_file(path: &Path, identity: FileIdentity) {
    let same = std::fs::File::open(path)
        .is_ok_and(|file| file.metadata().is_ok_and(|metadata| file_identity(&file, &metadata) == Some(identity)));
    if same {
        drop(std::fs::remove_file(path));
    }
}
