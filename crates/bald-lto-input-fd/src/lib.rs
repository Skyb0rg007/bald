#![cfg(unix)]
use anyhow::{Result, bail};
#[cfg(target_os = "linux")]
use std::ffi::CString;
use std::ffi::c_void;
use std::os::fd::{AsRawFd, OwnedFd};
/// An unnamed writable fd to stage a claimed file's bytes in.
///
/// The plugin API hands the plugin an fd plus an offset, and an archive
/// member has no standalone file to open — so the bytes need a file of their
/// own. Linux has `memfd_create` for exactly this; elsewhere an
/// immediately-unlinked temp file is the same object with a slower birth.
/// (The plugin itself is gold's `LLVMgold.so` and so Linux-only in practice;
/// this seam exists so the crate still *builds* everywhere.)
#[cfg(target_os = "linux")]
pub fn anon_fd() -> Result<OwnedFd> {
    let cname = CString::new("bald-lto-input")?;
    // SAFETY: `cname` is a valid NUL-terminated name, and the returned raw fd
    // is immediately checked and transferred to one `OwnedFd`.
    let raw = unsafe { libc::memfd_create(cname.as_ptr(), libc::MFD_CLOEXEC) };
    if raw < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: `raw` is a newly created, successful descriptor with no owner.
    Ok(unsafe { std::os::fd::FromRawFd::from_raw_fd(raw) })
}

/// Descriptor for a plugin claim, avoiding a second copy when the bytes
/// already have an exact standalone backing file.
///
/// Direct LTO objects are mmaped from their input path, so the plugin can read
/// that file directly. Archive members may retain a display name such as
/// `libfoo.a(member.o)`; the memfd fallback gives those bytes an independent
/// descriptor without requiring a filesystem extraction.
pub fn claim_fd(name: &str, data: &[u8]) -> Result<OwnedFd> {
    if let Ok(file) = std::fs::File::open(bald_input_file_name::path(name).as_ref())
        && file
            .metadata()
            .is_ok_and(|metadata| metadata.len() == data.len() as u64)
    {
        return Ok(file.into());
    }

    let fd = anon_fd()?;
    let mut written = 0usize;
    while written < data.len() {
        // SAFETY: `fd` is live, and the remaining slice is a valid readable
        // pointer/length pair for this synchronous write.
        let n = unsafe {
            libc::write(
                fd.as_raw_fd(),
                data[written..].as_ptr() as *const c_void,
                data.len() - written,
            )
        };
        if n <= 0 {
            bail!("writing LTO input to memfd failed");
        }
        written += usize::try_from(n).expect("positive write count fits usize");
    }
    // SAFETY: `fd` is live and exclusively staged by this function.
    if unsafe { libc::lseek(fd.as_raw_fd(), 0, libc::SEEK_SET) } < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(fd)
}

#[cfg(not(target_os = "linux"))]
pub fn anon_fd() -> Result<OwnedFd> {
    let mut tmpl: Vec<u8> = b"/tmp/bald-lto-input.XXXXXX\0".to_vec();
    let raw = unsafe { libc::mkstemp(tmpl.as_mut_ptr().cast()) };
    if raw < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let fd: OwnedFd = unsafe { std::os::fd::FromRawFd::from_raw_fd(raw) };
    // Unlink immediately: the open fd keeps the bytes alive, and nothing is
    // left behind to clean up on any exit path.
    unsafe { libc::unlink(tmpl.as_ptr().cast()) };
    let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) };
    if flags < 0
        || unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0
    {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(fd)
}

/// Raise the soft open-file limit to the hard one, once per process.
///
/// LLVMgold rereads each claimed input through its descriptor during code
/// generation, so every one stays open until the plugin finishes: a link of
/// a thousand bitcode files would exceed the usual soft limit of 1024. GNU ld
/// and lld raise the limit the same way. A failure leaves it as it was.
pub fn raise_fd_limit() {
    static RAISED: std::sync::Once = std::sync::Once::new();
    RAISED.call_once(|| {
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `limit` is a valid, writable rlimit record for both calls.
        unsafe {
            if libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) == 0
                && limit.rlim_cur < limit.rlim_max
            {
                limit.rlim_cur = limit.rlim_max;
                libc::setrlimit(libc::RLIMIT_NOFILE, &limit);
            }
        }
    });
}

#[cfg(test)]
mod tests {
    #[test]
    fn raises_the_soft_descriptor_limit_to_the_hard_one() {
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `limit` is a valid, writable rlimit record for each call.
        unsafe {
            assert_eq!(libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit), 0);
            limit.rlim_cur = limit.rlim_max.min(256);
            assert_eq!(libc::setrlimit(libc::RLIMIT_NOFILE, &limit), 0);
            super::raise_fd_limit();
            assert_eq!(libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit), 0);
        }
        // macOS refuses a soft limit above OPEN_MAX; elsewhere it is raised.
        if cfg!(target_os = "linux") {
            assert_eq!(limit.rlim_cur, limit.rlim_max);
        }
    }
}
