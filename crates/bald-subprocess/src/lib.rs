//! Fork early-exit: the parent process returns to the build system the
//! moment the output file is written, while teardown (dropping data
//! structures, unmapping a few GB of inputs on big links) happens in an
//! orphaned child the caller never waits for. mold and wild both do this;
//! it removes exit latency from the caller-visible link time.
//!
//! Must run before any threads are spawned (fork does not carry them).

/// `errno`, portably. glibc hides it behind `__errno_location()` and Darwin
/// behind `__error()`; the std wrapper reads whichever this platform has and
/// allocates nothing doing it.
#[inline]
#[cfg(unix)]
fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

/// The output path as it was before the link: absent, or a regular file and
/// its identity (device, inode, ctime). Anything else is never cleaned up.
#[cfg(unix)]
#[derive(Clone, Copy, PartialEq, Eq)]
enum OutputState {
    Absent,
    File(u64, u64, i64, i64),
    Other,
}

#[cfg(unix)]
fn output_state(path: &std::path::Path) -> OutputState {
    use std::os::unix::fs::MetadataExt as _;
    match std::fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => OutputState::Absent,
        Ok(md) if md.is_file() => {
            OutputState::File(md.dev(), md.ino(), md.ctime(), md.ctime_nsec())
        }
        _ => OutputState::Other,
    }
}

/// After the link process died to a signal: remove the output it left half
/// written, and put back the previous output it had renamed aside (see
/// `bald_output_io`'s displaced path), so the build reruns the link rather
/// than taking a torn file for an up-to-date one.
#[cfg(unix)]
fn discard_partial_output(path: &std::path::Path, before: OutputState, child: libc::pid_t) {
    let now = output_state(path);
    if !matches!(now, OutputState::File(..)) || now == before || before == OutputState::Other {
        return;
    }
    let _ = std::fs::remove_file(path);
    let mut aside = path.as_os_str().to_owned();
    aside.push(format!(".bald-old-{child}"));
    let _ = std::fs::rename(&aside, path);
}

/// The signal that interrupted the waiting parent, or zero.
#[cfg(unix)]
static INTERRUPTED: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);

#[cfg(unix)]
extern "C" fn on_interrupt(signal: libc::c_int) {
    INTERRUPTED.store(signal, std::sync::atomic::Ordering::Relaxed);
}

/// Fork. In the parent: block until the child signals success (then exit 0)
/// or dies (then propagate its exit code). In the child: return a pipe fd to
/// write the success byte to once the output file is complete.
///
/// A child that dies to a signal leaves no rollback behind it, so the parent
/// cleans up `output`; the same when the parent itself is interrupted (make
/// or ninja forwarding Ctrl-C), after it has killed the child.
#[cfg(unix)]
pub fn fork_early_exit(output: &std::path::Path) -> Option<i32> {
    let before = output_state(output);
    unsafe {
        let mut fds = [0i32; 2];
        if libc::pipe(fds.as_mut_ptr()) != 0 {
            return None;
        }
        let pid = libc::fork();
        if pid < 0 {
            libc::close(fds[0]);
            libc::close(fds[1]);
            return None; // fork failed; just link in-process
        }
        if pid > 0 {
            // Parent: wait for the success byte. The handler lets the read
            // return EINTR instead of the signal killing the parent outright.
            libc::close(fds[1]);
            for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
                let mut action: libc::sigaction = std::mem::zeroed();
                action.sa_sigaction = on_interrupt as *const () as libc::sighandler_t;
                libc::sigaction(signal, &action, std::ptr::null_mut());
            }
            let mut buf = [0u8; 1];
            loop {
                let n = libc::read(fds[0], buf.as_mut_ptr().cast(), 1);
                if n == 1 {
                    libc::_exit(0); // output is on disk; child cleans up
                }
                if n == 0 {
                    break; // child died without signaling
                }
                if n < 0 && errno() != libc::EINTR {
                    break;
                }
                if INTERRUPTED.load(std::sync::atomic::Ordering::Relaxed) != 0 {
                    libc::kill(pid, libc::SIGKILL);
                    break;
                }
            }
            let mut status = 0;
            while libc::waitpid(pid, &mut status, 0) < 0 && errno() == libc::EINTR {}
            let interrupted = INTERRUPTED.load(std::sync::atomic::Ordering::Relaxed);
            if interrupted != 0 {
                discard_partial_output(output, before, pid);
                libc::signal(interrupted, libc::SIG_DFL);
                libc::raise(interrupted);
                libc::_exit(128 + interrupted);
            }
            if libc::WIFEXITED(status) {
                libc::_exit(libc::WEXITSTATUS(status));
            }
            // The child died to a signal (SIGBUS on a full filesystem, the OOM
            // killer): clean up after it, say so rather than fail silently,
            // and exit as a shell reports a signal death.
            discard_partial_output(output, before, pid);
            let signal = libc::WTERMSIG(status);
            let message = format!("bald: link process killed by signal {signal}\n");
            libc::write(libc::STDERR_FILENO, message.as_ptr().cast(), message.len());
            libc::_exit(128 + signal);
        }
        // Child: do the real work, but not past a parent that was killed
        // (a build system cancelling the link) before the output was done.
        // `notify_parent` lifts this before releasing the parent.
        #[cfg(target_os = "linux")]
        {
            let parent = libc::getppid();
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
            if libc::getppid() != parent {
                libc::_exit(1);
            }
        }
        libc::close(fds[0]);
        Some(fds[1])
    }
}

/// Windows has no fork-style address-space clone. Linking stays in this
/// process; the OS reclaims its pages when it exits.
#[cfg(windows)]
#[inline]
pub fn fork_early_exit(_output: &std::path::Path) -> Option<i32> {
    None
}

/// Signal the waiting parent that the output file is complete.
#[cfg(unix)]
pub fn notify_parent(fd: i32) -> std::io::Result<()> {
    // A caller that captures linker output waits for EOF on these pipes as
    // well as for the parent PID. Leaving the teardown child holding them
    // open silently defeats early exit in Cargo and benchmark harnesses that
    // collect diagnostics. Flush first so -M and any successful-link output
    // are complete, then release the descriptors after the success byte.
    use std::io::Write as _;

    let result = (|| {
        std::io::stdout().flush()?;
        std::io::stderr().flush()?;
        // The parent exits on the success byte; teardown must outlive it.
        #[cfg(target_os = "linux")]
        unsafe {
            libc::prctl(libc::PR_SET_PDEATHSIG, 0);
        }
        let byte = 1u8;
        loop {
            let written = unsafe { libc::write(fd, (&raw const byte).cast(), 1) };
            if written == 1 {
                break Ok(());
            }
            if written < 0 && errno() == libc::EINTR {
                continue;
            }
            break Err(if written < 0 {
                std::io::Error::last_os_error()
            } else {
                std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "failed to signal linker completion",
                )
            });
        }
    })();
    unsafe {
        libc::close(fd);
    }
    result?;
    // Point stdout and stderr at /dev/null rather than closing them: a closed
    // descriptor 1 or 2 is reused by the next file opened (the link cache),
    // and any later print or panic message would then land in that file.
    unsafe {
        let null = libc::open(c"/dev/null".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC);
        for stream in [libc::STDOUT_FILENO, libc::STDERR_FILENO] {
            if null < 0 || libc::dup2(null, stream) < 0 {
                libc::close(stream);
            }
        }
        if null > libc::STDERR_FILENO {
            libc::close(null);
        }
    }
    Ok(())
}

#[cfg(windows)]
#[inline]
pub fn notify_parent(_fd: i32) -> std::io::Result<()> {
    Ok(())
}
