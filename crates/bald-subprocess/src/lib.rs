//! Fork early-exit: the parent returns to the build system once the output
//! is written, while teardown (dropping data structures, unmapping inputs)
//! happens in an orphaned child nobody waits for, as in mold and wild.
//!
//! Must run before any threads are spawned (fork does not carry them).

static EARLY_EXIT_PREFERRED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Mark this process's link as one whose teardown costs more than a fork:
/// an LTO host's address space is LLVM's, and unmapping it takes about ten
/// milliseconds even for small modules. Its frontend then releases early.
pub fn prefer_early_exit() {
    EARLY_EXIT_PREFERRED.store(true, std::sync::atomic::Ordering::Relaxed);
}

pub fn early_exit_preferred() -> bool {
    EARLY_EXIT_PREFERRED.load(std::sync::atomic::Ordering::Relaxed)
}

/// Whether a link's teardown outweighs a fork: an LTO host's, or one with at
/// least 16 MiB of direct inputs, writing a file (not standard output).
/// Unmapping a multithreaded ripgrep Wasm link's memory cost it 5% at 16
/// threads; a fork costs a tiny link about as much, so small links keep
/// linking in one process.
pub fn early_exit_worth<'a>(output: &std::path::Path, inputs: impl IntoIterator<Item = &'a std::path::Path>) -> bool {
    let large = || {
        let mut sizes = inputs.into_iter().map(|path| std::fs::metadata(path).map_or(0, |metadata| metadata.len()));
        sizes
            .try_fold(
                0u64,
                |total, bytes| if total.saturating_add(bytes) >= 16 << 20 { Err(()) } else { Ok(total + bytes) },
            )
            .is_err()
    };
    output.as_os_str() != "-" && (early_exit_preferred() || large())
}

/// `errno`, portably. glibc hides it behind `__errno_location()` and Darwin
/// behind `__error()`; the std wrapper reads whichever this platform has and
/// allocates nothing doing it.
#[inline]
#[cfg(unix)]
fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

/// After the link process `child` died to a signal: remove the output it was
/// writing at its working file, and put back a previous output it was
/// moving aside (see `bald_output_stage`). The final path never held a
/// torn file, so the build sees the old output or none and reruns the link.
#[cfg(unix)]
fn discard_partial_output(path: &std::path::Path, child: libc::pid_t) {
    if let Ok(child) = u32::try_from(child) {
        bald_output_stage::clear_leftovers(path, child);
    }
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
    unsafe {
        let mut fds = [0i32; 2];
        if libc::pipe(fds.as_mut_ptr()) != 0 {
            return None;
        }
        // A plugin-host exec must not leave this pipe in its descendants.
        // EOF makes the parent waitpid the same PID for its final exit status.
        if libc::fcntl(fds[0], libc::F_SETFD, libc::FD_CLOEXEC) < 0
            || libc::fcntl(fds[1], libc::F_SETFD, libc::FD_CLOEXEC) < 0
        {
            libc::close(fds[0]);
            libc::close(fds[1]);
            return None;
        }
        // An ignored SIGCHLD, inherited from a build tool, has the kernel
        // reap the child itself: waitpid would fail and leave `status` zero,
        // reporting a failed link as success.
        libc::signal(libc::SIGCHLD, libc::SIG_DFL);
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
                    break;
                }
            }
            let mut status = 0;
            let mut reaped = false;
            if INTERRUPTED.load(std::sync::atomic::Ordering::Relaxed) != 0 {
                // Let the child remove its own working files (side outputs
                // too), then insist. Never signal it once reaped: its pid may
                // name another process by then.
                libc::kill(pid, libc::SIGTERM);
                for _ in 0..200 {
                    if libc::waitpid(pid, &mut status, libc::WNOHANG) == pid {
                        reaped = true;
                        break;
                    }
                    libc::usleep(10_000);
                }
                if !reaped {
                    libc::kill(pid, libc::SIGKILL);
                }
            }
            while !reaped && libc::waitpid(pid, &mut status, 0) < 0 && errno() == libc::EINTR {}
            let interrupted = INTERRUPTED.load(std::sync::atomic::Ordering::Relaxed);
            if interrupted != 0 {
                discard_partial_output(output, pid);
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
            discard_partial_output(output, pid);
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

#[cfg(windows)]
mod windows;

/// Windows has no fork. A native link uses [`early_exit`] instead; this
/// keeps the link in this process.
#[cfg(windows)]
#[inline]
pub fn fork_early_exit(_output: &std::path::Path) -> Option<i32> {
    None
}

/// A native link's early exit: [`fork_early_exit`] on Unix. Windows runs
/// the command again as a worker the first process waits for (see
/// `windows`), only when `worth` it: starting one costs about 4 ms, and
/// only large links' teardown repays it. A worker always knows itself.
pub fn early_exit(output: &std::path::Path, worth: bool) -> Option<i32> {
    #[cfg(windows)]
    return windows::early_exit(output, worth);
    #[cfg(unix)]
    {
        let _ = worth;
        fork_early_exit(output)
    }
}

/// Signal the waiting parent that the output file is complete.
#[cfg(unix)]
pub fn notify_parent(fd: i32) -> std::io::Result<()> {
    // A caller that captures linker output waits for EOF on these pipes as
    // well as for the parent PID, so the teardown child must not hold them.
    // Flush first so -M and other successful-link output is complete.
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
                std::io::Error::new(std::io::ErrorKind::WriteZero, "failed to signal linker completion")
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
pub fn notify_parent(handle: i32) -> std::io::Result<()> {
    windows::notify(handle)
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::process::CommandExt as _;

    const CHILD: &str = "BALD_TEST_FORK_EARLY_EXIT_CHILD";

    // A build tool that ignores SIGCHLD passes that disposition on through
    // exec, and the kernel then reaps the link process itself: the waiting
    // parent cannot read its exit status. A failed link must not exit 0.
    #[test]
    fn failed_link_fails_when_sigchld_is_ignored() {
        if std::env::var_os(CHILD).is_some() {
            if super::fork_early_exit(std::path::Path::new("/nonexistent/out")).is_some() {
                // SAFETY: the forked link process fails without notifying.
                unsafe { libc::_exit(3) };
            }
            return;
        }
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        command
            .args(["--exact", "tests::failed_link_fails_when_sigchld_is_ignored", "--test-threads=1"])
            .env(CHILD, "1");
        // SAFETY: signal is async-signal-safe.
        unsafe {
            command.pre_exec(|| {
                libc::signal(libc::SIGCHLD, libc::SIG_IGN);
                Ok(())
            });
        }
        assert_eq!(command.status().unwrap().code(), Some(3));
    }
}
