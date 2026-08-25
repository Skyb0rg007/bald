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

/// Fork. In the parent: block until the child signals success (then exit 0)
/// or dies (then propagate its exit code). In the child: return a pipe fd to
/// write the success byte to once the output file is complete.
#[cfg(unix)]
pub fn fork_early_exit() -> Option<i32> {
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
            // Parent: wait for the success byte.
            libc::close(fds[1]);
            // `BALD_FORK_STATS` stamps the parent's wake and its last
            // instruction, both in CLOCK_MONOTONIC, so the release path can be
            // differenced against the child's stamp in main.rs and against a
            // clock outside the process. Measured that way the parent wakes
            // ~0.03 ms after the notify and is reaped ~0.16 ms after `_exit`
            // — see the table in main.rs.
            let t0 = std::time::Instant::now();
            let dbg = std::env::var_os("BALD_FORK_STATS").is_some();
            let mut buf = [0u8; 1];
            loop {
                let n = libc::read(fds[0], buf.as_mut_ptr().cast(), 1);
                if n == 1 {
                    if dbg {
                        // Stamp the wake before printing it: the write itself
                        // must not be charged to the wake latency.
                        let mut woke = libc::timespec {
                            tv_sec: 0,
                            tv_nsec: 0,
                        };
                        libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut woke);
                        let mut exit = libc::timespec {
                            tv_sec: 0,
                            tv_nsec: 0,
                        };
                        eprintln!(
                            "fork.parent_woke_mono {}.{:09} after {:.3} ms in read()",
                            woke.tv_sec,
                            woke.tv_nsec,
                            t0.elapsed().as_secs_f64() * 1e3,
                        );
                        libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut exit);
                        eprintln!("fork.exit_at_mono {}.{:09}", exit.tv_sec, exit.tv_nsec);
                    }
                    libc::_exit(0); // output is on disk; child cleans up
                }
                if n == 0 {
                    break; // child died without signaling
                }
                if n < 0 && errno() != libc::EINTR {
                    break;
                }
            }
            let mut status = 0;
            while libc::waitpid(pid, &mut status, 0) < 0 && errno() == libc::EINTR {}
            if libc::WIFEXITED(status) {
                libc::_exit(libc::WEXITSTATUS(status));
            }
            // Killed by signal: re-raise semantics are overkill; report failure.
            libc::_exit(1);
        }
        // Child: do the real work.
        libc::close(fds[0]);
        Some(fds[1])
    }
}

/// Windows has no fork-style address-space clone. Linking stays in this
/// process; the OS reclaims its pages when it exits.
#[cfg(windows)]
#[inline]
pub fn fork_early_exit() -> Option<i32> {
    None
}

/// Signal the waiting parent that the output file is complete.
#[cfg(unix)]
pub fn notify_parent(fd: i32) {
    // A caller that captures linker output waits for EOF on these pipes as
    // well as for the parent PID. Leaving the teardown child holding them
    // open silently defeats early exit in Cargo and benchmark harnesses that
    // collect diagnostics. Flush first so -M and any successful-link output
    // are complete, then release the descriptors after the success byte.
    use std::io::Write as _;
    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().flush();
    unsafe {
        let byte = 1u8;
        while libc::write(fd, (&raw const byte).cast(), 1) < 0 && errno() == libc::EINTR {}
        libc::close(fd);
        libc::close(libc::STDOUT_FILENO);
        libc::close(libc::STDERR_FILENO);
    }
}

#[cfg(windows)]
#[inline]
pub fn notify_parent(_fd: i32) {}
