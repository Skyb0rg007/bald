//! Release a prepared child immediately before exec, stop when its exit event
//! is observed, then reap and drain outside timing. This is not spawn timing.

use anyhow::{Context, Result, bail, ensure};
use std::{
    collections::BTreeMap,
    ffi::{CString, OsString},
    fs::File,
    io::{Read, Seek, SeekFrom},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::ffi::OsStrExt,
    },
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

static INTERRUPTED: AtomicBool = AtomicBool::new(false);
extern "C" fn interrupt(_: i32) {
    INTERRUPTED.store(true, Ordering::Relaxed);
}

pub fn install_signals() -> Result<()> {
    // Handler performs only an atomic store. Child exec resets caught signals.
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = interrupt as *const () as usize;
        libc::sigemptyset(&mut action.sa_mask);
        for signal in [libc::SIGINT, libc::SIGTERM] {
            ensure!(
                libc::sigaction(signal, &action, std::ptr::null_mut()) == 0,
                "install signal handler"
            );
        }
    }
    Ok(())
}

pub fn check_interrupted() -> Result<()> {
    ensure!(
        !INTERRUPTED.load(Ordering::Relaxed),
        "benchmark interrupted"
    );
    Ok(())
}

fn pipe() -> Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0; 2];
    // SAFETY: successful pipe returns two new descriptors, each owned once.
    unsafe {
        ensure!(
            libc::pipe(fds.as_mut_ptr()) == 0,
            "pipe: {}",
            std::io::Error::last_os_error()
        );
        Ok((OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])))
    }
}

fn readable(fd: i32, deadline: Instant) -> Result<bool> {
    loop {
        check_interrupted()?;
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Ok(false);
        }
        let mut poll = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let result = unsafe { libc::poll(&mut poll, 1, left.as_millis().clamp(1, 100) as i32) };
        if result > 0 {
            return Ok(true);
        }
        if result < 0 && std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
            bail!("poll: {}", std::io::Error::last_os_error());
        }
    }
}

fn exit_event(pid: i32) -> Result<OwnedFd> {
    #[cfg(target_os = "linux")]
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) as i32 };
    #[cfg(target_os = "macos")]
    let fd = unsafe { libc::kqueue() };
    ensure!(
        fd >= 0,
        "process exit event unavailable: {}",
        std::io::Error::last_os_error()
    );
    let event = unsafe { OwnedFd::from_raw_fd(fd) };
    #[cfg(target_os = "macos")]
    {
        let change = libc::kevent {
            ident: pid as usize,
            filter: libc::EVFILT_PROC,
            flags: libc::EV_ADD | libc::EV_ONESHOT,
            fflags: libc::NOTE_EXIT,
            data: 0,
            udata: std::ptr::null_mut(),
        };
        ensure!(
            unsafe { libc::kevent(fd, &change, 1, std::ptr::null_mut(), 0, std::ptr::null()) } == 0,
            "register process exit event"
        );
    }
    Ok(event)
}

fn reap(pid: i32, flags: i32) -> Result<(i32, i32)> {
    #[cfg(test)]
    tests::REAP_DELAY.with(|delay| {
        let delay = delay.replace(Duration::ZERO);
        if !delay.is_zero() {
            std::thread::sleep(delay);
        }
    });
    loop {
        let mut status = 0;
        let result = unsafe { libc::waitpid(pid, &mut status, flags) };
        if result >= 0 {
            return Ok((result, status));
        }
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::ECHILD) {
            return Ok((0, 0));
        }
        if error.raw_os_error() != Some(libc::EINTR) {
            return Err(error.into());
        }
    }
}

fn drain(pid: i32, timeout: Duration) -> Result<()> {
    let deadline = Instant::now() + timeout;
    loop {
        while reap(-pid, libc::WNOHANG)?.0 > 0 {}
        if unsafe { libc::kill(-pid, 0) } < 0 {
            match std::io::Error::last_os_error().raw_os_error() {
                Some(libc::ESRCH) => return Ok(()),
                // macOS reports a group whose last members are exiting
                // orphans, not yet reaped by launchd, as not ours to signal.
                // They are gone once it reaps them; wait for that.
                Some(libc::EPERM) if cfg!(target_os = "macos") => {}
                _ => anyhow::bail!("cannot verify descendant exit"),
            }
        }
        ensure!(Instant::now() < deadline, "descendants did not drain");
        check_interrupted()?;
        std::thread::sleep(Duration::from_micros(500));
    }
}

struct Child {
    pid: i32,
    reaped: bool,
}
impl Drop for Child {
    fn drop(&mut self) {
        if self.pid > 0 {
            // Only this launch's process group. Also kill the PID if setup failed
            // before setpgid. Reap while still owning the PID, before it can reuse.
            unsafe {
                libc::kill(-self.pid, libc::SIGKILL);
            }
            if !self.reaped {
                unsafe {
                    libc::kill(self.pid, libc::SIGKILL);
                }
                let _ = reap(self.pid, 0);
            }
            let _ = drain(self.pid, Duration::from_secs(2));
        }
    }
}

pub fn run(
    command: &[String],
    cwd: &Path,
    env: &BTreeMap<OsString, OsString>,
    timeout: Duration,
) -> Result<(f64, i32, String)> {
    check_interrupted()?;
    ensure!(
        !command.is_empty() && Path::new(&command[0]).is_absolute(),
        "executable must be absolute"
    );
    let argv: Vec<CString> = command
        .iter()
        .map(|s| CString::new(s.as_bytes()))
        .collect::<std::result::Result<_, _>>()?;
    let mut args: Vec<_> = argv.iter().map(|s| s.as_ptr()).collect();
    args.push(std::ptr::null());
    let env: Vec<CString> = env
        .iter()
        .map(|(k, v)| {
            let mut pair = k.as_bytes().to_vec();
            pair.push(b'=');
            pair.extend(v.as_bytes());
            CString::new(pair)
        })
        .collect::<std::result::Result<_, _>>()?;
    let mut envp: Vec<_> = env.iter().map(|s| s.as_ptr()).collect();
    envp.push(std::ptr::null());
    let cwd = CString::new(cwd.as_os_str().as_bytes())?;
    let (ready_r, ready_w) = pipe()?;
    let (go_r, go_w) = pipe()?;
    let null = File::options().write(true).open("/dev/null")?;
    let mut errors = tempfile::tempfile()?;
    #[cfg(target_os = "linux")]
    ensure!(
        unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) } == 0,
        "enable descendant reaping"
    );
    let pid = unsafe { libc::fork() };
    ensure!(pid >= 0, "fork: {}", std::io::Error::last_os_error());
    if pid == 0 {
        // SAFETY: after fork use only async-signal-safe syscalls and prebuilt
        // buffers; never allocate, unwind, or invoke Rust destructors here.
        unsafe {
            libc::close(ready_r.as_raw_fd());
            libc::close(go_w.as_raw_fd());
            if libc::setpgid(0, 0) != 0
                || libc::chdir(cwd.as_ptr()) != 0
                || libc::dup2(null.as_raw_fd(), 1) < 0
                || libc::dup2(errors.as_raw_fd(), 2) < 0
            {
                libc::_exit(126);
            }
            let ready = b'R';
            if libc::write(ready_w.as_raw_fd(), (&raw const ready).cast(), 1) != 1 {
                libc::_exit(126);
            }
            libc::close(ready_w.as_raw_fd());
            let mut go = 0_u8;
            if libc::read(go_r.as_raw_fd(), (&raw mut go).cast(), 1) != 1 || go != b'G' {
                libc::_exit(126);
            }
            libc::close(go_r.as_raw_fd());
            libc::execve(argv[0].as_ptr(), args.as_ptr(), envp.as_ptr());
            libc::_exit(127);
        }
    }
    let mut child = Child { pid, reaped: false };
    drop(ready_w);
    drop(go_r);
    ensure!(
        readable(ready_r.as_raw_fd(), Instant::now() + timeout)?,
        "launcher setup timed out"
    );
    let mut ready = 0_u8;
    ensure!(
        unsafe { libc::read(ready_r.as_raw_fd(), (&raw mut ready).cast(), 1) } == 1
            && ready == b'R',
        "launcher setup failed"
    );
    let event = exit_event(pid)?;
    let started = Instant::now();
    let go = b'G';
    ensure!(
        unsafe { libc::write(go_w.as_raw_fd(), (&raw const go).cast(), 1) } == 1,
        "release child"
    );
    ensure!(
        readable(event.as_raw_fd(), started + timeout)?,
        "command timed out"
    );
    // Status collection is not command execution. In particular, a delayed
    // reap must not inflate the measured interval after observing exit.
    let elapsed = started.elapsed().as_secs_f64() * 1000.0;
    let (waited, status) = reap(pid, 0)?;
    child.reaped = true;
    ensure!(waited == pid, "child exit status was unavailable");
    drain(pid, Duration::from_secs(30)).context("post-parent-exit drain")?;
    child.pid = 0;
    let code = if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else {
        -libc::WTERMSIG(status)
    };
    let size = errors.metadata()?.len();
    errors.seek(SeekFrom::Start(size.saturating_sub(4096)))?;
    let mut tail = Vec::new();
    errors.read_to_end(&mut tail)?;
    Ok((elapsed, code, String::from_utf8_lossy(&tail).into_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    std::thread_local! {
        pub(super) static REAP_DELAY: std::cell::Cell<Duration> =
            const { std::cell::Cell::new(Duration::ZERO) };
    }

    fn shell(script: &str, seconds: f64) -> Result<(f64, i32, String)> {
        run(
            &["/bin/sh".into(), "-c".into(), script.into()],
            Path::new("/"),
            &std::env::vars_os().collect(),
            Duration::from_secs_f64(seconds),
        )
    }

    #[test]
    fn captures_status_stderr_and_exec_failure() {
        let (ms, code, diagnostic) = shell("echo diagnostic >&2; exit 7", 5.0).unwrap();
        assert!(ms > 0.0);
        assert_eq!(code, 7);
        assert!(diagnostic.contains("diagnostic"));
        let (_, code, _) = run(
            &["/no-such-bald-bench-program".into()],
            Path::new("/"),
            &BTreeMap::new(),
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(code, 127);
    }

    #[test]
    fn reaping_is_outside_timing() {
        REAP_DELAY.with(|delay| delay.set(Duration::from_millis(200)));
        let start = Instant::now();
        let (ms, code, _) = shell("exit 0", 5.0).unwrap();
        assert_eq!(code, 0);
        assert!(start.elapsed().as_secs_f64() * 1000.0 - ms > 150.0);
    }

    #[test]
    fn descendants_drain_outside_timing() {
        let start = Instant::now();
        let (ms, code, _) = shell("sleep 0.2 & exit 0", 5.0).unwrap();
        assert_eq!(code, 0);
        assert!(start.elapsed().as_secs_f64() * 1000.0 - ms > 100.0);
    }

    #[test]
    fn timeout_kills_and_reaps_the_launched_group() {
        let directory = tempfile::tempdir().unwrap();
        let pid_file = directory.path().join("pid");
        let script = format!("echo $$ > {}; sleep 20", pid_file.display());
        let error = shell(&script, 0.1).unwrap_err();
        assert!(error.to_string().contains("timed out"));
        let pid: i32 = std::fs::read_to_string(pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert_eq!(unsafe { libc::kill(-pid, 0) }, -1);
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::ESRCH)
        );
    }
}
