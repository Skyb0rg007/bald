//! Prestart a plugin host before threads; late discoveries use a fresh exec.
#![cfg(unix)]
use anyhow::{Context, Result};
use std::{
    fs::File,
    io,
    os::{
        fd::OwnedFd,
        unix::{net::UnixStream, process::ExitStatusExt},
    },
    process::{Child, Command, ExitStatus, Stdio},
    sync::Mutex,
};

static EARLY: Mutex<Option<(Process, File)>> = Mutex::new(None);
enum Kind {
    Fork(libc::pid_t),
    Exec(Child),
}
pub struct Process(Option<Kind>);
impl Process {
    pub fn kill(&mut self) -> io::Result<()> {
        match self.0.as_mut().ok_or_else(|| io::Error::other("LTO worker was already reaped"))? {
            Kind::Exec(child) => child.kill(),
            Kind::Fork(pid) => {
                // SAFETY: this is our unreaped child, so its PID cannot be reused.
                if unsafe { libc::kill(*pid, libc::SIGKILL) } == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
            }
        }
    }
    pub fn wait(&mut self) -> io::Result<ExitStatus> {
        let result = match self.0.as_mut().ok_or_else(|| io::Error::other("LTO worker was already reaped"))? {
            Kind::Exec(child) => child.wait(),
            Kind::Fork(pid) => loop {
                let mut status = 0;
                // SAFETY: status is writable; pid is this owned, unreaped child.
                if unsafe { libc::waitpid(*pid, &mut status, 0) } >= 0 {
                    break Ok(ExitStatus::from_raw(status));
                }
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::Interrupted {
                    break Err(error);
                }
            },
        };
        if result.is_ok() || result.as_ref().is_err_and(|error| error.raw_os_error() == Some(libc::ECHILD)) {
            self.0 = None;
        }
        result
    }
}
impl Drop for Process {
    fn drop(&mut self) {
        if self.0.is_some() {
            let _ = self.kill();
            let _ = self.wait();
        }
    }
}
fn channel() -> io::Result<(File, File)> {
    let (parent, worker) = UnixStream::pair()?;
    Ok((File::from(OwnedFd::from(parent)), File::from(OwnedFd::from(worker))))
}

/// Own an unused prestarted worker until link setup either consumes or cancels it.
pub struct Prepared;
impl Drop for Prepared {
    fn drop(&mut self) {
        if let Some((mut child, io)) = EARLY.lock().unwrap().take() {
            let _ = child.kill();
            drop(io);
            let _ = child.wait();
        }
    }
}

/// Prepare at the CLI's existing pre-thread fork boundary. Failure falls back
/// to exec when a plugin is actually needed; non-LTO links create no worker.
///
/// # Safety
/// The caller must own a one-shot process with no other threads or loaded
/// plugins. It must retain the guard until that link completes, and call this
/// at most once. Inherited atfork/exit handlers must be safe in that process.
pub unsafe fn prepare(worker: fn(File) -> Result<()>) -> Option<Prepared> {
    let (parent, child) = channel().ok()?;
    // A build tool may have ignored SIGCHLD. We must own reaping this worker.
    // SAFETY: this one-shot process has no concurrent signal configuration.
    if unsafe { libc::signal(libc::SIGCHLD, libc::SIG_DFL) } == libc::SIG_ERR {
        return None;
    }
    // SAFETY: the caller guarantees the same pre-thread boundary as the CLI's
    // early-exit fork; no plugin/worker locks can be inherited from other threads.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return None;
    }
    if pid == 0 {
        drop(parent);
        let code = match worker(child) {
            Ok(()) => 0,
            Err(error) => {
                eprintln!("bald: LTO session: {error:#}");
                1
            }
        };
        std::process::exit(code);
    }
    drop(child);
    *EARLY.lock().unwrap() = Some((Process(Some(Kind::Fork(pid))), parent));
    Some(Prepared)
}

pub fn spawn(argument: &str) -> Result<(Process, File)> {
    if let Some(early) = EARLY.lock().unwrap().take() {
        return Ok(early);
    }
    let (parent, worker) = channel()?;
    let child = Command::new(std::env::current_exe()?)
        .arg(argument)
        .env_remove("BALD_INTERNAL_VERIFY_OUTPUT")
        .stdin(Stdio::from(worker))
        .spawn()
        .context("starting isolated LTO session")?;
    Ok((Process(Some(Kind::Exec(child))), parent))
}
