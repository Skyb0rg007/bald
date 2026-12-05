//! Protect a published executable while a background task copies its bytes.
//! A hard link is harmless. A conflicting writer must be released promptly,
//! even if the copy is blocked in the filesystem.
#![cfg(target_os = "linux")]

use linux_raw_sys::general::{
    BTRFS_SUPER_MAGIC, EXT4_SUPER_MAGIC, F_OWNER_TID, F_SETOWN_EX, TMPFS_MAGIC, XFS_SUPER_MAGIC, f_owner_ex,
};
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::os::unix::net::UnixStream;
use std::sync::mpsc;
use std::thread::{self, JoinHandle};

pub struct ReadLease {
    stop: UnixStream,
    watcher: JoinHandle<bool>,
}

/// Only local filesystems where opens through other names share VFS lease
/// state. In particular an overlay lease cannot exclude an underlying writer.
fn local_file(file: &File) -> bool {
    const ZFS_SUPER_MAGIC: u32 = 0x2fc1_2fc1;
    const LOCAL: [u32; 5] = [TMPFS_MAGIC, EXT4_SUPER_MAGIC, XFS_SUPER_MAGIC, BTRFS_SUPER_MAGIC, ZFS_SUPER_MAGIC];
    let mut fs = std::mem::MaybeUninit::uninit();
    // SAFETY: fstatfs initializes fs on success.
    unsafe {
        libc::fstatfs(file.as_raw_fd(), fs.as_mut_ptr()) == 0 && LOCAL.contains(&(fs.assume_init().f_type as u32))
    }
}

impl ReadLease {
    pub fn acquire(source: &File) -> io::Result<Self> {
        if !local_file(source) {
            return Err(io::ErrorKind::Unsupported.into());
        }
        // The watcher alone owns this open file description. Closing it
        // releases the lease even if a writer interrupted an ongoing copy.
        let guard = File::open(format!("/proc/self/fd/{}", source.as_raw_fd()))?;
        let (stop, wake) = UnixStream::pair()?;
        let (ready, started) = mpsc::sync_channel(1);
        let watcher = thread::Builder::new().name("bald-output-lease".into()).spawn(move || {
            let signals = match subscribe(&guard) {
                Ok(signals) => signals,
                Err(error) => {
                    let _ = ready.send(Err(error));
                    return false;
                }
            };
            if ready.send(Ok(())).is_err() {
                return false;
            }
            let mut events =
                [wake.as_raw_fd(), signals.as_raw_fd()].map(|fd| libc::pollfd { fd, events: libc::POLLIN, revents: 0 });
            loop {
                // SAFETY: poll receives both initialized entries; the fds are live.
                if unsafe { libc::poll(events.as_mut_ptr(), 2, -1) } >= 0 {
                    // F_GETLEASE also catches a pending or timed-out break
                    // when completion and the writer wake us together.
                    return events[0].revents & (libc::POLLIN | libc::POLLHUP) != 0
                        && events[1].revents == 0
                        // SAFETY: guard owns the leased file description.
                        && unsafe { libc::fcntl(guard.as_raw_fd(), libc::F_GETLEASE) } == libc::F_RDLCK;
                }
                if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                    return false;
                }
            }
        })?;
        started.recv().map_err(io::Error::other)??;
        Ok(Self { stop, watcher })
    }

    /// Call only after the independent destination is complete. Dropping
    /// an unfinished lease also wakes the watcher and releases the writer.
    pub fn finish(self) -> bool {
        let _ = self.stop.shutdown(std::net::Shutdown::Both);
        drop(self.stop);
        self.watcher.join().unwrap_or(false)
    }
}

fn subscribe(file: &File) -> io::Result<OwnedFd> {
    // SAFETY: mask is initialized before use. Only this dedicated thread's
    // mask changes. Its directed SIGIO stays blocked until the thread exits.
    unsafe {
        let mut mask = std::mem::zeroed();
        libc::sigemptyset(&mut mask);
        libc::sigaddset(&mut mask, libc::SIGIO);
        let err = libc::pthread_sigmask(libc::SIG_BLOCK, &mask, std::ptr::null_mut());
        if err != 0 {
            return Err(io::Error::from_raw_os_error(err));
        }
        let signal_fd = libc::signalfd(-1, &mask, libc::SFD_CLOEXEC);
        if signal_fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let signals = OwnedFd::from_raw_fd(signal_fd);
        let owner = f_owner_ex { type_: F_OWNER_TID as i32, pid: libc::syscall(libc::SYS_gettid) as libc::pid_t };
        let fd = file.as_raw_fd();
        if libc::fcntl(fd, F_SETOWN_EX as i32, &owner) < 0 || libc::fcntl(fd, libc::F_SETLEASE, libc::F_RDLCK) < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(signals)
    }
}
