//! Readahead for a link whose inputs are not in the page cache.
//!
//! Expansion opens and reads every input on a fixed pool of CPU workers, and
//! an uncached object costs its worker a synchronous disk read. With tens of
//! thousands of small inputs (Chrome: 45,000 files, 44,000 of them read
//! whole) the pool keeps too few reads in flight to use the drive: Chrome
//! release x86-64 spent 340 ms expanding cold against 113 ms warm. Asking the
//! kernel to read each file ahead, from threads that only issue the advice,
//! in command-line order with thin-archive members after their archive, cut
//! that cold link from 0.87 to 0.75 s on devbox and changed no warm link.
//!
//! A warm link pays for one probing thread. It reads each file's first byte
//! with `RWF_NOWAIT`, which fails rather than waits when the page is not
//! cached. Only a miss widens the readahead, and enough hits without one
//! stop it.

use std::path::PathBuf;

/// Smaller links keep enough reads in flight themselves: cold Firefox and
/// Clang links did not change measurably with readahead.
pub const MIN_INPUTS: usize = 1024;

/// Readahead in progress. Dropping it stops the threads after their current
/// file: once expansion has read the inputs, advice only costs syscalls.
pub struct Prefetch {
    #[cfg(target_os = "linux")]
    shared: Option<std::sync::Arc<linux::Shared>>,
}

impl Drop for Prefetch {
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        if let Some(shared) = &self.shared {
            shared.stop();
        }
    }
}

/// Start reading `paths` ahead if there are at least [`MIN_INPUTS`] of them.
pub fn start(paths: Vec<PathBuf>) -> Prefetch {
    #[cfg(target_os = "linux")]
    {
        Prefetch {
            shared: (!bald_execution::embedded() && paths.len() >= MIN_INPUTS)
                .then(|| linux::start(paths)),
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = paths;
        Prefetch {}
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::os::fd::AsRawFd;
    use std::os::unix::ffi::OsStrExt;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};

    /// Threads issuing advice once a miss shows the inputs are cold. Chrome
    /// release took 711-760 ms with 32 or 64 and 771-777 ms with 8.
    const WIDTH: usize = 32;
    /// Cached first pages, with no miss, after which the link is warm.
    const WARM_PROBES: usize = 64;

    pub(crate) struct Shared {
        paths: Vec<PathBuf>,
        next: AtomicUsize,
        probed: AtomicUsize,
        cold: AtomicBool,
        stop: AtomicBool,
    }

    impl Shared {
        pub(crate) fn stop(&self) {
            self.stop.store(true, Relaxed);
        }

        fn run(self: Arc<Self>) {
            while !self.stop.load(Relaxed) {
                let Some(path) = self.paths.get(self.next.fetch_add(1, Relaxed)) else {
                    break;
                };
                let Some(thin) = self.advise(path) else {
                    continue;
                };
                for member in thin_members(path, &thin) {
                    if self.stop.load(Relaxed) {
                        return;
                    }
                    self.advise(&member);
                }
            }
        }

        /// Read `path` ahead unless it is cached. Returns the archive's bytes
        /// when it is a thin archive, whose members are read ahead next.
        fn advise(self: &Arc<Self>, path: &Path) -> Option<Vec<u8>> {
            let file = std::fs::File::open(path).ok()?;
            let fd = file.as_raw_fd();
            // Probing reads the magic without waiting: reading it outright
            // would page in a cold file's start, and it would look cached.
            let mut magic = [0u8; 8];
            let iov = libc::iovec {
                iov_base: magic.as_mut_ptr().cast(),
                iov_len: magic.len(),
            };
            // SAFETY: one valid iovec over a live buffer, on an owned descriptor.
            let read = unsafe { libc::preadv2(fd, &iov, 1, 0, libc::RWF_NOWAIT) };
            if read >= 0 {
                if self.probed.fetch_add(1, Relaxed) + 1 >= WARM_PROBES && !self.cold.load(Relaxed)
                {
                    self.stop();
                }
                return (magic == *bald_ar::THIN_MAGIC)
                    .then(|| std::fs::read(path).ok())
                    .flatten();
            }
            // A filesystem without RWF_NOWAIT says nothing about the cache.
            if std::io::Error::last_os_error().raw_os_error() != Some(libc::EAGAIN) {
                return None;
            }
            // SAFETY: advice on an owned descriptor; it reads nothing back.
            unsafe { libc::posix_fadvise(fd, 0, 0, libc::POSIX_FADV_WILLNEED) };
            if !self.cold.swap(true, Relaxed) {
                for _ in 1..WIDTH {
                    let shared = self.clone();
                    std::thread::spawn(move || shared.run());
                }
            }
            // Only a name says a cold file may be an archive without waiting
            // for its bytes; an object's advice must not block the thread.
            if path.extension().is_some_and(|extension| extension == "a") {
                let data = std::fs::read(path).ok()?;
                return data.starts_with(bald_ar::THIN_MAGIC).then_some(data);
            }
            None
        }
    }

    pub(crate) fn start(paths: Vec<PathBuf>) -> Arc<Shared> {
        let shared = Arc::new(Shared {
            paths,
            next: AtomicUsize::new(0),
            probed: AtomicUsize::new(0),
            cold: AtomicBool::new(false),
            stop: AtomicBool::new(false),
        });
        let probe = shared.clone();
        std::thread::spawn(move || probe.run());
        shared
    }

    /// The member files thin archive `data`, read from `path`, names,
    /// relative to the archive's directory.
    pub(crate) fn thin_members(path: &Path, data: &[u8]) -> Vec<PathBuf> {
        let directory = path.parent().unwrap_or(Path::new("."));
        let mut members = Vec::new();
        let mut long_names: &[u8] = &[];
        let mut at = bald_ar::THIN_MAGIC.len();
        while let Ok(header) = bald_ar::Header::at(data, at) {
            let Some(size) = bald_ar::decimal_field(header.size_field()) else {
                break;
            };
            let name = header.name_field();
            let body = header.body_start();
            // Symbol tables and the long-name table are stored inline; members
            // are not.
            let inline = name.starts_with(b"/ ") || name.starts_with(b"/SYM64/");
            if name.starts_with(b"// ") {
                long_names = bald_ar::member_body(data, body, size).unwrap_or(&[]);
            }
            if inline || name.starts_with(b"// ") {
                let Some(next) = bald_ar::next_member(body, size) else {
                    break;
                };
                at = next;
                continue;
            }
            if let Some(member) = bald_ar::gnu_member_name(name, long_names) {
                members.push(directory.join(std::ffi::OsStr::from_bytes(member)));
            }
            let Some(next) = bald_ar::align2(body) else {
                break;
            };
            at = next;
        }
        members
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::linux::thin_members;

    fn header(name: &[u8], size: usize) -> Vec<u8> {
        let mut header = format!("{:<16}{:<32}{:<10}`\n", "", "", size).into_bytes();
        header[..name.len()].copy_from_slice(name);
        header
    }

    #[test]
    fn thin_archives_name_their_members_relative_to_their_directory() {
        let dir = tempfile::tempdir().unwrap();
        let long = b"objects/a_long_member_name.o/\n";
        let mut thin = b"!<thin>\n".to_vec();
        thin.extend(header(b"/", 4));
        thin.extend(b"\0\0\0\0");
        thin.extend(header(b"//", long.len()));
        thin.extend(long);
        thin.extend(header(b"/0", 1234));
        thin.extend(header(b"short.o/", 99));
        assert_eq!(
            thin_members(&dir.path().join("lib.a"), &thin),
            [
                dir.path().join("objects/a_long_member_name.o"),
                dir.path().join("short.o")
            ]
        );
    }

    #[test]
    fn readahead_of_cached_inputs_stops_by_itself() {
        let dir = tempfile::tempdir().unwrap();
        let paths: Vec<_> = (0..super::MIN_INPUTS)
            .map(|i| {
                let path = dir.path().join(format!("{i}.o"));
                std::fs::write(&path, b"cached").unwrap();
                path
            })
            .collect();
        drop(super::start(paths));
    }
}
