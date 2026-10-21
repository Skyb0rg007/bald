//! Linux-only diagnostic probe, copied into both linkers by instrument.py.
use std::fmt::Write as _;
use std::sync::OnceLock;

struct Buffer {
    bytes: [u8; 512],
    len: usize,
}

impl std::fmt::Write for Buffer {
    fn write_str(&mut self, value: &str) -> std::fmt::Result {
        let end = self.len + value.len();
        if end > self.bytes.len() {
            return Err(std::fmt::Error);
        }
        self.bytes[self.len..end].copy_from_slice(value.as_bytes());
        self.len = end;
        Ok(())
    }
}

/// Wrap an existing expression without changing its result or error handling.
pub fn span<T>(begin: &str, end: &str, action: impl FnOnce() -> T) -> T {
    event(begin);
    let result = action();
    event(end);
    result
}

/// One stack-formatted write to an inherited memfd; no file I/O or heap allocation.
pub fn event(name: &str) {
    static FD: OnceLock<i32> = OnceLock::new();
    let fd = *FD.get_or_init(|| {
        std::env::var("LINK_TRACE_FD")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(-1)
    });
    if fd < 0 {
        return;
    }
    unsafe {
        let mut clock: libc::timespec = std::mem::zeroed();
        let mut usage: libc::rusage = std::mem::zeroed();
        assert_eq!(libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut clock), 0);
        assert_eq!(libc::getrusage(libc::RUSAGE_SELF, &mut usage), 0);
        let ns = clock.tv_sec as u64 * 1_000_000_000 + clock.tv_nsec as u64;
        let cpu = (usage.ru_utime.tv_sec + usage.ru_stime.tv_sec) as u64 * 1_000_000_000
            + (usage.ru_utime.tv_usec + usage.ru_stime.tv_usec) as u64 * 1_000;
        let mut buffer = Buffer { bytes: [0; 512], len: 0 };
        writeln!(&mut buffer, "{ns}\t{}\t{}\t{cpu}\t{}\t{}\t{name}",
            libc::getpid(), libc::syscall(libc::SYS_gettid),
            usage.ru_minflt, usage.ru_majflt).unwrap();
        assert_eq!(libc::write(fd, buffer.bytes.as_ptr().cast(), buffer.len), buffer.len as isize);
    }
}
