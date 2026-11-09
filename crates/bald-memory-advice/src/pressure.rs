//! Stop asking for huge pages once free huge memory runs out during a link.
//!
//! The advice budget is priced from one `/proc/buddyinfo` snapshot before
//! the link starts. Other processes (a parallel build's compilers, or other
//! links that priced the same free blocks) and the link's own page cache
//! use those blocks too. Once none is left, every fault in an advised
//! range compacts memory synchronously: beside a test suite, Chrome
//! release's 110 ms write phase took 750 ms, with 5.3 CPU-seconds in
//! `__alloc_pages_direct_compact` for 120 MB of late allocations.
//!
//! A large link therefore samples the free blocks again as it allocates, at
//! most every few milliseconds, and gives the advice up for everything it
//! has not touched yet when they fall below [`LOW_WATER`].
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

static WATCHING: AtomicBool = AtomicBool::new(false);
static LAST_SAMPLE_MS: AtomicU64 = AtomicU64::new(0);
static REVOKE: std::sync::OnceLock<fn()> = std::sync::OnceLock::new();

/// Milliseconds between samples. Reading the file takes tens of
/// microseconds, on whichever thread allocates next.
const INTERVAL_MS: u64 = 8;
/// Free huge-page memory below which advice stops. Forty workers fault a few
/// GiB of anonymous memory a second, so this is several samples' worth.
const LOW_WATER: usize = 128 << 20;
/// The mark for this link; see [`watch`].
static LOW: AtomicUsize = AtomicUsize::new(LOW_WATER);

/// Start sampling: for links large enough to have priced their advice from
/// `free_huge_bytes`. A link that starts with little free keeps the half of
/// it that its budget allows: the mark is then a quarter of what was free.
pub(super) fn watch(free_huge_bytes: usize) {
    LOW.store(LOW_WATER.min(free_huge_bytes / 4), Ordering::Relaxed);
    WATCHING.store(true, Ordering::Relaxed);
}

/// Register how the global allocator withdraws advice from the part of its
/// reservation it has not handed out. The callback must not allocate.
pub fn on_exhausted(revoke: fn()) {
    let _ = REVOKE.set(revoke);
}

/// Sample free huge memory if a watching link has not done so recently.
/// Called where huge-page-backed memory is claimed; it never allocates, so
/// the global allocator may call it.
#[inline]
pub fn poll() {
    if !WATCHING.load(Ordering::Relaxed) {
        return;
    }
    let now = coarse_milliseconds();
    let last = LAST_SAMPLE_MS.load(Ordering::Relaxed);
    if now.wrapping_sub(last) >= INTERVAL_MS
        && LAST_SAMPLE_MS.compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed).is_ok()
    {
        sample();
    }
}

fn coarse_milliseconds() -> u64 {
    let mut time = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: the kernel fills the valid timespec it is given.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC_COARSE, &mut time) };
    (time.tv_sec as u64).wrapping_mul(1000).wrapping_add(time.tv_nsec as u64 / 1_000_000)
}

#[cold]
#[inline(never)]
fn sample() {
    // No allocation: the caller may be the allocator.
    let mut buffer = [0u8; 16 << 10];
    let mut len = 0;
    // SAFETY: a NUL-terminated path, and reads bounded by the buffer.
    unsafe {
        let fd = libc::open(c"/proc/buddyinfo".as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC);
        if fd < 0 {
            WATCHING.store(false, Ordering::Relaxed);
            return;
        }
        while len < buffer.len() {
            let read = libc::read(fd, buffer[len..].as_mut_ptr().cast(), buffer.len() - len);
            if read <= 0 {
                break;
            }
            len += read as usize;
        }
        libc::close(fd);
    }
    // SAFETY: sysconf takes no pointers.
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    let Ok(text) = std::str::from_utf8(&buffer[..len]) else {
        return;
    };
    // A truncated last line only undercounts, which stops advice early.
    if page > 0 && below_low_water(super::free_huge_bytes(text, page as usize)) {
        exhausted();
    }
}

fn below_low_water(free_huge_bytes: usize) -> bool {
    free_huge_bytes < LOW.load(Ordering::Relaxed)
}

/// Grant no further advice, and withdraw what covers untouched memory.
fn exhausted() {
    WATCHING.store(false, Ordering::Relaxed);
    super::withdraw_budgets();
    if let Some(revoke) = REVOKE.get() {
        revoke();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn advice_stops_below_the_low_water_mark_and_stays_stopped() {
        // A link that starts with 64 MiB free may still use half of it.
        watch(64 << 20);
        assert!(!below_low_water(32 << 20));
        assert!(below_low_water((16 << 20) - 1));
        watch(8 << 30);
        assert!(below_low_water(LOW_WATER - 1));
        assert!(!below_low_water(LOW_WATER));
        static REVOKED: AtomicBool = AtomicBool::new(false);
        on_exhausted(|| REVOKED.store(true, Ordering::Relaxed));
        exhausted();
        assert!(REVOKED.load(Ordering::Relaxed));
        assert!(!WATCHING.load(Ordering::Relaxed));
        assert_eq!(super::super::granted_after_withdrawal(), 0);
        // An unwatched link never samples.
        LAST_SAMPLE_MS.store(0, Ordering::Relaxed);
        poll();
        assert_eq!(LAST_SAMPLE_MS.load(Ordering::Relaxed), 0);
    }
}
