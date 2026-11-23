//! A stock of populated arena blocks, built by helper threads on otherwise
//! idle hardware threads while the link opens its inputs.
//!
//! On a host without free huge pages every arena block faults in 4 KiB pages,
//! and concurrent anonymous faults cost about 3 us each (zone lock, entry and
//! return). A pool that leaves SMT siblings idle can take those faults off the
//! workers. Helpers touch each page rather than use MADV_POPULATE_WRITE: page
//! faults take only the per-VMA lock, while populate holds mmap_lock for the
//! whole block and stalls every input mmap.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Once, PoisonError};

/// Every stocked block has this size; arena blocks grow to the same size.
pub const SIZE: usize = 32 << 20;
#[cfg(unix)]
const HUGE: usize = 2 << 20;

static READY: Mutex<Vec<usize>> = Mutex::new(Vec::new());
static ACTIVE: AtomicBool = AtomicBool::new(false);
static START: Once = Once::new();

#[cfg(not(unix))]
fn populated_block() -> Option<usize> {
    None
}

#[cfg(unix)]
fn populated_block() -> Option<usize> {
    // SAFETY: a new anonymous mapping aliases no existing memory.
    let raw = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            SIZE + HUGE,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if raw == libc::MAP_FAILED {
        return None;
    }
    let raw = raw as usize;
    let addr = raw.next_multiple_of(HUGE);
    // SAFETY: the trims and the touched pages lie inside the fresh mapping.
    unsafe {
        if addr > raw {
            libc::munmap(raw as *mut libc::c_void, addr - raw);
        }
        let tail = raw + HUGE - addr;
        if tail > 0 {
            libc::munmap((addr + SIZE) as *mut libc::c_void, tail);
        }
        bald_memory_advice::arena(addr as *mut libc::c_void, SIZE);
        for offset in (0..SIZE).step_by(4096) {
            std::ptr::write_volatile((addr + offset) as *mut u8, 0);
        }
    }
    Some(addr)
}

/// Start `threads` helpers that together populate up to `blocks` blocks.
/// Only the first call in a process has an effect; stocked blocks that no
/// link takes stay mapped until the process exits.
pub fn stock(threads: usize, blocks: usize) {
    if threads == 0 || blocks == 0 {
        return;
    }
    START.call_once(|| {
        ACTIVE.store(true, Ordering::Release);
        let remaining = Arc::new(AtomicUsize::new(blocks));
        for _ in 0..threads {
            let remaining = remaining.clone();
            let _ = std::thread::Builder::new().name("bald-arena-stock".into()).spawn(move || {
                while remaining.try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1)).is_ok() {
                    let Some(addr) = populated_block() else { return };
                    READY.lock().unwrap_or_else(PoisonError::into_inner).push(addr);
                }
            });
        }
    });
}

/// Take a stocked block, if one is ready.
#[inline]
pub fn take() -> Option<usize> {
    if !ACTIVE.load(Ordering::Acquire) {
        return None;
    }
    READY.lock().unwrap_or_else(PoisonError::into_inner).pop()
}
