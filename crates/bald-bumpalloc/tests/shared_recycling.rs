//! Large blocks freed on one worker serve other workers' smaller requests
//! and carve chunks. A separate process, so no concurrent test takes them.
#![cfg(target_os = "linux")]

use bald_bumpalloc::{Bump, prefer_huge_pages};
use std::alloc::{GlobalAlloc, Layout};

const MIB: usize = 1 << 20;

fn on_worker<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> T {
    std::thread::spawn(work).join().unwrap()
}

fn alloc_filled(size: usize, byte: u8) -> usize {
    let ptr = unsafe { Bump.alloc(Layout::from_size_align(size, 16).unwrap()) };
    assert!(!ptr.is_null());
    unsafe { std::ptr::write_bytes(ptr, byte, size) };
    ptr as usize
}

fn filled(address: usize, size: usize, byte: u8) -> bool {
    unsafe { std::slice::from_raw_parts(address as *const u8, size) }.iter().all(|&b| b == byte)
}

#[test]
fn freed_large_blocks_split_across_workers() {
    prefer_huge_pages();
    let freed = on_worker(|| alloc_filled(16 * MIB, 1));
    let within = |address: usize, size: usize| freed <= address && address + size <= freed + 16 * MIB;
    on_worker(move || unsafe { Bump.dealloc(freed as *mut u8, Layout::from_size_align(16 * MIB, 16).unwrap()) });

    // Two workers' smaller blocks come out of the freed one, disjoint.
    let four = on_worker(|| alloc_filled(4 * MIB - 5, 2));
    let eight = on_worker(|| alloc_filled(8 * MIB, 3));
    assert!(within(four, 4 * MIB) && within(eight, 8 * MIB));
    assert!(four + 4 * MIB <= eight || eight + 8 * MIB <= four);

    // A fresh worker's first carve chunk comes from the remaining 4 MiB, and
    // its small allocations stay inside that chunk.
    let small = on_worker(|| (0..64).map(|i| (alloc_filled(1000 + i, 4), 1000 + i)).collect::<Vec<_>>());
    for &(address, size) in &small {
        assert!(within(address, size));
        assert!(address + size <= four || four + 4 * MIB <= address);
        assert!(address + size <= eight || eight + 8 * MIB <= address);
        assert!(filled(address, size, 4));
    }
    assert!(filled(four, 4 * MIB - 5, 2) && filled(eight, 8 * MIB, 3));

    // Recycled blocks still honour zeroing.
    unsafe { Bump.dealloc(four as *mut u8, Layout::from_size_align(4 * MIB - 5, 16).unwrap()) };
    let zeroed = on_worker(|| unsafe { Bump.alloc_zeroed(Layout::from_size_align(3 * MIB, 16).unwrap()) as usize });
    assert_eq!(zeroed, four);
    assert!(filled(zeroed, 3 * MIB, 0));
}
