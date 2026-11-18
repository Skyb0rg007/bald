#![cfg(unix)]
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
thread_local! {
    static ENABLED: Cell<bool> = const { Cell::new(false) };
    static ALLOCATIONS: Cell<usize> = const { Cell::new(0) };
}
struct Allocator;
unsafe impl GlobalAlloc for Allocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if ENABLED.try_with(Cell::get).unwrap_or(false) {
            ALLOCATIONS.with(|count| count.set(count.get() + 1));
        }
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        unsafe {
            System.dealloc(pointer, layout);
        }
    }
}
#[global_allocator]
static ALLOCATOR: Allocator = Allocator;
#[test]
fn short_matches_reuse_the_locale_and_stack_buffers() {
    // The first match creates the process's C locale.
    assert!(bald_locale_fnmatch::matches(b"f[!a]", b"fb", 0).unwrap());
    ENABLED.with(|enabled| enabled.set(true));
    for _ in 0..1024 {
        assert!(bald_locale_fnmatch::matches(b"f[!a]", b"fb", 0).unwrap());
    }
    ENABLED.with(|enabled| enabled.set(false));
    assert_eq!(ALLOCATIONS.with(Cell::get), 0);
}
