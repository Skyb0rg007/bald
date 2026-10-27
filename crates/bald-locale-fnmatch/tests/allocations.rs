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
fn short_locale_matches_reuse_the_locale_and_stack_buffers() {
    let _scope = bald_execution::Scope::enter(None).unwrap();
    let expected = bald_locale_fnmatch::matches_symbols(b"f?", "fé".as_bytes()).unwrap();
    ENABLED.with(|enabled| enabled.set(true));
    for _ in 0..1024 {
        assert_eq!(
            bald_locale_fnmatch::matches_symbols(b"f?", "fé".as_bytes()).unwrap(),
            expected
        );
    }
    ENABLED.with(|enabled| enabled.set(false));
    assert_eq!(ALLOCATIONS.with(Cell::get), 0);
}
