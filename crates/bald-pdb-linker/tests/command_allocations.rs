mod reference;
use bald_pdb_linker::command_line;
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};

struct Counter;
static ACTIVE: AtomicBool = AtomicBool::new(false);
static ALLOCATIONS: AtomicUsize = AtomicUsize::new(0);
static REALLOCATIONS: AtomicUsize = AtomicUsize::new(0);
static REQUESTED: AtomicUsize = AtomicUsize::new(0);

// SAFETY: every operation delegates to System with unchanged arguments and
// pointers. Accounting touches only atomics and does not allocate.
unsafe impl GlobalAlloc for Counter {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if ACTIVE.load(Relaxed) {
            ALLOCATIONS.fetch_add(1, Relaxed);
            REQUESTED.fetch_add(layout.size(), Relaxed);
        }
        // SAFETY: the caller supplies a valid allocation layout.
        unsafe { System.alloc(layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        if ACTIVE.load(Relaxed) {
            ALLOCATIONS.fetch_add(1, Relaxed);
            REQUESTED.fetch_add(layout.size(), Relaxed);
        }
        // SAFETY: the caller supplies a valid allocation layout.
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: the live pointer and layout came from this allocator.
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        if ACTIVE.load(Relaxed) {
            REALLOCATIONS.fetch_add(1, Relaxed);
            REQUESTED.fetch_add(size, Relaxed);
        }
        // SAFETY: the caller supplies a live allocation and valid new size.
        unsafe { System.realloc(ptr, layout, size) }
    }
}
#[global_allocator]
static ALLOCATOR: Counter = Counter;

fn counted<T>(make: impl FnOnce() -> T) -> (T, usize, usize, usize) {
    ALLOCATIONS.store(0, Relaxed);
    REALLOCATIONS.store(0, Relaxed);
    REQUESTED.store(0, Relaxed);
    ACTIVE.store(true, Relaxed);
    let value = make();
    ACTIVE.store(false, Relaxed);
    (
        value,
        ALLOCATIONS.load(Relaxed),
        REALLOCATIONS.load(Relaxed),
        REQUESTED.load(Relaxed),
    )
}
fn main() {
    for count in [0, 1, 16, 1024] {
        for shape in [
            "plain", "space", "quote", "dense", "long", "unicode", "empty",
        ] {
            let inputs: Vec<_> = (0..count)
                .map(|i| match shape {
                    "plain" => format!("directory/object_{i:08}.obj"),
                    "space" => format!("directory with spaces/object {i:08}.obj"),
                    "quote" => format!("/define:NAME_{i}=\"a value\""),
                    "dense" => "\"".repeat(64),
                    "long" => format!("{}/object_{i}.obj", "directory/".repeat(100)),
                    "unicode" => format!("目录/对象_{i:08}.obj"),
                    "empty" => String::new(),
                    _ => unreachable!(),
                })
                .collect();
            let (before, ba, br, bb) = counted(|| reference::command_line(&inputs));
            let (after, aa, ar, ab) = counted(|| command_line(&inputs));
            assert_eq!(before, after);
            assert!(aa <= ba && ar <= br && ab <= bb, "{shape}-{count}");
            println!(
                "{{\"case\":\"{shape}-{count}\",\"before\":{{\"alloc\":{ba},\"realloc\":{br},\"requested\":{bb},\"capacity\":{}}},\"after\":{{\"alloc\":{aa},\"realloc\":{ar},\"requested\":{ab},\"capacity\":{}}}}}",
                before.capacity(),
                after.capacity()
            );
        }
    }
}
