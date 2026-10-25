#[allow(dead_code)]
mod reference;
use bald_coff::CoffObject;
use bald_coff_types::IMAGE_COMDAT_SELECT_ANY;
use bald_pe_comdat::Comdat;
use bald_pe_incr_model::keys::section_keys;
use bald_pe_write_types::InputSectionId;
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
    // Standalone harness: fixture setup, comparison, printing and destruction
    // are outside counting, and no test-runner threads affect the counters.
    for count in [0, 1, 16, 4096] {
        let mut data = vec![0; 20 + count * 40];
        data[..2].copy_from_slice(&0x8664u16.to_le_bytes());
        data[2..4].copy_from_slice(&(count as u16).to_le_bytes());
        for i in 0..count {
            data[20 + i * 40..26 + i * 40].copy_from_slice(b".rdata");
        }
        let object = CoffObject::parse("keys.obj", &data).unwrap();
        for shape in [
            "plain", "leaders", "star", "chain", "forward", "self", "cycle",
        ] {
            let roles: Vec<_> = (0..count)
                .map(|i| {
                    let leader = Some(Comdat::Leader {
                        key: b"entry",
                        selection: IMAGE_COMDAT_SELECT_ANY,
                    });
                    match shape {
                        "plain" => None,
                        "leaders" => leader,
                        "star" if i != 0 => Some(Comdat::Associative {
                            parent: InputSectionId::from_usize_unchecked(0),
                        }),
                        "chain" if i != 0 => Some(Comdat::Associative {
                            parent: InputSectionId::from_usize_unchecked(i - 1),
                        }),
                        "forward" if i + 1 < count => Some(Comdat::Associative {
                            parent: InputSectionId::from_usize_unchecked(i + 1),
                        }),
                        "self" => Some(Comdat::Associative {
                            parent: InputSectionId::from_usize_unchecked(i),
                        }),
                        "cycle" => Some(Comdat::Associative {
                            parent: InputSectionId::from_usize_unchecked((i + 1) % count),
                        }),
                        _ => leader,
                    }
                })
                .collect();
            let (expected, ba, br, bb) = counted(|| reference::section_keys(&object, &roles));
            let (actual, aa, ar, ab) = counted(|| section_keys(&object, &roles));
            assert_eq!(actual, expected, "{shape}-{count}");
            assert_eq!(actual.capacity(), expected.capacity());
            assert!(
                actual
                    .iter()
                    .zip(&expected)
                    .all(|(a, b)| a.capacity() == b.capacity()),
                "{shape}-{count}"
            );
            assert!(
                aa <= ba && ar <= br && ab <= bb,
                "{shape}-{count}: ({ba},{br},{bb}) -> ({aa},{ar},{ab})"
            );
            if count >= 16 && shape != "leaders" {
                assert!(aa < ba, "{shape}-{count}");
            }
            println!(
                "{{\"case\":\"{shape}-{count}\",\"before_alloc\":{ba},\"after_alloc\":{aa},\"before_realloc\":{br},\"after_realloc\":{ar},\"before_requested\":{bb},\"after_requested\":{ab}}}"
            );
        }
    }
}
