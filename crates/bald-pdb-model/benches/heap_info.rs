//! Count complete info-stream allocation requests without timing instrumentation.
mod support;
use bald_pdb_model::{info_stream, injected::add};
use rustc_hash::FxHashMap;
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

fn main() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let (count, shape) = args[1].split_once('-').unwrap();
    if count == "virtual" {
        virtual_name(shape);
        return;
    }
    if count == "injected" {
        injected(shape.parse().unwrap());
        return;
    }
    let count: usize = count.parse().unwrap();
    let named: Vec<_> = (0..count)
        .map(|i| {
            let name = match shape {
                "empty" => String::new(),
                "long" => format!("{}name_{i:08x}", "directory/".repeat(25)),
                _ => format!("n{i:08x}"),
            };
            (name, (i + 7) as u32)
        })
        .collect();
    // Only the public writer is counted. Fixture construction, fingerprinting,
    // output printing and final destruction are outside the measurement.
    ACTIVE.store(true, Relaxed);
    let output = info_stream([0x5a; 16], &named).unwrap();
    ACTIVE.store(false, Relaxed);
    let fingerprint = output
        .iter()
        .fold(0u64, |h, &b| h.wrapping_mul(31).wrapping_add(u64::from(b)));
    println!(
        "{{\"case\":\"{}\",\"allocations\":{},\"reallocations\":{},\"requested\":{},\"size\":{},\"capacity\":{},\"fingerprint\":{fingerprint}}}",
        args[1],
        ALLOCATIONS.load(Relaxed),
        REALLOCATIONS.load(Relaxed),
        REQUESTED.load(Relaxed),
        output.len(),
        output.capacity()
    );
}

fn injected(count: usize) {
    let sources: Vec<_> = (0..count)
        .map(|i| (format!("view_{i}.natvis"), vec![i as u8; 32]))
        .collect();
    let names: FxHashMap<_, _> = sources
        .iter()
        .enumerate()
        .map(|(i, (name, _))| (name.as_str(), i as u32))
        .collect();
    let mut streams = vec![Vec::new(); 7];
    ACTIVE.store(true, Relaxed);
    let named = add(&sources, &names, &mut streams).unwrap();
    ACTIVE.store(false, Relaxed);
    let size: usize = streams.iter().map(Vec::len).sum();
    let capacity: usize = streams.iter().map(Vec::capacity).sum();
    let mut fingerprint = streams
        .iter()
        .flatten()
        .fold(0u64, |h, &b| h.wrapping_mul(31).wrapping_add(u64::from(b)));
    for (name, index) in named {
        for b in name.bytes().chain(index.to_le_bytes()) {
            fingerprint = fingerprint.wrapping_mul(31).wrapping_add(u64::from(b));
        }
    }
    println!(
        "{{\"case\":\"injected-{count}\",\"allocations\":{},\"reallocations\":{},\"requested\":{},\"size\":{size},\"capacity\":{capacity},\"fingerprint\":{fingerprint}}}",
        ALLOCATIONS.load(Relaxed),
        REALLOCATIONS.load(Relaxed),
        REQUESTED.load(Relaxed)
    );
}

fn virtual_name(case: &str) {
    let input = support::virtual_input(case);
    ACTIVE.store(true, Relaxed);
    let output = bald_pdb_model::injected::virtual_name(&input);
    ACTIVE.store(false, Relaxed);
    let fingerprint = output
        .bytes()
        .fold(0u64, |h, b| h.wrapping_mul(31).wrapping_add(u64::from(b)));
    println!(
        "{{\"case\":\"virtual-{case}\",\"allocations\":{},\"reallocations\":{},\"requested\":{},\"size\":{},\"capacity\":{},\"fingerprint\":{fingerprint}}}",
        ALLOCATIONS.load(Relaxed),
        REALLOCATIONS.load(Relaxed),
        REQUESTED.load(Relaxed),
        output.len(),
        output.capacity()
    );
}
