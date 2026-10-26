//! Allocation and CPU-work diagnostic for real file-sensitive linker scripts.
use std::alloc::{GlobalAlloc, Layout, System};
use std::hint::black_box;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

struct Counted;
static ALLOCATIONS: AtomicUsize = AtomicUsize::new(0);
// SAFETY: allocation contracts and layouts are passed unchanged to System.
unsafe impl GlobalAlloc for Counted {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        unsafe { System.dealloc(pointer, layout) }
    }
    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        unsafe { System.realloc(pointer, layout, size) }
    }
}
#[global_allocator]
static GLOBAL: Counted = Counted;

fn main() {
    let repeats: usize = std::env::var("BALD_PARSER_BENCH_REPEATS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(100);
    let mut source = b"SECTIONS { .text : { ".to_vec();
    for index in 0..1000 {
        source.extend_from_slice(format!("obj{index:04}.o(.text) ").as_bytes());
    }
    source.extend_from_slice(b" } }");
    for lld in [false, true] {
        for raw in [false, true] {
            let mut source = source.clone();
            if raw {
                source.splice(20..20, b"\"raw-\xff.o\"(.text) ".iter().copied());
            }
            let before = ALLOCATIONS.load(Ordering::Relaxed);
            let parsed =
                bald_script_parse::parse_linking_bytes_for(black_box(&source), None, false, lld)
                    .unwrap();
            let allocations = ALLOCATIONS.load(Ordering::Relaxed) - before;
            black_box(&parsed);
            let start = Instant::now();
            for _ in 0..repeats {
                black_box(
                    bald_script_parse::parse_linking_bytes_for(
                        black_box(&source),
                        None,
                        false,
                        lld,
                    )
                    .unwrap(),
                );
            }
            println!(
                "lld={lld} raw={raw} specifications={} allocations={allocations} repeats={repeats} nanoseconds={}",
                1000 + usize::from(raw),
                start.elapsed().as_nanos()
            );
        }
    }
}
