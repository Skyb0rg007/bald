//! Complete cold solve and snapshot recording; count requested allocation bytes.
//! Fixture/session setup, fingerprinting and destruction are untimed/untracked.
use bald_incremental_graph::{append_identities, solve};
use bald_input_cache_state::{CacheHandles, open_for_output};
use bald_input_storage::LinkStorage;
use bald_relink_reuse::{Key, Session};
use std::{
    alloc::{GlobalAlloc, Layout, System},
    hint::black_box,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed},
    time::Instant,
};

struct Tracking;
static ENABLED: AtomicBool = AtomicBool::new(false);
static BYTES: AtomicUsize = AtomicUsize::new(0);
static REQUESTS: AtomicUsize = AtomicUsize::new(0);
fn account(size: usize) {
    if ENABLED.load(Relaxed) {
        BYTES.fetch_add(size, Relaxed);
        REQUESTS.fetch_add(1, Relaxed);
    }
}
// SAFETY: every operation delegates the unchanged allocation contract to System.
unsafe impl GlobalAlloc for Tracking {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        account(layout.size());
        unsafe { System.alloc(layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        account(layout.size());
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        unsafe { System.dealloc(pointer, layout) }
    }
    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        account(size);
        unsafe { System.realloc(pointer, layout, size) }
    }
}
#[global_allocator]
static GLOBAL: Tracking = Tracking;

fn main() {
    let args: Vec<_> = std::env::args().filter(|a| a != "--bench").collect();
    let fields: Vec<_> = args[1].split('-').collect();
    let count: usize = fields[0].parse().unwrap();
    let width: usize = fields[1].parse().unwrap();
    let iterations: usize = args[2].parse().unwrap();
    let mut ids = Vec::new();
    append_identities(&mut ids, b"persistence-bench", count);
    let edges: Vec<Vec<usize>> = (0..count).map(|i| (1..=width).map(|j| (i + j) % count).collect()).collect();
    let roots: Vec<_> = (0..count).map(|i| i.is_multiple_of(64)).collect();
    let directory = tempfile::tempdir().unwrap();
    let storage = LinkStorage::new();
    let cache = open_for_output(
        &storage,
        &bald_env::CacheMode::Path(directory.path().join("cache")),
        &directory.path().join("output"),
        1,
        1,
        1,
        true,
    )
    .unwrap();
    let read = CacheHandles::new(Some(&cache)).recorder().read();
    let mut key = Key::default();
    key.bytes(b"incremental-graph");
    key.bytes(b"persistence");
    let key = key.finish();
    let mut elapsed = 0;
    let mut identity = None;
    let mut allocations = None;
    for _ in 0..iterations {
        let session = Session::open_proven(read, bald_relink_reuse::ReuseStore::Scratch("persistence-bench")).unwrap();
        BYTES.store(0, Relaxed);
        REQUESTS.store(0, Relaxed);
        ENABLED.store(true, Relaxed);
        let start = Instant::now();
        let result = solve(
            Some(black_box(&session)),
            bald_relink_reuse::PlanPhase::PeGcNodes,
            black_box(&ids),
            black_box(&edges),
            black_box(&roots),
        );
        elapsed += start.elapsed().as_nanos();
        ENABLED.store(false, Relaxed);
        assert_eq!(result.reused, 0);
        let stats = (BYTES.load(Relaxed), REQUESTS.load(Relaxed));
        assert!(allocations.is_none_or(|old| old == stats));
        allocations = Some(stats);
        let snapshot = session.recorded(key).unwrap();
        let fingerprint = snapshot
            .iter()
            .chain(result.live.iter().map(|v| if *v { &1u8 } else { &0u8 }))
            .fold(0u64, |h, &b| h.wrapping_mul(31).wrapping_add(b.into()));
        let row = (snapshot.len(), fingerprint);
        assert!(identity.is_none_or(|old| old == row));
        identity = Some(row);
        black_box(result);
    }
    let (snapshot_bytes, fingerprint) = identity.unwrap();
    let (allocated_bytes, requests) = allocations.unwrap();
    println!(
        "{{\"ns\":{elapsed},\"allocated_bytes\":{allocated_bytes},\"requests\":{requests},\"snapshot_bytes\":{snapshot_bytes},\"fingerprint\":{fingerprint}}}"
    );
}
