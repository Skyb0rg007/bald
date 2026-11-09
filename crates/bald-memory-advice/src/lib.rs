//! Bound optional huge-page advice to free high-order memory and headroom.

#[cfg(target_os = "linux")]
mod available;
pub mod pages;
#[cfg(target_os = "linux")]
pub mod pressure;
pub mod process_heap;
use std::sync::atomic::{AtomicUsize, Ordering};

static HEAP: AtomicUsize = AtomicUsize::new(usize::MAX);
static ARENA: AtomicUsize = AtomicUsize::new(usize::MAX);
/// Large one-off heap buffers: bounded by all observed free huge memory.
static LARGE: AtomicUsize = AtomicUsize::new(usize::MAX);
static SMALL_METADATA_BUDGET: AtomicUsize = AtomicUsize::new(0);
#[cfg(any(target_os = "linux", test))]
const HUGE: usize = 2 << 20;

/// Undo a `PR_SET_THP_DISABLE` inherited from a parent process: the flag
/// survives fork and exec and silently turns off transparent huge pages,
/// and with them every huge-page decision below. Mold clears it too; its
/// Chromium debug link took 6.2 s instead of 3.4 s under such a parent.
pub fn clear_inherited_thp_disable() {
    #[cfg(target_os = "linux")]
    // SAFETY: both prctl calls take no pointers; the get returns 0 or 1.
    unsafe {
        if libc::prctl(libc::PR_GET_THP_DISABLE, 0, 0, 0, 0) == 1 {
            libc::prctl(libc::PR_SET_THP_DISABLE, 0, 0, 0, 0);
        }
    }
}

/// Configure before link workers start. Large links reserve a third of the
/// observed high-order free memory for arenas and a sixth for the global
/// allocator. This is a conservative snapshot, not a promise that other
/// processes cannot consume it.
pub fn configure(input_bytes: u64) {
    #[cfg(not(target_os = "linux"))]
    let _ = input_bytes;
    #[cfg(target_os = "linux")]
    SMALL_METADATA_BUDGET.store(0, Ordering::Relaxed);
    #[cfg(target_os = "linux")]
    if let Ok(buddy) = std::fs::read_to_string("/proc/buddyinfo") {
        // The allocator's huge-page alignment policy is 2 MiB on this route.
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        if page > 0 {
            let bytes = free_huge_bytes(&buddy, page as usize);
            // This snapshot goes stale as the link runs.
            pressure::watch(bytes);
            // Large debug links can require roughly half their input size in
            // anonymous metadata. Leave the ordinary policy alone when that
            // working set fits in a quarter of high-order memory. Beyond that,
            // the output's page cache splits the remaining free blocks first,
            // and advised faults turn into synchronous compaction and direct
            // reclaim. Cap advice at half of free huge memory (Chrome debug
            // holds 15 GiB of small pages otherwise; three quarters stalled
            // arm64 Chrome debug). When even all of it would not cover the
            // working set, give advice up for pressure-sized links: on an i9 whose page cache held the
            // corpus, TensorFlow debug after another giant link took 4.9 s
            // with ~2,900 compaction stalls against 4.1 s without advice.
            if input_bytes / 2 <= bytes as u64 / 4 {
                return;
            }
            let total = if (bytes as u64) < input_bytes / 2 {
                // A small metadata working set can use bounded advice even
                // when clean file cache fragments the free huge-page pool.
                // Keep the giant-link fallback unless that estimate fits in
                // one sixteenth of available memory, cgroup limits included.
                // Even then, keep the half-of-free-huge cap every other
                // fragmented link uses. Advice past it compacts on fault:
                // arm64 Chrome debug, granted 3 GiB beside 0.8 GiB of free
                // huge blocks, spent its link in compaction (4.7-5.4 s
                // against 4.7 s capped), and with no 2 MiB block free,
                // sub-GiB grants cost PyTorch and Clang release 9%, Blender
                // and Firefox release 5%.
                let budget = available::memory().map_or(0, |available| small_link_budget(input_bytes, available));
                let budget = budget.min(bytes / 2);
                if page == 4096 {
                    SMALL_METADATA_BUDGET.store(budget, Ordering::Relaxed);
                }
                budget
            } else {
                bytes / 2
            };
            // Large buffers outside the magazine take huge pages from free
            // blocks but not past them: on fragmented memory, unbounded
            // advice made their faults compact synchronously (Chrome debug
            // 3.8 s -> 4.1-4.5 s), while a share of half of free huge memory
            // left too many of them on small pages (+3.5%).
            LARGE.store(bytes / HUGE * HUGE, Ordering::Relaxed);
            HEAP.store(total / 3 / HUGE * HUGE, Ordering::Relaxed);
            ARENA.store(total * 2 / 3 / HUGE * HUGE, Ordering::Relaxed);
        }
    }
}

/// Narrow pools linking a substantial input use their first arena blocks,
/// unlike tiny commands for which partial huge pages waste zeroing work.
/// Keep the same total advice cap; merely make earlier blocks eligible.
fn early_arena_huge_pages(workers: usize) -> bool {
    (1..=4).contains(&workers) && SMALL_METADATA_BUDGET.load(Ordering::Relaxed) != 0
}

/// Small commands in wider pools avoid faulting partially used huge pages.
/// A bounded substantial input in a narrow pool uses those early blocks.
pub fn arena_huge_min(workers: Option<usize>) -> usize {
    if workers.is_some_and(|workers| workers >= 4 && !early_arena_huge_pages(workers)) { 16 << 20 } else { 2 << 20 }
}

#[cfg(any(target_os = "linux", test))]
fn small_link_budget(input: u64, available: u64) -> usize {
    let metadata = input / 2;
    if metadata == 0 || metadata > available / 16 {
        return 0;
    }
    usize::try_from(metadata).unwrap_or(0) / HUGE * HUGE
}

#[cfg(any(target_os = "linux", test))]
fn free_huge_bytes(buddy: &str, page: usize) -> usize {
    let mut total = 0usize;
    for line in buddy.lines() {
        let mut fields = line.split_whitespace();
        if fields.next() != Some("Node") {
            continue;
        }
        let _node = fields.next();
        if fields.next() != Some("zone") || fields.next() != Some("Normal") {
            continue;
        }
        for (order, count) in fields.enumerate() {
            let Some(block) = page.checked_shl(order as u32) else {
                continue;
            };
            if block >= HUGE
                && let Ok(count) = count.parse::<usize>()
            {
                total = total.saturating_add(block.saturating_mul(count));
            }
        }
    }
    total
}

#[cfg(any(target_os = "linux", test))]
fn claim(budget: &AtomicUsize, bytes: usize) -> usize {
    let mut left = budget.load(Ordering::Relaxed);
    loop {
        if left == usize::MAX {
            return bytes;
        }
        let grant = bytes.min(left) / HUGE * HUGE;
        match budget.compare_exchange_weak(left, left - grant, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return grant,
            Err(actual) => left = actual,
        }
    }
}

/// # Safety
/// The range must be a retained page-aligned anonymous mapping.
pub unsafe fn heap(address: *mut libc::c_void, bytes: usize) {
    unsafe {
        advise(address, bytes, &HEAP);
    }
}

/// # Safety
/// The range must be a page-aligned part of a live heap allocation.
pub unsafe fn large_heap(address: *mut libc::c_void, bytes: usize) {
    #[cfg(target_os = "linux")]
    pressure::poll();
    unsafe {
        advise(address, bytes, &LARGE);
    }
}

/// # Safety
/// The range must be a retained page-aligned anonymous mapping.
pub unsafe fn arena(address: *mut libc::c_void, bytes: usize) {
    #[cfg(target_os = "linux")]
    pressure::poll();
    unsafe {
        advise(address, bytes, &ARENA);
    }
}

/// Grant no more huge-page advice from any budget.
#[cfg(target_os = "linux")]
fn withdraw_budgets() {
    for budget in [&HEAP, &ARENA, &LARGE] {
        budget.store(0, Ordering::Relaxed);
    }
}

#[cfg(all(test, target_os = "linux"))]
fn granted_after_withdrawal() -> usize {
    claim(&HEAP, HUGE) + claim(&ARENA, HUGE) + claim(&LARGE, HUGE)
}

unsafe fn advise(address: *mut libc::c_void, bytes: usize, budget: &AtomicUsize) {
    #[cfg(target_os = "linux")]
    {
        let granted = claim(budget, bytes);
        if granted > 0 {
            unsafe {
                libc::madvise(address, granted, libc::MADV_HUGEPAGE);
            }
        }
        if granted < bytes {
            // Advice changes page policy only; it never discards live bytes.
            unsafe {
                libc::madvise(address.cast::<u8>().add(granted).cast(), bytes - granted, libc::MADV_NOHUGEPAGE);
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (address, bytes, budget);
}

/// Whether the ARM seed policy's 2-MiB huge-page geometry applies.
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
#[cold]
#[inline(never)]
pub fn arm_seed_page_size_supported() -> bool {
    // SAFETY: sysconf reads a scalar process property without pointers.
    unsafe { libc::sysconf(libc::_SC_PAGESIZE) == 4096 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn inherited_thp_disable_is_cleared() {
        // SAFETY: as in `clear_inherited_thp_disable`.
        unsafe { libc::prctl(libc::PR_SET_THP_DISABLE, 1, 0, 0, 0) };
        assert_eq!(unsafe { libc::prctl(libc::PR_GET_THP_DISABLE, 0, 0, 0, 0) }, 1);
        clear_inherited_thp_disable();
        assert_eq!(unsafe { libc::prctl(libc::PR_GET_THP_DISABLE, 0, 0, 0, 0) }, 0);
    }
    #[test]
    fn counts_only_free_normal_blocks_large_enough_for_huge_pages() {
        let data = "Node 0, zone Normal 1 2 3 4 5 6 7 8 9 10 11\nNode 0, zone DMA32 0 0 0 0 0 0 0 0 0 99 99";
        assert_eq!(free_huge_bytes(data, 4096), (10 + 22) * HUGE);
    }
    #[test]
    fn budget_is_shared_and_never_overdrawn() {
        let budget = AtomicUsize::new(5 * HUGE);
        assert_eq!(claim(&budget, 3 * HUGE), 3 * HUGE);
        assert_eq!(claim(&budget, 4 * HUGE), 2 * HUGE);
        assert_eq!(claim(&budget, HUGE), 0);
    }

    #[test]
    fn small_link_allowance_is_bounded_and_keeps_pressure_cases_disabled() {
        assert_eq!(small_link_budget(1 << 30, 8 << 30), 512 << 20);
        assert_eq!(small_link_budget((1 << 30) + 2, 8 << 30), 0);
        assert_eq!(small_link_budget(10 << 20, 80 << 20), 4 << 20);
        assert_eq!(small_link_budget(1 << 30, 0), 0);
        assert_eq!(small_link_budget(0, u64::MAX), 0);
        assert_eq!(small_link_budget(u64::MAX, u64::MAX), 0);
    }

    #[test]
    fn early_arena_advice_needs_a_bounded_allowance_and_narrow_pool() {
        assert_eq!(arena_huge_min(None), 2 << 20);
        SMALL_METADATA_BUDGET.store(HUGE, Ordering::Relaxed);
        for workers in 1..=4 {
            assert!(early_arena_huge_pages(workers));
        }
        for workers in [0, 5, 8, 16, 64] {
            assert!(!early_arena_huge_pages(workers));
        }
        assert_eq!(arena_huge_min(Some(4)), 2 << 20);
        assert_eq!(arena_huge_min(Some(5)), 16 << 20);
        SMALL_METADATA_BUDGET.store(0, Ordering::Relaxed);
        assert!(!early_arena_huge_pages(4));
        assert_eq!(arena_huge_min(Some(3)), 2 << 20);
        assert_eq!(arena_huge_min(Some(4)), 16 << 20);
    }
}
