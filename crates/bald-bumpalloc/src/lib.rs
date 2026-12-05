//! Magazine global allocator: per-thread size-class free lists over a
//! bump-carved region.
//!
//! - Classes: 16-byte steps up to 2 KiB, then powers of two up to 2 MiB on
//!   Windows, 32 MiB on Linux with huge pages, 128 KiB otherwise. On
//!   Windows, classes from 32 KiB share mutex-protected lists so buffers
//!   freed by a collector can be reused by other workers.
//! - Empty lists carve from a thread-local 2 MiB chunk. Windows with
//!   lock-memory privilege reserves each magazine separately with large
//!   pages; a bitmap tells owned magazines from unrelated mappings.
//!   Every in-region block's extent is exactly its class bucket size, which
//!   is what makes `dealloc(layout)` → class → push sound.
//! - Over-page alignments and sizes past the classes use the system
//!   allocator (independent VirtualAlloc reservations on Windows).

use bald_alloc_pages::{CHUNK, PAGE, SYS_BIG, outside_alloc, outside_dealloc, outside_realloc};
use std::alloc::{GlobalAlloc, Layout};
use std::cell::{Cell, UnsafeCell};
use std::sync::atomic::{AtomicUsize, Ordering};

/// Preferred virtual-only address-space reservation, halved on failure.
/// Full Windows application links can exceed 8 GiB of small allocations;
/// keep these in magazines instead of spilling into the serialized NT heap.
/// Windows acquires 2 MiB magazines on demand, using large pages when allowed.
// Linux debug links exceed 8 GiB too (Chrome's x86-64 debug link does); past
// the reservation, allocator heaps grew under the process-wide mmap lock.
#[cfg(any(windows, all(target_os = "linux", target_pointer_width = "64")))]
const REGION: usize = 1 << 36;
#[cfg(not(any(windows, all(target_os = "linux", target_pointer_width = "64"))))]
const REGION: usize = 1 << 33;
/// Smallest reservation worth using before giving up on the region.
const REGION_MIN: usize = 1 << 26;
// Medium buffers share the advised magazines the exit discards in parallel
// (TensorFlow debug: -27% vs glibc's heaps). 64 MiB slowed godot debug 7%.
#[cfg(target_os = "linux")]
const MAGAZINE_LIMIT: usize = 32 << 20;
#[cfg(not(target_os = "linux"))]
const MAGAZINE_LIMIT: usize = 64 << 20;
/// 16-byte-step classes cover (0, 2 KiB]; power-of-two classes cover
/// (2 KiB, MAGAZINE_LIMIT]. Class 0 is unused (size 0 never reaches alloc).
const STEP_CLASSES: usize = 128; // 16, 32, ..., 2048
const NCLASS: usize = STEP_CLASSES + 1 + (MAGAZINE_LIMIT.trailing_zeros() as usize - 11);

/// Class index for a size in (0, MAGAZINE_LIMIT]. Bucket size for class c:
/// c <= 128 → c * 16; c > 128 → 1 << (c - 117) (4 KiB at c=129).
#[inline]
fn class_of(size: usize) -> usize {
    if size <= 2048 {
        (size + 15) >> 4
    } else {
        // 2049..=4096 → 129 (4 KiB), ..., 65537..=131072 → 134 (128 KiB)
        let bits = usize::BITS - (size - 1).leading_zeros(); // 12..=log2(MAGAZINE_LIMIT)
        STEP_CLASSES + (bits as usize) - 11
    }
}

#[inline]
fn bucket_size(class: usize) -> usize {
    if class <= STEP_CLASSES { class << 4 } else { 1 << (class - 117) }
}

/// Lifecycle of the shared region, stored in `STATE`. `BASE`, `END` and `TOP`
/// are valid only once `Ready` is published.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum RegionState {
    Uninitialized = 0,
    Initializing = 1,
    Ready = 2,
    Unavailable = 3,
}

impl RegionState {
    #[inline]
    fn load() -> Self {
        match STATE.load(Ordering::Acquire) {
            0 => Self::Uninitialized,
            1 => Self::Initializing,
            2 => Self::Ready,
            _ => Self::Unavailable,
        }
    }

    #[inline]
    fn publish(self) {
        STATE.store(self as usize, Ordering::Release);
    }
}

/// Holds a `RegionState` discriminant.
static STATE: AtomicUsize = AtomicUsize::new(RegionState::Uninitialized as usize);
static BASE: AtomicUsize = AtomicUsize::new(0);
static END: AtomicUsize = AtomicUsize::new(0);
/// Shared carve pointer; monotonically increasing within [BASE, END].
static TOP: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Current bump pointer within this thread's chunk (0 = no chunk yet).
    static CUR: Cell<usize> = const { Cell::new(0) };
    /// End of this thread's chunk.
    static LIM: Cell<usize> = const { Cell::new(0) };
    /// Free-list heads, one per class; the freed block's first word holds
    /// the next pointer.
    static FREE: UnsafeCell<[usize; NCLASS]> = const { UnsafeCell::new([0; NCLASS]) };
}

pub struct Bump;

#[inline]
fn magazine_size(size: usize) -> bool {
    #[cfg(target_os = "linux")]
    {
        size < SYS_BIG || (size < MAGAZINE_LIMIT && bald_alloc_pages::PREFER_HUGE_PAGES.load(Ordering::Relaxed))
    }
    #[cfg(not(target_os = "linux"))]
    {
        size < SYS_BIG
    }
}

/// Reuse large heap allocations for a one-shot linker process. Keep this at
/// executable entry points: an embedded linker must not change its host's
/// allocator policy.
#[inline]
pub fn configure_one_shot_process() {
    bald_alloc_pages::system_heap::retain_buffers();
}

/// Prefer transparent huge pages for this allocator's magazine reservation.
/// This is an optional process-entry policy: failure leaves ordinary pages,
/// and allocation ownership, recycling, alignment and release remain tracked by
/// the same address-range checks. On Linux, buffers up to 32 MiB may
/// use the advised magazine region too; reusable hosts retain default routing.
pub fn prefer_huge_pages() {
    #[cfg(target_os = "linux")]
    let already_preferred = bald_alloc_pages::PREFER_HUGE_PAGES.swap(true, Ordering::Relaxed);
    #[cfg(target_os = "linux")]
    if ready() {
        let base = BASE.load(Ordering::Relaxed);
        let bytes = END.load(Ordering::Relaxed) - base;
        // SAFETY: ready acquired the publication of this allocator's complete
        // page-aligned reservation. It is retained for the process lifetime.
        // MADV_HUGEPAGE changes backing-page policy without touching contents.
        unsafe {
            bald_memory_advice::heap(base as *mut libc::c_void, bytes);
        }
        bald_memory_advice::pressure::on_exhausted(withdraw_untouched_advice);
        if !already_preferred {
            // Rust's startup can fault ordinary pages in the first magazine
            // before main enables this policy. Its partially populated first
            // huge page then stays on small pages for a short-lived link.
            // Leave live allocations and free lists intact, but carve future
            // buffers from a fresh, untouched chunk after applying the advice.
            retire_current_magazine();
        }
    }
}

/// The carved magazine region (a failed carve can leave TOP past END).
pub fn carved_range() -> Option<(usize, usize)> {
    let top = TOP.load(Ordering::Relaxed).min(END.load(Ordering::Relaxed));
    ready().then(|| (BASE.load(Ordering::Relaxed), top))
}

/// Free huge memory ran out (see `bald_memory_advice::pressure`): leave the
/// chunks no thread has carved yet on small pages, whose faults never
/// compact. Chunks carved so far keep their advice; most are already backed.
#[cfg(target_os = "linux")]
fn withdraw_untouched_advice() {
    let end = END.load(Ordering::Relaxed);
    let top = TOP.load(Ordering::Relaxed).min(end);
    if ready() && top < end {
        // SAFETY: a page-aligned tail of this allocator's own reservation
        // (the base and every chunk are page-aligned). The advice changes
        // only how untouched pages are backed.
        unsafe {
            libc::madvise(top as *mut libc::c_void, end - top, libc::MADV_NOHUGEPAGE);
        }
    }
}

#[cfg(target_os = "linux")]
fn retire_current_magazine() {
    CUR.set(0);
    LIM.set(0);
}

#[cfg(unix)]
#[inline]
fn reserve_region(size: usize) -> usize {
    let p = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            size,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE,
            -1,
            0,
        )
    };
    if p == libc::MAP_FAILED { 0 } else { p as usize }
}

// Medium buffers are frequently built on workers and dropped by the ordered
// collector. Share their free lists so the next worker phase can reuse them
// instead of stranding all recycled memory on the coordinator thread.
#[cfg(windows)]
const SHARED_FIRST: usize = STEP_CLASSES + 4;
// Linux magazines also hold blocks of a chunk and more (up to 32 MiB). A
// front-end pass frees hundreds of MiB of these on its own workers; shared,
// and split on a miss or into carve chunks, they serve layout and write
// instead of fresh, kernel-zeroed pages (Zed debug: 1.47 to 0.98 GB carved).
#[cfg(target_os = "linux")]
const SHARED_FIRST: usize = STEP_CLASSES + 10;
#[cfg(any(windows, target_os = "linux"))]
static SHARED_FREE: [std::sync::Mutex<usize>; NCLASS - SHARED_FIRST] =
    [const { std::sync::Mutex::new(0) }; NCLASS - SHARED_FIRST];
/// Bit `c - SHARED_FIRST` is set while that shared list may be non-empty.
/// Updated under the list's lock; read as a hint so misses on an empty
/// region take no locks.
#[cfg(target_os = "linux")]
static SHARED_IDLE: AtomicUsize = AtomicUsize::new(0);

// Cold, as is push_shared, so the per-thread lists inline into alloc/dealloc.
#[cfg(any(windows, target_os = "linux"))]
#[cold]
fn pop_shared(class: usize) -> usize {
    let mut head = SHARED_FREE[class - SHARED_FIRST].lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let value = *head;
    if value != 0 {
        // SAFETY: the mutex exclusively owns this list; every entry is a
        // freed region block with a next pointer in its first word.
        *head = unsafe { *(value as *const usize) };
        #[cfg(target_os = "linux")]
        if *head == 0 {
            SHARED_IDLE.fetch_and(!(1 << (class - SHARED_FIRST)), Ordering::Relaxed);
        }
    }
    value
}

/// A miss on a shared class: split the smallest idle larger block. Keep its
/// first `bucket_size(class)` bytes and return the rest as one block of each
/// class in between, which keeps every block's extent its bucket size.
#[cfg(target_os = "linux")]
#[cold]
fn split_larger(class: usize) -> usize {
    let mut idle = SHARED_IDLE.load(Ordering::Relaxed) >> (class + 1 - SHARED_FIRST);
    let mut larger = class + 1;
    while idle != 0 {
        larger += idle.trailing_zeros() as usize;
        let block = pop_shared(larger);
        if block != 0 {
            for piece in class..larger {
                // SAFETY: `block` is exclusively ours and `bucket_size(larger)`
                // long; the pieces tile its tail without overlap.
                unsafe { push_recycled(piece, (block + bucket_size(piece)) as *mut u8) };
            }
            return block;
        }
        idle >>= idle.trailing_zeros();
        idle >>= 1;
        larger += 1;
    }
    0
}

#[inline]
fn pop_recycled(class: usize) -> usize {
    #[cfg(windows)]
    if class >= SHARED_FIRST {
        return pop_shared(class);
    }
    #[cfg(target_os = "linux")]
    if class >= SHARED_FIRST {
        if SHARED_IDLE.load(Ordering::Relaxed) >> (class - SHARED_FIRST) == 0 {
            return 0;
        }
        let value = pop_shared(class);
        return if value != 0 { value } else { split_larger(class) };
    }
    FREE.with(|f| {
        let heads = unsafe { &mut *f.get() };
        let head = heads[class];
        if head != 0 {
            heads[class] = unsafe { *(head as *const usize) };
        }
        head
    })
}

#[cfg(any(windows, target_os = "linux"))]
#[cold]
// SAFETY: as push_recycled.
unsafe fn push_shared(class: usize, ptr: *mut u8) {
    let mut head = SHARED_FREE[class - SHARED_FIRST].lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    unsafe { *(ptr as *mut usize) = *head };
    *head = ptr as usize;
    #[cfg(target_os = "linux")]
    SHARED_IDLE.fetch_or(1 << (class - SHARED_FIRST), Ordering::Relaxed);
}

#[inline]
// SAFETY: ptr must be an exclusively owned, freed region block in this class.
unsafe fn push_recycled(class: usize, ptr: *mut u8) {
    #[cfg(any(windows, target_os = "linux"))]
    if class >= SHARED_FIRST {
        // SAFETY: the caller's contract.
        return unsafe { push_shared(class, ptr) };
    }
    FREE.with(|f| {
        let heads = unsafe { &mut *f.get() };
        unsafe {
            *(ptr as *mut usize) = heads[class];
        }
        heads[class] = ptr as usize;
    });
}

// A bit is published only after we own its complete chunk. Windows large
// pages require a fresh reservation and commit together, so the arena's
// address window is not itself held reserved. Unrelated mappings may occupy
// holes; the bitmap keeps their pointers on the outside-allocation path.
#[cfg(windows)]
static SPARSE_REGION: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
#[cfg(windows)]
static OWNED_CHUNKS: [AtomicUsize; REGION / CHUNK / usize::BITS as usize] =
    [const { AtomicUsize::new(0) }; REGION / CHUNK / usize::BITS as usize];

#[cfg(windows)]
#[inline]
fn reserve_region(size: usize) -> usize {
    use windows_sys::Win32::System::Memory::{MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc, VirtualFree};
    use windows_sys::Win32::System::SystemServices::MEM_TOP_DOWN;
    let minimum = bald_alloc_pages::large_page_minimum();
    if minimum == 0 || !CHUNK.is_multiple_of(minimum) {
        // Preserve the single reservation and demand-commit strategy when
        // large pages are disabled, unsupported, or not permitted.
        return unsafe { VirtualAlloc(std::ptr::null(), size, MEM_RESERVE, PAGE_READWRITE) as usize };
    }
    SPARSE_REGION.store(true, Ordering::Relaxed);
    // Find an aligned window away from ordinary bottom-up allocations. It is
    // merely a search window: each magazine must acquire its own reservation.
    unsafe {
        let address = VirtualAlloc(std::ptr::null(), size + CHUNK, MEM_RESERVE | MEM_TOP_DOWN, PAGE_READWRITE);
        if address.is_null() {
            return 0;
        }
        let base = (address as usize + CHUNK - 1) & !(CHUNK - 1);
        if VirtualFree(address, 0, MEM_RELEASE) == 0 {
            return 0;
        }
        base
    }
}

#[cfg(windows)]
#[inline]
fn commit_chunk(base: usize) -> bool {
    use windows_sys::Win32::System::Memory::{MEM_COMMIT, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc};
    static LARGE_FAILED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    use windows_sys::Win32::Foundation::{ERROR_INVALID_ADDRESS, GetLastError};
    let sparse = SPARSE_REGION.load(Ordering::Relaxed);
    let mut address = std::ptr::null_mut();
    if sparse && !LARGE_FAILED.load(Ordering::Relaxed) {
        let minimum = bald_alloc_pages::large_page_minimum();
        if minimum != 0 && CHUNK.is_multiple_of(minimum) {
            address = bald_alloc_pages::allocate_large_pages(base, CHUNK);
        }
        if address.is_null() {
            // A foreign mapping can occupy an unclaimed hole. Do not touch
            // it or confuse its address collision with large-page exhaustion.
            if unsafe { GetLastError() } == ERROR_INVALID_ADDRESS {
                return false;
            }
            LARGE_FAILED.store(true, Ordering::Relaxed);
        }
    }
    if address.is_null() {
        address = unsafe {
            VirtualAlloc(base as *const _, CHUNK, MEM_COMMIT | if sparse { MEM_RESERVE } else { 0 }, PAGE_READWRITE)
        };
    }
    if address.is_null() {
        return false;
    }
    debug_assert_eq!(address as usize, base);
    let index = (base - BASE.load(Ordering::Relaxed)) / CHUNK;
    OWNED_CHUNKS[index / usize::BITS as usize].fetch_or(1 << (index % usize::BITS as usize), Ordering::Release);
    true
}

/// A virtual reservation counts against RLIMIT_AS even with MAP_NORESERVE.
/// Keep three quarters of a finite budget for inputs, worker stacks and libc
/// arenas. Read the limit only during initialization, never on allocation paths.
#[cold]
fn initial_reservation() -> usize {
    #[cfg(target_os = "linux")]
    {
        let mut limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        // SAFETY: getrlimit initializes the supplied structure and allocates nothing.
        if unsafe { libc::getrlimit(libc::RLIMIT_AS, &mut limit) } == 0 && limit.rlim_cur != libc::RLIM_INFINITY {
            let budget = usize::try_from(limit.rlim_cur / 4).unwrap_or(REGION).min(REGION);
            return if budget == 0 { 0 } else { 1 << (usize::BITS - 1 - budget.leading_zeros()) };
        }
    }
    REGION
}

#[cold]
fn init_slow() -> bool {
    if STATE
        .compare_exchange(
            RegionState::Uninitialized as usize,
            RegionState::Initializing as usize,
            Ordering::AcqRel,
            Ordering::Acquire,
        )
        .is_ok()
    {
        let mut size = initial_reservation();
        while size >= REGION_MIN {
            let base = reserve_region(size);
            if base != 0 {
                BASE.store(base, Ordering::Relaxed);
                END.store(base + size, Ordering::Relaxed);
                TOP.store(base, Ordering::Relaxed);
                RegionState::Ready.publish();
                return true;
            }
            size /= 2;
        }
        RegionState::Unavailable.publish();
        return false;
    }
    // Another thread is initializing; wait for its verdict.
    loop {
        match RegionState::load() {
            RegionState::Ready => return true,
            RegionState::Unavailable => return false,
            RegionState::Uninitialized | RegionState::Initializing => std::hint::spin_loop(),
        }
    }
}

#[inline]
fn ready() -> bool {
    match RegionState::load() {
        RegionState::Ready => true,
        RegionState::Unavailable => false,
        RegionState::Uninitialized | RegionState::Initializing => init_slow(),
    }
}

#[inline]
fn in_region(ptr: *mut u8) -> bool {
    // Publish the complete window before using either its bounds or bitmap.
    // During initialization only outside allocations can have escaped.
    if RegionState::load() != RegionState::Ready {
        return false;
    }
    let base = BASE.load(Ordering::Relaxed);
    let end = END.load(Ordering::Relaxed);
    let offset = (ptr as usize).wrapping_sub(base);
    let inside = offset < end.wrapping_sub(base);
    #[cfg(windows)]
    {
        inside && {
            let index = offset / CHUNK;
            OWNED_CHUNKS[index / usize::BITS as usize].load(Ordering::Acquire) & (1 << (index % usize::BITS as usize))
                != 0
        }
    }
    #[cfg(not(windows))]
    {
        inside
    }
}

/// Carve a fresh block of `n` bytes (a bucket size, always a multiple of
/// 16) from this thread's chunk, aligned to `align` (at most `PAGE`).
/// Returns 0 when the region is unavailable/exhausted.
fn carve_block(n: usize, align: usize) -> usize {
    let cur = CUR.get();
    let start = if align > 16 {
        (cur + align - 1) & !(align - 1)
    } else {
        cur // carves advance in 16-byte multiples, so cur is 16-aligned
    };
    if cur != 0 && start + n <= LIM.get() {
        CUR.set(start + n);
        return start;
    }
    carve_block_slow(n)
}

#[cold]
fn carve_block_slow(n: usize) -> usize {
    // Buckets above CHUNK are powers of two and claim an exclusive run of
    // chunks. Small allocations retain the ordinary per-thread carve size.
    let reserved = n.max(CHUNK);
    // A freed chunk-sized block (or a piece of a larger one) is already
    // backed; carve from it before claiming fresh region.
    #[cfg(target_os = "linux")]
    if n <= CHUNK {
        let c = pop_recycled(class_of(CHUNK));
        if c != 0 {
            CUR.set(c + n);
            LIM.set(c + CHUNK);
            return c;
        }
    }
    #[cfg(target_os = "linux")]
    bald_memory_advice::pressure::poll();
    let c = TOP.fetch_add(reserved, Ordering::Relaxed);
    if c.wrapping_add(reserved) > END.load(Ordering::Relaxed) {
        return 0;
    }
    #[cfg(windows)]
    if !commit_chunk(c) {
        return 0;
    }
    // Chunk starts are page-aligned (page-aligned base, CHUNK-multiple
    // steps), which satisfies every alignment the magazines serve.
    CUR.set(c + n);
    LIM.set(c + reserved);
    c
}

unsafe impl GlobalAlloc for Bump {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let (size, align) = (layout.size(), layout.align());
        if !magazine_size(size) || align > PAGE || !ready() {
            return unsafe { outside_alloc(layout, false) };
        }
        let class = class_of(size);
        if align <= 16 {
            let head = pop_recycled(class);
            if head != 0 {
                return head as *mut u8;
            }
        }
        let p = carve_block(bucket_size(class), align);
        if p == 0 {
            return unsafe { outside_alloc(layout, false) };
        }
        p as *mut u8
    }

    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if !in_region(ptr) {
            unsafe { outside_dealloc(ptr, layout) };
            return;
        }
        // Every in-region block's extent is >= bucket_size(class of its
        // current layout) — carves are bucket-sized, in-place extends go
        // bucket to bucket, and shrinks only ever under-declare. All
        // blocks are 16-aligned, so recycling serves align <= 16 users.
        let class = class_of(layout.size());
        unsafe {
            push_recycled(class, ptr);
        }
    }

    #[inline]
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let (size, align) = (layout.size(), layout.align());
        if !magazine_size(size) || align > PAGE || !ready() {
            return unsafe { outside_alloc(layout, true) };
        }
        // Recycled blocks are dirty; initialize the requested extent before reuse.
        let p = unsafe { self.alloc(layout) };
        if !p.is_null() {
            unsafe { std::ptr::write_bytes(p, 0, size) };
        }
        p
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if !in_region(ptr) {
            return unsafe { outside_realloc(ptr, layout, new_size) };
        }
        let old_size = layout.size();
        let old_class = class_of(old_size.min(MAGAZINE_LIMIT - 1));
        if magazine_size(new_size) {
            let new_class = class_of(new_size);
            // Same bucket (or shrinking into a smaller one): the block
            // already fits. Keep it; dealloc will use new_size's class,
            // which never over-declares the extent.
            if new_class <= old_class {
                return ptr;
            }
            // Extend in place when the block is this thread's most recent
            // carve and the chunk has room. CUR/LIM are thread-local and
            // chunks are disjoint, so a match proves ownership.
            let old_bucket = bucket_size(old_class);
            let new_bucket = bucket_size(new_class);
            if CUR.get() == ptr as usize + old_bucket && ptr as usize + new_bucket <= LIM.get() {
                CUR.set(ptr as usize + new_bucket);
                return ptr;
            }
        }
        let new_ptr = unsafe { self.alloc(Layout::from_size_align_unchecked(new_size, layout.align())) };
        if !new_ptr.is_null() {
            unsafe { std::ptr::copy_nonoverlapping(ptr, new_ptr, old_size) };
            unsafe { self.dealloc(ptr, layout) };
        }
        new_ptr
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn finite_address_space_leaves_room_for_worker_heaps() {
        const CHILD: &str = "BALD_BUMPALLOC_LIMIT_TEST";
        if let Ok(mib) = std::env::var(CHILD) {
            let bytes: libc::rlim_t = mib.parse::<u64>().unwrap() * 1024 * 1024;
            let limit = libc::rlimit { rlim_cur: bytes, rlim_max: bytes };
            assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_AS, &limit) }, 0);
            let layout = Layout::from_size_align(4096, 16).unwrap();
            let ptr = unsafe { Bump.alloc_zeroed(layout) };
            assert!(!ptr.is_null());
            let reserved = END.load(Ordering::Relaxed) - BASE.load(Ordering::Relaxed);
            assert!(reserved >= REGION_MIN && reserved as u64 <= bytes / 4);
            let workers: Vec<_> = (0..4)
                .map(|_| {
                    std::thread::spawn(|| {
                        let heap = vec![0xa5u8; 16 * 1024 * 1024];
                        assert_eq!(heap.last(), Some(&0xa5));
                    })
                })
                .collect();
            for worker in workers {
                worker.join().unwrap();
            }
            unsafe { Bump.dealloc(ptr, layout) };
            return;
        }
        for mib in [640, 768, 832, 1216, 1280, 1536] {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "tests::finite_address_space_leaves_room_for_worker_heaps", "--nocapture"])
                .env(CHILD, mib.to_string())
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{mib} MiB: {}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }

    #[test]
    fn zeroing_alignment_and_resize_across_allocation_routes() {
        for align in [16, PAGE, PAGE * 2] {
            let mut layout = Layout::from_size_align(4096, align).unwrap();
            let mut ptr = unsafe { Bump.alloc_zeroed(layout) };
            assert!(!ptr.is_null());
            assert!(unsafe { std::slice::from_raw_parts(ptr, layout.size()) }.iter().all(|&b| b == 0));
            unsafe {
                std::ptr::write_bytes(ptr, 0xa5, layout.size());
            }
            // Magazine -> virtual pages -> a larger reservation -> a system
            // allocation after shrinking -> virtual pages, on Windows.
            for size in [SYS_BIG, SYS_BIG * 4 + 7, CHUNK * 4 + 7, 8192, SYS_BIG + 1] {
                let next = unsafe { Bump.realloc(ptr, layout, size) };
                assert!(!next.is_null());
                assert_eq!(next as usize % align, 0);
                assert!(
                    unsafe { std::slice::from_raw_parts(next, layout.size().min(size)) }.iter().all(|&b| b == 0xa5)
                );
                unsafe {
                    std::ptr::write_bytes(next, 0xa5, size);
                }
                ptr = next;
                layout = Layout::from_size_align(size, align).unwrap();
            }
            unsafe {
                Bump.dealloc(ptr, layout);
            }
            let zeroed = unsafe { Bump.alloc_zeroed(layout) };
            assert!(!zeroed.is_null());
            assert!(unsafe { std::slice::from_raw_parts(zeroed, layout.size()) }.iter().all(|&b| b == 0));
            unsafe {
                Bump.dealloc(zeroed, layout);
            }
        }
    }

    #[cfg(windows)]
    #[test]
    fn medium_buffers_can_be_recycled_between_workers() {
        for size in [32 * 1024, 32 * 1024 + 1, 64 * 1024, 128 * 1024, 256 * 1024, 512 * 1024, 1024 * 1024, SYS_BIG - 1]
        {
            let layout = Layout::from_size_align(size, 16).unwrap();
            let address = std::thread::spawn(move || unsafe {
                let ptr = Bump.alloc(layout);
                assert!(!ptr.is_null());
                std::ptr::write_bytes(ptr, 0xa7, size);
                ptr as usize
            })
            .join()
            .unwrap();
            std::thread::spawn(move || unsafe {
                let ptr = address as *mut u8;
                assert!(std::slice::from_raw_parts(ptr, size).iter().all(|&b| b == 0xa7));
                Bump.dealloc(ptr, layout);
            })
            .join()
            .unwrap();
            std::thread::spawn(move || unsafe {
                let ptr = Bump.alloc_zeroed(layout);
                assert!(!ptr.is_null());
                assert!(std::slice::from_raw_parts(ptr, size).iter().all(|&b| b == 0));
                let larger = Bump.realloc(ptr, layout, SYS_BIG + 17);
                assert!(!larger.is_null());
                assert!(std::slice::from_raw_parts(larger, size).iter().all(|&b| b == 0));
                Bump.dealloc(larger, Layout::from_size_align(SYS_BIG + 17, 16).unwrap());
            })
            .join()
            .unwrap();
        }
    }

    #[cfg(windows)]
    #[test]
    fn sparse_arena_does_not_claim_or_overwrite_foreign_mappings() {
        use windows_sys::Win32::System::Memory::{
            MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc, VirtualFree,
        };
        assert!(ready());
        if !SPARSE_REGION.load(Ordering::Relaxed) {
            return;
        }
        // Far from magazines concurrently acquired by the allocator tests.
        let address = END.load(Ordering::Relaxed) - CHUNK;
        let foreign =
            unsafe { VirtualAlloc(address as *const _, CHUNK, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) }.cast::<u8>();
        assert_eq!(foreign as usize, address);
        unsafe {
            std::ptr::write_bytes(foreign, 0xa7, CHUNK);
        }
        assert!(!in_region(foreign));
        assert!(!commit_chunk(address));
        assert!(!in_region(foreign));
        assert!(unsafe { std::slice::from_raw_parts(foreign, CHUNK) }.iter().all(|&byte| byte == 0xa7));
        assert_ne!(unsafe { VirtualFree(foreign.cast(), 0, MEM_RELEASE) }, 0);
        // Only an allocation that actually acquired the hole may publish it.
        assert!(commit_chunk(address));
        assert!(in_region(address as *mut u8));
        assert!(in_region((address + CHUNK - 1) as *mut u8));
        assert!(!in_region((address - 1) as *mut u8));
        assert!(!in_region((address + CHUNK) as *mut u8));
        assert!(unsafe { std::slice::from_raw_parts(address as *const u8, CHUNK) }.iter().all(|&byte| byte == 0));
    }

    #[cfg(windows)]
    #[test]
    fn large_pages_zero_resize_and_fallback() {
        assert!(bald_alloc_pages::try_large_pages(SYS_BIG, 0).is_null());
        assert!(bald_alloc_pages::try_large_pages(SYS_BIG - 1, CHUNK).is_null());
        assert!(bald_alloc_pages::try_large_pages(usize::MAX, CHUNK).is_null());
        let minimum = bald_alloc_pages::large_page_minimum();
        if minimum == 0 {
            return;
        } // Unprivileged CI exercises the normal route.
        for size in [SYS_BIG, SYS_BIG + 117, SYS_BIG * 2, SYS_BIG * 4 + 117] {
            let ptr = bald_alloc_pages::try_large_pages(size, minimum);
            assert!(!ptr.is_null(), "privileged native test must allocate large pages");
            assert_eq!(ptr as usize % minimum, 0);
            let layout = Layout::from_size_align(size, 16).unwrap();
            unsafe {
                assert!(std::slice::from_raw_parts(ptr, size).iter().all(|&byte| byte == 0));
                std::ptr::write_bytes(ptr, 0xa5, size);
                // Cross back into a magazine, checking both the rounded virtual
                // allocation's contents and layout-based release on this route.
                let resized = Bump.realloc(ptr, layout, SYS_BIG / 2);
                assert!(!resized.is_null());
                assert!(std::slice::from_raw_parts(resized, SYS_BIG / 2).iter().all(|&byte| byte == 0xa5));
                Bump.dealloc(resized, Layout::from_size_align(SYS_BIG / 2, 16).unwrap());
            }
        }
    }

    #[cfg(windows)]
    #[test]
    fn allocations_survive_large_page_backoff() {
        const CHILD: &str = "BALD_TEST_LARGE_PAGE_BACKOFF_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "tests::allocations_survive_large_page_backoff", "--nocapture"])
                .env(CHILD, "1")
                .status()
                .unwrap();
            assert!(status.success());
            return;
        }
        // Isolate the irreversible process-wide backoff from other tests.
        assert!(ready());
        let layout = Layout::from_size_align(SYS_BIG + 117, 16).unwrap();
        let old = unsafe { Bump.alloc_zeroed(layout) };
        assert!(!old.is_null());
        unsafe {
            std::ptr::write_bytes(old, 0xa5, layout.size());
        }
        bald_alloc_pages::LARGE_PAGES_SLOW.store(true, Ordering::Relaxed);
        assert!(bald_alloc_pages::allocate_large_pages(0, CHUNK).is_null());
        // Old allocations remain readable/reallocatable after new allocations
        // switch to ordinary pages; deallocation still follows ownership.
        let resized = unsafe { Bump.realloc(old, layout, SYS_BIG / 2) };
        assert!(!resized.is_null());
        assert!(unsafe { std::slice::from_raw_parts(resized, SYS_BIG / 2) }.iter().all(|&byte| byte == 0xa5));
        unsafe {
            Bump.dealloc(resized, Layout::from_size_align(SYS_BIG / 2, 16).unwrap());
        }
        zeroing_alignment_and_resize_across_allocation_routes();
        medium_buffers_can_be_recycled_between_workers();
        // Exercise ordinary-page magazine reservation and collision handling
        // inside the already initialized sparse large-page address window.
        sparse_arena_does_not_claim_or_overwrite_foreign_mappings();
    }

    #[test]
    fn huge_page_advice_preserves_live_allocations() {
        let layout = Layout::from_size_align(1024, 64).unwrap();
        let ptr = unsafe { Bump.alloc(layout) };
        assert!(!ptr.is_null());
        unsafe {
            std::ptr::write_bytes(ptr, 0x5a, layout.size());
        }
        prefer_huge_pages();
        assert!(unsafe { std::slice::from_raw_parts(ptr, layout.size()) }.iter().all(|&b| b == 0x5a));
        zeroing_alignment_and_resize_across_allocation_routes();
        // Exercise fresh worker magazines and a cross-thread free after advice.
        let address = std::thread::spawn(move || {
            let p = unsafe { Bump.alloc_zeroed(layout) };
            assert!(!p.is_null());
            assert_eq!(p as usize % layout.align(), 0);
            assert!(unsafe { std::slice::from_raw_parts(p, layout.size()) }.iter().all(|&b| b == 0));
            p as usize
        })
        .join()
        .unwrap();
        unsafe {
            Bump.dealloc(address as *mut u8, layout);
            Bump.dealloc(ptr, layout);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn retiring_startup_magazine_preserves_live_ranges_and_recycling() {
        std::thread::spawn(|| unsafe {
            let layout = Layout::from_size_align(1024, 64).unwrap();
            let old = Bump.alloc(layout);
            assert!(!old.is_null());
            std::ptr::write_bytes(old, 0x5a, layout.size());
            let old_end = LIM.get();
            retire_current_magazine();
            let next = Bump.alloc_zeroed(layout);
            assert!(!next.is_null());
            assert!(next as usize >= old_end);
            assert!(std::slice::from_raw_parts(next, layout.size()).iter().all(|&b| b == 0));
            assert!(std::slice::from_raw_parts(old, layout.size()).iter().all(|&b| b == 0x5a));
            let grown = Bump.realloc(old, layout, 8192);
            assert!(!grown.is_null());
            assert!(std::slice::from_raw_parts(grown, layout.size()).iter().all(|&b| b == 0x5a));
            Bump.dealloc(next, layout);
            Bump.dealloc(grown, Layout::from_size_align(8192, 64).unwrap());
        })
        .join()
        .unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn medium_magazines_preserve_zeroing_alignment_resize_and_cross_thread_free() {
        prefer_huge_pages();
        for align in [16, 64, PAGE, PAGE * 2] {
            for size in [SYS_BIG, SYS_BIG + 17, 256 * 1024, MAGAZINE_LIMIT - 1] {
                let layout = Layout::from_size_align(size, align).unwrap();
                let ptr = unsafe { Bump.alloc_zeroed(layout) };
                assert!(!ptr.is_null());
                assert_eq!(ptr as usize % align, 0);
                assert!(unsafe { std::slice::from_raw_parts(ptr, size) }.iter().all(|&v| v == 0));
                unsafe {
                    std::ptr::write_bytes(ptr, 0x5a, size);
                }
                let enlarged = MAGAZINE_LIMIT + 17;
                let ptr = unsafe { Bump.realloc(ptr, layout, enlarged) };
                assert!(!ptr.is_null());
                assert_eq!(ptr as usize % align, 0);
                assert!(unsafe { std::slice::from_raw_parts(ptr, size) }.iter().all(|&v| v == 0x5a));
                let layout = Layout::from_size_align(enlarged, align).unwrap();
                let small = SYS_BIG / 2;
                let ptr = unsafe { Bump.realloc(ptr, layout, small) };
                assert!(!ptr.is_null());
                assert_eq!(ptr as usize % align, 0);
                assert!(unsafe { std::slice::from_raw_parts(ptr, small) }.iter().all(|&v| v == 0x5a));
                unsafe {
                    Bump.dealloc(ptr, Layout::from_size_align(small, align).unwrap());
                }
            }
        }
        let size = 256 * 1024 + 7;
        let address = std::thread::spawn(move || {
            let layout = Layout::from_size_align(size, 16).unwrap();
            let ptr = unsafe { Bump.alloc(layout) };
            assert!(!ptr.is_null());
            unsafe {
                std::ptr::write_bytes(ptr, 0x6b, size);
            }
            ptr as usize
        })
        .join()
        .unwrap();
        let ptr = address as *mut u8;
        assert!(unsafe { std::slice::from_raw_parts(ptr, size) }.iter().all(|&v| v == 0x6b));
        unsafe {
            Bump.dealloc(ptr, Layout::from_size_align(size, 16).unwrap());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn multi_chunk_allocations_keep_live_ranges_disjoint_across_workers() {
        prefer_huge_pages();
        let workers: Vec<_> = (0..4)
            .map(|worker| {
                std::thread::spawn(move || {
                    [CHUNK + 17, CHUNK * 2 + 33, MAGAZINE_LIMIT - 1]
                        .into_iter()
                        .map(|size| {
                            let layout = Layout::from_size_align(size, 16).unwrap();
                            let ptr = unsafe { Bump.alloc(layout) };
                            assert!(!ptr.is_null());
                            let byte = worker as u8 + 1;
                            unsafe {
                                std::ptr::write_bytes(ptr, byte, size);
                            }
                            (ptr as usize, size, byte)
                        })
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        let blocks: Vec<_> = workers.into_iter().flat_map(|worker| worker.join().unwrap()).collect();
        for (index, &(address, size, byte)) in blocks.iter().enumerate() {
            assert_eq!(address % 16, 0);
            let ptr = address as *mut u8;
            assert!(unsafe { std::slice::from_raw_parts(ptr, size) }.iter().all(|&value| value == byte));
            let extent = if in_region(ptr) { bucket_size(class_of(size)) } else { size };
            for &(other, other_size, _) in &blocks[..index] {
                let other_extent =
                    if in_region(other as *mut u8) { bucket_size(class_of(other_size)) } else { other_size };
                assert!(address + extent <= other || other + other_extent <= address);
            }
        }
        for &(address, size, _) in &blocks {
            unsafe {
                Bump.dealloc(address as *mut u8, Layout::from_size_align(size, 16).unwrap());
            }
        }
        for &(_, size, _) in &blocks {
            let layout = Layout::from_size_align(size, 16).unwrap();
            let ptr = unsafe { Bump.alloc_zeroed(layout) };
            assert!(!ptr.is_null());
            assert!(unsafe { std::slice::from_raw_parts(ptr, size) }.iter().all(|&byte| byte == 0));
            unsafe {
                Bump.dealloc(ptr, layout);
            }
        }
    }

    #[test]
    fn classes_round_trip() {
        for size in 1..=MAGAZINE_LIMIT - 1 {
            let c = class_of(size);
            assert!(bucket_size(c) >= size, "size {size} class {c}");
            assert!(c < NCLASS);
            if c > 1 {
                assert!(bucket_size(c - 1) < size, "size {size} class {c} too big");
            }
        }
        assert_eq!(class_of(16), 1);
        assert_eq!(class_of(2048), 128);
        assert_eq!(class_of(2049), 129);
        assert_eq!(bucket_size(129), 4096);
        assert_eq!(class_of(MAGAZINE_LIMIT - 1), NCLASS - 1);
        assert_eq!(bucket_size(NCLASS - 1), MAGAZINE_LIMIT);
    }
}
