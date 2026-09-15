//! Magazine global allocator: per-thread size-class free lists over a
//! bump-carved region.
//!
//! glibc malloc's bookkeeping — arena locks, size bins, chunk
//! consolidation, free-list surgery — measured ~18% of the instruction
//! count of a small static link, almost all of it per-call overhead on
//! small allocations. An earlier pure bump allocator (no free) won on
//! instructions but lost the win
//! to cold pages — never reusing memory marches linearly through the
//! address space, so every allocation misses cache while glibc's
//! recycled chunks stay hot. This design keeps both properties:
//!
//! - Allocation classes: 16-byte steps up to 2 KiB, then powers of two
//!   up to 2 MiB on Windows, 8 MiB on Linux with huge pages enabled,
//!   and 128 KiB otherwise. Small classes use
//!   per-thread intrusive LIFO free lists. On Windows, classes from
//!   32 KiB upward share mutex-protected lists so worker-built buffers
//!   freed by a collector can be reused by other workers.
//! - On an empty list, blocks are carved from a thread-local 2 MiB chunk
//!   (bump pointer), assigned by a shared `fetch_add`. Larger opted-in Linux
//!   buffers claim their own run of consecutive chunks. Unix uses one
//!   `MAP_NORESERVE` region. Windows with lock-memory privilege reserves
//!   each magazine separately using large pages; a bitmap distinguishes owned
//!   magazines from unrelated mappings in its address window. Without that
//!   privilege, Windows retains its single demand-committed reservation.
//!   Every in-region block's extent
//!   is exactly its class bucket size, which is what makes
//!   `dealloc(layout)` → class → push sound.
//! - `realloc` is free within a class, extends in place when the block
//!   is the thread's most recent carve (the `Vec` growth pattern), and
//!   otherwise allocates-copies-frees like any allocator.
//! - Allocations at or above 2 MiB use independent VirtualAlloc reservations
//!   on Windows; Linux with huge pages enabled uses the system allocator from
//!   8 MiB, and other configurations from 128 KiB. Over-page alignments use
//!   the system allocator on every platform.
//!
//! `dealloc`/`realloc` route by owned address ranges and allocation layout. If the region reservation
//! fails, allocations use the same outside-region paths. To benchmark
//! against the system allocator, comment out the `#[global_allocator]`
//! attribute in main.rs. The design was settled by an end-to-end A/B, not the
//! allocator's instruction count alone.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::{Cell, UnsafeCell};
use std::sync::atomic::{AtomicUsize, Ordering};

/// Preferred virtual-only address-space reservation, halved on failure.
/// Full Windows application links can exceed 8 GiB of small allocations;
/// keep these in magazines instead of spilling into the serialized NT heap.
/// Windows acquires 2 MiB magazines on demand, using large pages when allowed.
#[cfg(windows)]
const REGION: usize = 1 << 36;
#[cfg(not(windows))]
const REGION: usize = 1 << 33;
/// Smallest reservation worth using before giving up on the region.
const REGION_MIN: usize = 1 << 26;
/// Per-thread carve size. Big enough that the shared `fetch_add` is rare,
/// small enough that idle worker threads don't strand much.
const CHUNK: usize = 1 << 21;
/// Default cutoff for the outside-region allocator.
#[cfg(windows)]
const SYS_BIG: usize = 2 << 20;
#[cfg(not(windows))]
const SYS_BIG: usize = 128 << 10;
// Wasm's opt-in huge-page policy can keep medium object tables in the same
// advised magazines as smaller buffers. Other users keep SYS_BIG routing.
#[cfg(target_os = "linux")]
const MAGAZINE_LIMIT: usize = 8 << 20;
#[cfg(not(target_os = "linux"))]
const MAGAZINE_LIMIT: usize = SYS_BIG;
const PAGE: usize = 4096;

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
    if class <= STEP_CLASSES {
        class << 4
    } else {
        1 << (class - 117)
    }
}

/// 0 = uninitialized, 1 = initializing, 2 = ready, 3 = unavailable.
static STATE: AtomicUsize = AtomicUsize::new(0);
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

#[cfg(target_os = "linux")]
static PREFER_HUGE_PAGES: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

#[inline]
fn magazine_size(size: usize) -> bool {
    if size < SYS_BIG {
        return true;
    }
    #[cfg(target_os = "linux")]
    {
        size < MAGAZINE_LIMIT && PREFER_HUGE_PAGES.load(Ordering::Relaxed)
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// Reuse large heap allocations for a one-shot linker process. Keep this at
/// executable entry points: an embedded linker must not change its host's
/// allocator policy. This is the policy historically used by `bald`.
#[inline]
pub fn configure_one_shot_process() {
    // glibc can mmap large allocations and trim freed heap pages. Retaining
    // them until process exit avoids repeatedly faulting the same work buffers.
    // Other platforms retain their allocator's existing policy.
    #[cfg(target_os = "linux")]
    unsafe {
        libc::mallopt(libc::M_MMAP_THRESHOLD, 1 << 30);
        libc::mallopt(libc::M_TRIM_THRESHOLD, i32::MAX);
    }
}

/// Prefer transparent huge pages for this allocator's magazine reservation.
/// This is an optional process-entry policy: failure leaves ordinary pages,
/// and allocation ownership, recycling, alignment and release remain tracked by
/// the same address-range checks. On Linux, buffers below 8 MiB may
/// use the advised magazine region too; reusable hosts retain default routing.
pub fn prefer_huge_pages() {
    #[cfg(target_os = "linux")]
    let already_preferred = PREFER_HUGE_PAGES.swap(true, Ordering::Relaxed);
    #[cfg(target_os = "linux")]
    if ready() {
        let base = BASE.load(Ordering::Relaxed);
        let bytes = END.load(Ordering::Relaxed) - base;
        // SAFETY: ready acquired the publication of this allocator's complete
        // page-aligned reservation. It is retained for the process lifetime.
        // MADV_HUGEPAGE changes backing-page policy without touching contents.
        unsafe {
            libc::madvise(base as *mut libc::c_void, bytes, libc::MADV_HUGEPAGE);
        }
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
#[cfg(windows)]
static SHARED_FREE: [std::sync::Mutex<usize>; NCLASS - SHARED_FIRST] =
    [const { std::sync::Mutex::new(0) }; NCLASS - SHARED_FIRST];

#[inline]
fn pop_recycled(class: usize) -> usize {
    #[cfg(windows)]
    if class >= SHARED_FIRST {
        let mut head = SHARED_FREE[class - SHARED_FIRST]
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let value = *head;
        if value != 0 {
            // SAFETY: the mutex exclusively owns this list; every entry is a
            // freed region block with a next pointer in its first word.
            *head = unsafe { *(value as *const usize) };
        }
        return value;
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

#[inline]
// SAFETY: ptr must be an exclusively owned, freed region block in this class.
unsafe fn push_recycled(class: usize, ptr: *mut u8) {
    #[cfg(windows)]
    if class >= SHARED_FIRST {
        let mut head = SHARED_FREE[class - SHARED_FIRST]
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        unsafe {
            *(ptr as *mut usize) = *head;
        }
        *head = ptr as usize;
        return;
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
    use windows_sys::Win32::System::Memory::{
        MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc, VirtualFree,
    };
    use windows_sys::Win32::System::SystemServices::MEM_TOP_DOWN;
    let minimum = large_page_minimum();
    if minimum == 0 || !CHUNK.is_multiple_of(minimum) {
        // Preserve the single reservation and demand-commit strategy when
        // large pages are disabled, unsupported, or not permitted.
        return unsafe {
            VirtualAlloc(std::ptr::null(), size, MEM_RESERVE, PAGE_READWRITE) as usize
        };
    }
    SPARSE_REGION.store(true, Ordering::Relaxed);
    // Find an aligned window away from ordinary bottom-up allocations. It is
    // merely a search window: each magazine must acquire its own reservation.
    unsafe {
        let address = VirtualAlloc(
            std::ptr::null(),
            size + CHUNK,
            MEM_RESERVE | MEM_TOP_DOWN,
            PAGE_READWRITE,
        );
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

// Large-page allocation may succeed but take milliseconds per magazine under
// file-cache pressure. Stop asking after accumulated allocation cost becomes
// excessive; retain acquired memory and use ordinary pages for later requests.
// This is shared across both routes, with no lock around the OS allocator.
#[cfg(windows)]
static LARGE_PAGES_SLOW: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
#[cfg(windows)]
static LARGE_PAGE_NANOS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
#[cfg(windows)]
static LARGE_PAGE_MIB: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

#[cfg(windows)]
fn allocate_large_pages(base: *const std::ffi::c_void, size: usize) -> *mut std::ffi::c_void {
    use windows_sys::Win32::{
        Foundation::{ERROR_NOT_ENOUGH_MEMORY, GetLastError, SetLastError},
        System::Memory::{MEM_COMMIT, MEM_LARGE_PAGES, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc},
    };
    if LARGE_PAGES_SLOW.load(Ordering::Relaxed) {
        unsafe {
            SetLastError(ERROR_NOT_ENOUGH_MEMORY);
        }
        return std::ptr::null_mut();
    }
    let start = std::time::Instant::now();
    let address = unsafe {
        VirtualAlloc(
            base,
            size,
            MEM_RESERVE | MEM_COMMIT | MEM_LARGE_PAGES,
            PAGE_READWRITE,
        )
    };
    // Preserve address-collision errors across timing: the sparse arena must
    // never commit an unrelated reservation after a failed large-page request.
    let error = unsafe { GetLastError() };
    // Isolated slow calls also occur in otherwise fast Clang/LLD links. Use
    // cumulative worker time relative to acquired memory, allowing 64 ms of
    // initial slack plus 0.15 ms/MiB. Publish byte credit before elapsed cost
    // so concurrent completions cannot charge time before their own bytes.
    // The budget is a heuristic, not a hard elapsed-time bound: calls already
    // in flight finish and ordinary-page faults/release still have a cost.
    let mib = if address.is_null() {
        0
    } else {
        size.div_ceil(1 << 20) as u64
    };
    LARGE_PAGE_MIB.fetch_add(mib, Ordering::Relaxed);
    let nanos = start.elapsed().as_nanos() as u64;
    let all_nanos = LARGE_PAGE_NANOS.fetch_add(nanos, Ordering::AcqRel) + nanos;
    let all_mib = LARGE_PAGE_MIB.load(Ordering::Relaxed);
    if all_nanos as u128 > 64_000_000 + all_mib as u128 * 150_000 {
        LARGE_PAGES_SLOW.store(true, Ordering::Relaxed);
    }
    unsafe {
        SetLastError(error);
    }
    address
}

#[cfg(windows)]
#[inline]
fn commit_chunk(base: usize) -> bool {
    use windows_sys::Win32::System::Memory::{
        MEM_COMMIT, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc,
    };
    static LARGE_FAILED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    use windows_sys::Win32::Foundation::{ERROR_INVALID_ADDRESS, GetLastError};
    let sparse = SPARSE_REGION.load(Ordering::Relaxed);
    let mut address = std::ptr::null_mut();
    if sparse && !LARGE_FAILED.load(Ordering::Relaxed) {
        let minimum = large_page_minimum();
        if minimum != 0 && CHUNK.is_multiple_of(minimum) {
            address = allocate_large_pages(base as *const _, CHUNK);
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
            VirtualAlloc(
                base as *const _,
                CHUNK,
                MEM_COMMIT | if sparse { MEM_RESERVE } else { 0 },
                PAGE_READWRITE,
            )
        };
    }
    if address.is_null() {
        return false;
    }
    debug_assert_eq!(address as usize, base);
    let index = (base - BASE.load(Ordering::Relaxed)) / CHUNK;
    OWNED_CHUNKS[index / usize::BITS as usize]
        .fetch_or(1 << (index % usize::BITS as usize), Ordering::Release);
    true
}

#[cold]
fn init_slow() -> bool {
    if STATE
        .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
    {
        let mut size = REGION;
        loop {
            let base = reserve_region(size);
            if base != 0 {
                BASE.store(base, Ordering::Relaxed);
                END.store(base + size, Ordering::Relaxed);
                TOP.store(base, Ordering::Relaxed);
                STATE.store(2, Ordering::Release);
                return true;
            }
            size /= 2;
            if size < REGION_MIN {
                STATE.store(3, Ordering::Release);
                return false;
            }
        }
    }
    // Another thread is initializing; wait for its verdict.
    loop {
        match STATE.load(Ordering::Acquire) {
            2 => return true,
            3 => return false,
            _ => std::hint::spin_loop(),
        }
    }
}

#[inline]
fn ready() -> bool {
    match STATE.load(Ordering::Acquire) {
        2 => true,
        3 => false,
        _ => init_slow(),
    }
}

#[inline]
fn in_region(ptr: *mut u8) -> bool {
    // Publish the complete window before using either its bounds or bitmap.
    // During initialization only outside allocations can have escaped.
    if STATE.load(Ordering::Acquire) != 2 {
        return false;
    }
    let base = BASE.load(Ordering::Relaxed);
    let end = END.load(Ordering::Relaxed);
    let offset = (ptr as usize).wrapping_sub(base);
    if offset >= end.wrapping_sub(base) {
        return false;
    }
    #[cfg(windows)]
    {
        let index = offset / CHUNK;
        OWNED_CHUNKS[index / usize::BITS as usize].load(Ordering::Acquire)
            & (1 << (index % usize::BITS as usize))
            != 0
    }
    #[cfg(not(windows))]
    {
        true
    }
}

/// Carve a fresh block of `n` bytes (a bucket size, always a multiple of
/// 16) from this thread's chunk; `extra` requests over-alignment padding.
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
    carve_block_slow(n, align)
}

#[cold]
fn carve_block_slow(n: usize, align: usize) -> usize {
    let extra = if align > 16 { align } else { 0 };
    // Buckets above CHUNK are powers of two and claim an exclusive run of
    // chunks. Small allocations retain the ordinary per-thread carve size.
    let reserved = n.max(CHUNK);
    let c = TOP.fetch_add(reserved, Ordering::Relaxed);
    if c.wrapping_add(reserved) > END.load(Ordering::Relaxed) {
        return 0;
    }
    #[cfg(windows)]
    if !commit_chunk(c) {
        return 0;
    }
    // Chunk starts are page-aligned (page-aligned base, 2 MiB steps).
    let start = if extra > PAGE {
        // Shouldn't happen (align > PAGE routes to System), but stay safe.
        (c + extra - 1) & !(extra - 1)
    } else {
        c
    };
    CUR.set(start + n);
    LIM.set(c + reserved);
    start
}

#[cfg(windows)]
#[inline]
fn virtual_layout(layout: Layout) -> bool {
    layout.size() >= SYS_BIG && layout.align() <= PAGE
}

/// Reuse the account's existing lock-memory right when available. This changes
/// only the current process token, never machine/account policy. The Win32 calls
/// and OnceLock initializer must not allocate through the global allocator.
#[cfg(windows)]
fn large_page_minimum() -> usize {
    use windows_sys::Win32::{
        Foundation::{CloseHandle, ERROR_SUCCESS, GetLastError},
        Security::{
            AdjustTokenPrivileges, LookupPrivilegeValueW, SE_LOCK_MEMORY_NAME,
            SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
        },
        System::{
            Environment::GetEnvironmentVariableW,
            Memory::GetLargePageMinimum,
            Threading::{GetCurrentProcess, OpenProcessToken},
        },
    };
    static MINIMUM: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *MINIMUM.get_or_init(|| unsafe {
        let mut setting = [0u16; 2];
        if GetEnvironmentVariableW(
            windows_sys::core::w!("BALD_LARGE_PAGES"),
            setting.as_mut_ptr(),
            2,
        ) == 1
            && setting[0] == b'0' as u16
        {
            return 0;
        }
        let size = GetLargePageMinimum();
        if !size.is_power_of_two() {
            return 0;
        }
        let mut token = std::ptr::null_mut();
        if OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        ) == 0
        {
            return 0;
        }
        let mut privileges: TOKEN_PRIVILEGES = std::mem::zeroed();
        privileges.PrivilegeCount = 1;
        privileges.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        let found = LookupPrivilegeValueW(
            std::ptr::null(),
            SE_LOCK_MEMORY_NAME,
            &mut privileges.Privileges[0].Luid,
        ) != 0;
        let enabled = found
            && AdjustTokenPrivileges(
                token,
                0,
                &privileges,
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            ) != 0
            && GetLastError() == ERROR_SUCCESS;
        CloseHandle(token);
        if enabled { size } else { 0 }
    })
}

#[cfg(windows)]
fn try_large_pages(size: usize, minimum: usize) -> *mut u8 {
    // Match the magazine cutoff. Leaving 2–8 MiB buffers on ordinary pages
    // faults large temporary arrays page by page during parallel PE/PDB work.
    if size < SYS_BIG || minimum == 0 {
        return std::ptr::null_mut();
    }
    let Some(rounded) = size.checked_add(minimum - 1).map(|n| n & !(minimum - 1)) else {
        return std::ptr::null_mut();
    };
    allocate_large_pages(std::ptr::null(), rounded).cast()
}

/// Large Windows buffers have independent page reservations. This avoids NT
/// heap serialization when parallel link phases allocate/free large arrays,
/// and uses the OS zero-page guarantee for alloc_zeroed without a second fill.
/// The layout predicate is also the deallocation tag: never fall back to HeapAlloc
/// for a matching layout if VirtualAlloc fails.
#[inline]
unsafe fn outside_alloc(layout: Layout, zeroed: bool) -> *mut u8 {
    #[cfg(windows)]
    if virtual_layout(layout) {
        use windows_sys::Win32::System::Memory::{
            MEM_COMMIT, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc,
        };
        static LARGE_PAGES_FAILED: std::sync::atomic::AtomicBool =
            std::sync::atomic::AtomicBool::new(false);
        if !LARGE_PAGES_FAILED.load(Ordering::Relaxed) {
            let minimum = large_page_minimum();
            let large = try_large_pages(layout.size(), minimum);
            if !large.is_null() {
                return large;
            }
            // Fragmented or exhausted physical memory can make repeated large
            // page attempts expensive. Use pageable buffers after the first miss.
            LARGE_PAGES_FAILED.store(true, Ordering::Relaxed);
        }
        return unsafe {
            VirtualAlloc(
                std::ptr::null(),
                layout.size(),
                MEM_RESERVE | MEM_COMMIT,
                PAGE_READWRITE,
            )
            .cast()
        };
    }
    let ptr = unsafe {
        if zeroed {
            System.alloc_zeroed(layout)
        } else {
            System.alloc(layout)
        }
    };
    #[cfg(target_os = "linux")]
    if !ptr.is_null() && layout.size() >= CHUNK && PREFER_HUGE_PAGES.load(Ordering::Relaxed) {
        advise_heap_pages(ptr, layout.size());
    }
    ptr
}

#[cfg(target_os = "linux")]
#[inline(never)]
fn advise_heap_pages(ptr: *mut u8, size: usize) {
    let address = ptr as usize;
    let Some(end) = address.checked_add(size) else {
        return;
    };
    let start = (address + PAGE - 1) & !(PAGE - 1);
    let end = end & !(PAGE - 1);
    if end > start {
        // SAFETY: only complete pages inside this live allocation are advised.
        // System retains ownership; the advice never discards or writes data.
        unsafe {
            libc::madvise(start as *mut libc::c_void, end - start, libc::MADV_HUGEPAGE);
        }
    }
}

#[inline]
unsafe fn outside_dealloc(ptr: *mut u8, layout: Layout) {
    #[cfg(windows)]
    if virtual_layout(layout) {
        use windows_sys::Win32::System::Memory::{MEM_RELEASE, VirtualFree};
        unsafe {
            VirtualFree(ptr.cast(), 0, MEM_RELEASE);
        }
        return;
    }
    unsafe {
        System.dealloc(ptr, layout);
    }
}

#[inline]
unsafe fn outside_realloc(ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
    #[cfg(windows)]
    {
        let new_layout = unsafe { Layout::from_size_align_unchecked(new_size, layout.align()) };
        if virtual_layout(layout) || virtual_layout(new_layout) {
            let next = unsafe { outside_alloc(new_layout, false) };
            if !next.is_null() {
                unsafe {
                    std::ptr::copy_nonoverlapping(ptr, next, layout.size().min(new_size));
                    outside_dealloc(ptr, layout);
                }
            }
            return next;
        }
    }
    let ptr = unsafe { System.realloc(ptr, layout, new_size) };
    #[cfg(target_os = "linux")]
    if !ptr.is_null() && new_size >= CHUNK && PREFER_HUGE_PAGES.load(Ordering::Relaxed) {
        advise_heap_pages(ptr, new_size);
    }
    ptr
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
            // Fast path: pop the most recently freed block of this class.
            let head = pop_recycled(class);
            if head != 0 {
                return head as *mut u8;
            }
        }
        // Over-aligned or empty list: carve fresh.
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
        let new_ptr =
            unsafe { self.alloc(Layout::from_size_align_unchecked(new_size, layout.align())) };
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

    #[test]
    fn zeroing_alignment_and_resize_across_allocation_routes() {
        for align in [16, PAGE, PAGE * 2] {
            let mut layout = Layout::from_size_align(4096, align).unwrap();
            let mut ptr = unsafe { Bump.alloc_zeroed(layout) };
            assert!(!ptr.is_null());
            assert!(
                unsafe { std::slice::from_raw_parts(ptr, layout.size()) }
                    .iter()
                    .all(|&b| b == 0)
            );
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
                    unsafe { std::slice::from_raw_parts(next, layout.size().min(size)) }
                        .iter()
                        .all(|&b| b == 0xa5)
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
            assert!(
                unsafe { std::slice::from_raw_parts(zeroed, layout.size()) }
                    .iter()
                    .all(|&b| b == 0)
            );
            unsafe {
                Bump.dealloc(zeroed, layout);
            }
        }
    }

    #[cfg(windows)]
    #[test]
    fn medium_buffers_can_be_recycled_between_workers() {
        for size in [
            32 * 1024,
            32 * 1024 + 1,
            64 * 1024,
            128 * 1024,
            256 * 1024,
            512 * 1024,
            1024 * 1024,
            SYS_BIG - 1,
        ] {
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
                assert!(
                    std::slice::from_raw_parts(ptr, size)
                        .iter()
                        .all(|&b| b == 0xa7)
                );
                Bump.dealloc(ptr, layout);
            })
            .join()
            .unwrap();
            std::thread::spawn(move || unsafe {
                let ptr = Bump.alloc_zeroed(layout);
                assert!(!ptr.is_null());
                assert!(
                    std::slice::from_raw_parts(ptr, size)
                        .iter()
                        .all(|&b| b == 0)
                );
                let larger = Bump.realloc(ptr, layout, SYS_BIG + 17);
                assert!(!larger.is_null());
                assert!(
                    std::slice::from_raw_parts(larger, size)
                        .iter()
                        .all(|&b| b == 0)
                );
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
        let foreign = unsafe {
            VirtualAlloc(
                address as *const _,
                CHUNK,
                MEM_RESERVE | MEM_COMMIT,
                PAGE_READWRITE,
            )
        }
        .cast::<u8>();
        assert_eq!(foreign as usize, address);
        unsafe {
            std::ptr::write_bytes(foreign, 0xa7, CHUNK);
        }
        assert!(!in_region(foreign));
        assert!(!commit_chunk(address));
        assert!(!in_region(foreign));
        assert!(
            unsafe { std::slice::from_raw_parts(foreign, CHUNK) }
                .iter()
                .all(|&byte| byte == 0xa7)
        );
        assert_ne!(unsafe { VirtualFree(foreign.cast(), 0, MEM_RELEASE) }, 0);
        // Only an allocation that actually acquired the hole may publish it.
        assert!(commit_chunk(address));
        assert!(in_region(address as *mut u8));
        assert!(in_region((address + CHUNK - 1) as *mut u8));
        assert!(!in_region((address - 1) as *mut u8));
        assert!(!in_region((address + CHUNK) as *mut u8));
        assert!(
            unsafe { std::slice::from_raw_parts(address as *const u8, CHUNK) }
                .iter()
                .all(|&byte| byte == 0)
        );
    }

    #[cfg(windows)]
    #[test]
    fn large_pages_zero_resize_and_fallback() {
        assert!(try_large_pages(SYS_BIG, 0).is_null());
        assert!(try_large_pages(SYS_BIG - 1, CHUNK).is_null());
        assert!(try_large_pages(usize::MAX, CHUNK).is_null());
        let minimum = large_page_minimum();
        if minimum == 0 {
            return;
        } // Unprivileged CI exercises the normal route.
        for size in [SYS_BIG, SYS_BIG + 117, SYS_BIG * 2, SYS_BIG * 4 + 117] {
            let ptr = try_large_pages(size, minimum);
            assert!(
                !ptr.is_null(),
                "privileged native test must allocate large pages"
            );
            assert_eq!(ptr as usize % minimum, 0);
            let layout = Layout::from_size_align(size, 16).unwrap();
            unsafe {
                assert!(
                    std::slice::from_raw_parts(ptr, size)
                        .iter()
                        .all(|&byte| byte == 0)
                );
                std::ptr::write_bytes(ptr, 0xa5, size);
                // Cross back into a magazine, checking both the rounded virtual
                // allocation's contents and layout-based release on this route.
                let resized = Bump.realloc(ptr, layout, SYS_BIG / 2);
                assert!(!resized.is_null());
                assert!(
                    std::slice::from_raw_parts(resized, SYS_BIG / 2)
                        .iter()
                        .all(|&byte| byte == 0xa5)
                );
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
                .args([
                    "--exact",
                    "tests::allocations_survive_large_page_backoff",
                    "--nocapture",
                ])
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
        LARGE_PAGES_SLOW.store(true, Ordering::Relaxed);
        assert!(allocate_large_pages(std::ptr::null(), CHUNK).is_null());
        // Old allocations remain readable/reallocatable after new allocations
        // switch to ordinary pages; deallocation still follows ownership.
        let resized = unsafe { Bump.realloc(old, layout, SYS_BIG / 2) };
        assert!(!resized.is_null());
        assert!(
            unsafe { std::slice::from_raw_parts(resized, SYS_BIG / 2) }
                .iter()
                .all(|&byte| byte == 0xa5)
        );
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
        assert!(
            unsafe { std::slice::from_raw_parts(ptr, layout.size()) }
                .iter()
                .all(|&b| b == 0x5a)
        );
        zeroing_alignment_and_resize_across_allocation_routes();
        // Exercise fresh worker magazines and a cross-thread free after advice.
        let address = std::thread::spawn(move || {
            let p = unsafe { Bump.alloc_zeroed(layout) };
            assert!(!p.is_null());
            assert_eq!(p as usize % layout.align(), 0);
            assert!(
                unsafe { std::slice::from_raw_parts(p, layout.size()) }
                    .iter()
                    .all(|&b| b == 0)
            );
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
        }).join().unwrap();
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
                assert!(
                    unsafe { std::slice::from_raw_parts(ptr, size) }
                        .iter()
                        .all(|&v| v == 0)
                );
                unsafe {
                    std::ptr::write_bytes(ptr, 0x5a, size);
                }
                let enlarged = MAGAZINE_LIMIT + 17;
                let ptr = unsafe { Bump.realloc(ptr, layout, enlarged) };
                assert!(!ptr.is_null());
                assert_eq!(ptr as usize % align, 0);
                assert!(
                    unsafe { std::slice::from_raw_parts(ptr, size) }
                        .iter()
                        .all(|&v| v == 0x5a)
                );
                let layout = Layout::from_size_align(enlarged, align).unwrap();
                let small = SYS_BIG / 2;
                let ptr = unsafe { Bump.realloc(ptr, layout, small) };
                assert!(!ptr.is_null());
                assert_eq!(ptr as usize % align, 0);
                assert!(
                    unsafe { std::slice::from_raw_parts(ptr, small) }
                        .iter()
                        .all(|&v| v == 0x5a)
                );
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
        assert!(
            unsafe { std::slice::from_raw_parts(ptr, size) }
                .iter()
                .all(|&v| v == 0x6b)
        );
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
        let blocks: Vec<_> = workers
            .into_iter()
            .flat_map(|worker| worker.join().unwrap())
            .collect();
        for (index, &(address, size, byte)) in blocks.iter().enumerate() {
            assert_eq!(address % 16, 0);
            let ptr = address as *mut u8;
            assert!(
                unsafe { std::slice::from_raw_parts(ptr, size) }
                    .iter()
                    .all(|&value| value == byte)
            );
            let extent = if in_region(ptr) {
                bucket_size(class_of(size))
            } else {
                size
            };
            for &(other, other_size, _) in &blocks[..index] {
                let other_extent = if in_region(other as *mut u8) {
                    bucket_size(class_of(other_size))
                } else {
                    other_size
                };
                assert!(address + extent <= other || other + other_extent <= address);
            }
        }
        for &(address, size, _) in &blocks {
            unsafe {
                Bump.dealloc(
                    address as *mut u8,
                    Layout::from_size_align(size, 16).unwrap(),
                );
            }
        }
        for &(_, size, _) in &blocks {
            let layout = Layout::from_size_align(size, 16).unwrap();
            let ptr = unsafe { Bump.alloc_zeroed(layout) };
            assert!(!ptr.is_null());
            assert!(
                unsafe { std::slice::from_raw_parts(ptr, size) }
                    .iter()
                    .all(|&byte| byte == 0)
            );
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
