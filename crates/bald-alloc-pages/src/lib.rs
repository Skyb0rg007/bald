use std::alloc::{GlobalAlloc, Layout, System};
pub mod system_heap;
#[cfg(any(windows, target_os = "linux"))]
use std::sync::atomic::Ordering;

/// Per-thread carve size. Big enough that the shared `fetch_add` is rare,
/// small enough that idle worker threads don't strand much.
pub const CHUNK: usize = 1 << 21;
/// Default cutoff for the outside-region allocator.
#[cfg(windows)]
pub const SYS_BIG: usize = 2 << 20;
#[cfg(not(windows))]
pub const SYS_BIG: usize = 128 << 10;
pub const PAGE: usize = 4096;

#[cfg(target_os = "linux")]
pub static PREFER_HUGE_PAGES: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

// Large-page allocation may succeed but take milliseconds per magazine under
// file-cache pressure. Stop asking after accumulated allocation cost becomes
// excessive; retain acquired memory and use ordinary pages for later requests.
// This is shared across both routes, with no lock around the OS allocator.
#[cfg(windows)]
pub static LARGE_PAGES_SLOW: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
#[cfg(windows)]
pub static LARGE_PAGE_NANOS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
#[cfg(windows)]
pub static LARGE_PAGE_MIB: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// For `--stats`: the MiB of large pages acquired, the milliseconds spent
/// acquiring them, and whether later requests gave up on them as too slow.
#[cfg(windows)]
pub fn large_page_report() -> (u64, f64, bool) {
    (
        LARGE_PAGE_MIB.load(Ordering::Relaxed),
        LARGE_PAGE_NANOS.load(Ordering::Relaxed) as f64 / 1e6,
        LARGE_PAGES_SLOW.load(Ordering::Relaxed),
    )
}

/// Reserve large pages at the requested address, or let Windows choose when zero.
#[cfg(windows)]
pub fn allocate_large_pages(base: usize, size: usize) -> *mut std::ffi::c_void {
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
            std::ptr::with_exposed_provenance(base),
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
    let mib = if address.is_null() { 0 } else { size.div_ceil(1 << 20) as u64 };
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
pub fn virtual_layout(layout: Layout) -> bool {
    layout.size() >= SYS_BIG && layout.align() <= PAGE
}

/// Reuse the account's existing lock-memory right when available. This changes
/// only the current process token, never machine/account policy. The Win32 calls
/// and OnceLock initializer must not allocate through the global allocator.
#[cfg(windows)]
pub fn large_page_minimum() -> usize {
    use windows_sys::Win32::{
        Foundation::{CloseHandle, ERROR_SUCCESS, GetLastError},
        Security::{
            AdjustTokenPrivileges, LookupPrivilegeValueW, SE_LOCK_MEMORY_NAME, SE_PRIVILEGE_ENABLED,
            TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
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
        if GetEnvironmentVariableW(windows_sys::core::w!("BALD_LARGE_PAGES"), setting.as_mut_ptr(), 2) == 1
            && setting[0] == b'0' as u16
        {
            return 0;
        }
        let size = GetLargePageMinimum();
        if !size.is_power_of_two() {
            return 0;
        }
        let mut token = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &mut token) == 0 {
            return 0;
        }
        let mut privileges: TOKEN_PRIVILEGES = std::mem::zeroed();
        privileges.PrivilegeCount = 1;
        privileges.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        let found =
            LookupPrivilegeValueW(std::ptr::null(), SE_LOCK_MEMORY_NAME, &mut privileges.Privileges[0].Luid) != 0;
        let enabled = found
            && AdjustTokenPrivileges(token, 0, &privileges, 0, std::ptr::null_mut(), std::ptr::null_mut()) != 0
            && GetLastError() == ERROR_SUCCESS;
        CloseHandle(token);
        if enabled { size } else { 0 }
    })
}

#[cfg(windows)]
pub fn try_large_pages(size: usize, minimum: usize) -> *mut u8 {
    // Match the magazine cutoff. Leaving 2–8 MiB buffers on ordinary pages
    // faults large temporary arrays page by page during parallel PE/PDB work.
    if size < SYS_BIG || minimum == 0 {
        return std::ptr::null_mut();
    }
    let Some(rounded) = size.checked_add(minimum - 1).map(|n| n & !(minimum - 1)) else {
        return std::ptr::null_mut();
    };
    allocate_large_pages(0, rounded).cast()
}

/// Large Windows buffers have independent page reservations. This avoids NT
/// heap serialization when parallel link phases allocate/free large arrays,
/// and uses the OS zero-page guarantee for alloc_zeroed without a second fill.
/// The layout predicate is also the deallocation tag: never fall back to HeapAlloc
/// for a matching layout if VirtualAlloc fails.
#[inline]
/// # Safety
/// The layout must have nonzero size, as required by GlobalAlloc.
pub unsafe fn outside_alloc(layout: Layout, zeroed: bool) -> *mut u8 {
    #[cfg(windows)]
    if virtual_layout(layout) {
        use windows_sys::Win32::System::Memory::{MEM_COMMIT, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc};
        static LARGE_PAGES_FAILED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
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
            VirtualAlloc(std::ptr::null(), layout.size(), MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE).cast()
        };
    }
    let ptr = unsafe { if zeroed { System.alloc_zeroed(layout) } else { System.alloc(layout) } };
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
        // Bounded by free huge memory: with free memory fragmented,
        // unbudgeted advice turned these faults into synchronous compaction.
        // SAFETY: only complete pages inside this live allocation are advised.
        // System retains ownership; the advice never discards or writes data.
        unsafe {
            bald_memory_advice::large_heap(start as *mut libc::c_void, end - start);
        }
    }
}

#[inline]
/// # Safety
/// The pointer must be a live allocation from outside_alloc with this layout.
pub unsafe fn outside_dealloc(ptr: *mut u8, layout: Layout) {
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
/// # Safety
/// The pointer and layout must describe a live outside_alloc allocation;
/// new_size must be nonzero and fit a Layout with the same alignment.
pub unsafe fn outside_realloc(ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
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
