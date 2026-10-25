//! Keep the main thread's initial huge page and defer advice on unused blocks.

fn area() -> (*mut std::ffi::c_void, usize) {
    unsafe extern "C" {
        fn mi_arena_area(id: std::ffi::c_int, bytes: *mut usize) -> *mut std::ffi::c_void;
    }
    let mut bytes = 0;
    // SAFETY: mimalloc 2.3.2 arena IDs start at one. The output is writable;
    // this process owns the allocator, which retains its first OS reservation.
    let address = unsafe { mi_arena_area(1, &mut bytes) };
    (address, bytes)
}

fn restore() {
    let (address, bytes) = area();
    if !address.is_null() && bytes != 0 {
        // SAFETY: this is mimalloc's retained anonymous mapping. Advice changes
        // backing policy without changing allocation or access rights.
        unsafe { libc::madvise(address, bytes, libc::MADV_HUGEPAGE) };
    }
}

pub(super) fn defer() {
    // Mimalloc accepts case-insensitive environment names. Explicit settings
    // retain control of their original backing policy, including legacy names.
    if std::env::vars_os().any(|(name, _)| {
        name.to_str().is_some_and(|name| {
            [
                "MIMALLOC_ARENA_EAGER_COMMIT",
                "MIMALLOC_EAGER_REGION_COMMIT",
                "MIMALLOC_ALLOW_THP",
                "MIMALLOC_RESERVE_HUGE_OS_PAGES",
                "MIMALLOC_RESERVE_OS_MEMORY",
            ]
            .iter()
            .any(|option| name.eq_ignore_ascii_case(option))
        })
    }) {
        return;
    }
    let (address, bytes) = area();
    const KEEP: usize = 2 << 20;
    if address.is_null() || bytes <= KEEP || !(address as usize).is_multiple_of(KEEP) {
        return;
    }
    // Main-thread startup has already touched this huge page. Preserve it,
    // and avoid partially populated huge pages in later workers' blocks.
    // SAFETY: KEEP is page aligned and strictly inside the retained mapping.
    let tail = unsafe { address.byte_add(KEEP) };
    // SAFETY: the tail is page aligned and contained in the retained mapping.
    if unsafe { libc::madvise(tail, bytes - KEEP, libc::MADV_NOHUGEPAGE) } == 0 {
        bald_memory_advice::process_heap::install(restore);
    }
}
