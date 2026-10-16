//! System-allocator policy for standalone linker processes.

/// Reuse large heap buffers until process exit. Embedded links leave their
/// host's allocator settings alone.
#[inline]
pub fn retain_buffers() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    unsafe {
        libc::mallopt(libc::M_MMAP_THRESHOLD, 1 << 30);
        libc::mallopt(libc::M_TRIM_THRESHOLD, i32::MAX);
    }
}

/// Retain the measured policy for Rust's native-object worker phases.
/// Rust's magazine allocator handles frequent small allocations, so one
/// system arena avoids per-worker heap reservations and TLB shootdowns.
/// Wasm callers must first rule out parallel LLVM, including lazy bitcode:
/// LLVM allocates through malloc concurrently and needs independent arenas. Choose
/// this before workers start: glibc caches its arena limit, so changing
/// mallopt later cannot reliably undo a limit.
#[inline]
pub fn limit_native_arenas() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    unsafe {
        libc::mallopt(libc::M_ARENA_MAX, 1);
    }
}
