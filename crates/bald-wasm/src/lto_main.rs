//! The process `bald-wasm` hands LTO links to on Linux with glibc: static
//! builds cannot load LLVM, and dynamic ones gain an allocator for LLVM.
//! Nothing runs it elsewhere, but Cargo builds every binary on every platform,
//! so other platforms get a stub.
#[cfg(all(target_os = "linux", target_env = "gnu", not(target_feature = "crt-static")))]
fn configure_allocator() {
    // Option 4 is arena_eager_commit in the pinned mimalloc 2.3.2 header.
    // Commit pages on demand instead of populating mostly unused arenas.
    // set_default preserves explicit MIMALLOC_* environment overrides.
    // SAFETY: this is a valid option ID; no LLVM workers exist yet.
    unsafe { mold_mimalloc_sys::mi_option_set_default(4, 0) };
}
#[cfg(all(target_os = "linux", target_env = "gnu", not(target_feature = "crt-static")))]
mod driver;

#[cfg(all(target_os = "linux", target_env = "gnu", not(target_feature = "crt-static")))]
fn main() {
    configure_allocator();
    driver::run(true);
}

#[cfg(all(target_os = "linux", target_env = "gnu", target_feature = "crt-static"))]
fn main() {
    eprintln!("bald-wasm-lto must be dynamically linked to load LLVM; rebuild without crt-static");
    std::process::exit(1);
}

#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
fn main() {
    eprintln!("bald-wasm-lto is only used on Linux with glibc; run bald-wasm");
    std::process::exit(1);
}
