//! Isolated C allocator for LLVM; native-object links retain their fast frontend.
#[cfg(all(
    target_os = "linux",
    target_env = "gnu",
    not(target_feature = "crt-static")
))]
fn configure_allocator() {
    // Option 4 is arena_eager_commit in the pinned mimalloc 2.3.2 header.
    // Commit pages on demand instead of populating mostly unused arenas.
    // set_default preserves explicit MIMALLOC_* environment overrides.
    // SAFETY: this is a valid option ID; no LLVM workers exist yet.
    unsafe { mold_mimalloc_sys::mi_option_set_default(4, 0) };
}
#[cfg(not(all(target_os = "linux", target_env = "gnu", target_feature = "crt-static")))]
mod driver;

fn main() {
    #[cfg(all(
        target_os = "linux",
        target_env = "gnu",
        not(target_feature = "crt-static")
    ))]
    configure_allocator();
    #[cfg(all(target_os = "linux", target_env = "gnu", target_feature = "crt-static"))]
    {
        eprintln!(
            "bald-wasm-lto must be dynamically linked to load LLVM; rebuild without crt-static"
        );
        std::process::exit(1);
    }
    #[cfg(not(all(target_os = "linux", target_env = "gnu", target_feature = "crt-static")))]
    driver::run(true);
}
