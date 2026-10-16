//! Dynamic companion for shared plugins requested by the static frontend.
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

#[global_allocator]
static GLOBAL: bald_bumpalloc::Bump = bald_bumpalloc::Bump;

fn main() {
    #[cfg(all(
        target_os = "linux",
        target_env = "gnu",
        not(target_feature = "crt-static")
    ))]
    configure_allocator();
    #[cfg(all(target_os = "linux", target_env = "gnu", target_feature = "crt-static"))]
    bald_native_process::configure_static_companion_guard();
    bald_native_process::main_dynamic(bald::link, Some(bald_wasm::run_one_shot));
}
