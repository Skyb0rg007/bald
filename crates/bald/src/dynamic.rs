//! Dynamic companion for shared plugins requested by the static frontend.
#[global_allocator]
static GLOBAL: bald_bumpalloc::Bump = bald_bumpalloc::Bump;

fn main() {
    #[cfg(all(target_os = "linux", target_env = "gnu", target_feature = "crt-static"))]
    bald_native_process::configure_static_companion_guard();
    bald_native_process::main_dynamic(bald::link, Some(bald_wasm::run_one_shot));
}
