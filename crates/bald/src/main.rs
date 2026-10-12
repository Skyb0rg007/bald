//! Universal linker process, including the WebAssembly frontend.

#[global_allocator]
static GLOBAL: bald_bumpalloc::Bump = bald_bumpalloc::Bump;

fn main() {
    #[cfg(any(
        bald_static_pie,
        all(target_os = "linux", target_env = "gnu", target_feature = "crt-static")
    ))]
    bald_native_process::configure_static_loader_host();
    bald_native_process::main(bald::link, Some(bald_wasm::run_one_shot));
}
