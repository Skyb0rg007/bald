//! Universal dynamically linked process, including LLVM and linker plugins.
#[cfg(all(target_os = "linux", target_env = "gnu", not(target_feature = "crt-static")))]
mod allocator;

// The binary calls no bald-lib item; the dependency carries the `lto` feature
// to bald-lto and bald-wasm-lib.
use bald_lib as _;

#[global_allocator]
static GLOBAL: bald_bumpalloc::Bump = bald_bumpalloc::Bump;

fn main() {
    #[cfg(all(target_os = "linux", target_env = "gnu", not(target_feature = "crt-static")))]
    allocator::configure();
    #[cfg(all(target_os = "linux", target_env = "gnu", target_feature = "crt-static"))]
    bald_native_process::configure_static_loader_guard();
    bald_native_process::main(bald_native_dispatch::link, Some(bald_wasm_frontend::run_one_shot));
}
