//! Universal linker process, including the WebAssembly frontend.

#[global_allocator]
static GLOBAL: bald_bumpalloc::Bump = bald_bumpalloc::Bump;

fn main() {
    bald_native_process::main(bald::link, Some(bald_wasm::run_one_shot));
}
