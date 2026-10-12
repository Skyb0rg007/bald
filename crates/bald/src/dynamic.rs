//! Dynamic companion for shared plugins requested by the static frontend.
#[global_allocator]
static GLOBAL: bald_bumpalloc::Bump = bald_bumpalloc::Bump;

fn main() {
    bald_native_process::main_dynamic(bald::link, Some(bald_wasm::run_one_shot));
}
