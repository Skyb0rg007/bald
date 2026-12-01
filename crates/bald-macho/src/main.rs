#[global_allocator]
static GLOBAL: bald_bumpalloc::Bump = bald_bumpalloc::Bump;

fn main() {
    bald_native_process::main_with_version(env!("CARGO_PKG_VERSION"), bald_macho_frontend::link, None);
}
