//! Standalone Mach-O linker process.

#[global_allocator]
static GLOBAL: bald_bumpalloc::Bump = bald_bumpalloc::Bump;

fn main() {
    bald_native_process::main(bald_macho_frontend::link, None);
}
