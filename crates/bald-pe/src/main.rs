//! Standalone PE/COFF linker process.

#[global_allocator]
static GLOBAL: bald_bumpalloc::Bump = bald_bumpalloc::Bump;

fn main() {
    bald_native_process::main(bald_pe_frontend::link, None);
}
