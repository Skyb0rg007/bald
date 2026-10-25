mod support;

#[global_allocator]
static GLOBAL: bald_bumpalloc::Bump = bald_bumpalloc::Bump;

fn main() {
    support::run();
}
