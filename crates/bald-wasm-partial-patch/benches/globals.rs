mod expressions;

#[global_allocator]
static GLOBAL: bald_bumpalloc::Bump = bald_bumpalloc::Bump;

fn main() {
    #[cfg(all(
        target_os = "linux",
        target_env = "gnu",
        not(target_feature = "crt-static")
    ))]
    // SAFETY: option 4 is arena_eager_commit, matching the CLI entry point.
    unsafe {
        mold_mimalloc_sys::mi_option_set_default(4, 0)
    };
    bald_bumpalloc::configure_one_shot_process();
    bald_bumpalloc::prefer_huge_pages();
    expressions::run();
}
