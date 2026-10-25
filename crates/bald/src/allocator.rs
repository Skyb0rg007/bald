//! Process-owned mimalloc policy; embedded libraries do not change it.

#[cfg(target_arch = "x86_64")]
mod initial;

pub fn configure() {
    // Option 4 is arena_eager_commit in the pinned mimalloc 2.3.2 header.
    // Future arenas commit on demand; Rust startup already committed the first.
    // set_default preserves explicit MIMALLOC_* environment overrides.
    // SAFETY: this is a valid option ID; no link workers exist yet.
    unsafe { mold_mimalloc_sys::mi_option_set_default(4, 0) };
    #[cfg(target_arch = "x86_64")]
    bald_memory_advice::process_heap::install_deferrer(initial::defer);
}
