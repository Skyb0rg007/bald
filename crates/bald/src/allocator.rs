//! Process-owned mimalloc policy; embedded libraries do not change it.

#[cfg(target_arch = "x86_64")]
mod initial;

/// Whether the startup constructor turned transparent huge pages off.
static STARTUP_THP_OFF: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Runs before Rust's runtime makes its first allocation. That allocation
/// would otherwise fault mimalloc's first arena block in as one huge page,
/// which the fork-mode link child then copies 4 KiB at a time as it writes
/// to it. `configure` restores huge pages for everything allocated later.
extern "C" fn small_startup_pages() {
    // malloc is also used before Rust starts. Its first mimalloc arena must
    // leave room for the bump region, inputs and worker stacks under RLIMIT_AS.
    // Option 23 is arena_reserve (KiB) in the pinned mimalloc 2.3.2 header.
    // Preserve smaller user settings and leave unlimited processes unchanged.
    let mut limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: getrlimit and these mimalloc option operations allocate nothing;
    // no worker exists and no arena has been reserved by Rust startup yet.
    unsafe {
        if libc::getrlimit(libc::RLIMIT_AS, &mut limit) == 0 && limit.rlim_cur != libc::RLIM_INFINITY {
            let arena = mold_mimalloc_sys::mi_option_get(23);
            let budget = libc::c_long::try_from(limit.rlim_cur / (4 * 1024)).unwrap_or(libc::c_long::MAX);
            if arena > budget {
                mold_mimalloc_sys::mi_option_set(23, budget);
            }
        }
    }
    // SAFETY: plain prctl calls on this process; no memory is touched.
    unsafe {
        if libc::prctl(libc::PR_GET_THP_DISABLE, 0, 0, 0, 0) == 0
            && std::env::var_os("MIMALLOC_ALLOW_THP").is_none()
            && libc::prctl(libc::PR_SET_THP_DISABLE, 1, 0, 0, 0) == 0
        {
            STARTUP_THP_OFF.store(true, std::sync::atomic::Ordering::Relaxed);
        }
    }
}
#[used]
#[unsafe(link_section = ".init_array")]
static SMALL_STARTUP_PAGES: extern "C" fn() = small_startup_pages;

pub fn configure() {
    if STARTUP_THP_OFF.load(std::sync::atomic::Ordering::Relaxed) {
        // SAFETY: re-enables what the startup constructor disabled.
        unsafe { libc::prctl(libc::PR_SET_THP_DISABLE, 0, 0, 0, 0) };
    }
    // Option 4 is arena_eager_commit in the pinned mimalloc 2.3.2 header.
    // Future arenas commit on demand; Rust startup already committed the first.
    // set_default preserves explicit MIMALLOC_* environment overrides.
    // SAFETY: this is a valid option ID; no link workers exist yet.
    unsafe { mold_mimalloc_sys::mi_option_set_default(4, 0) };
    #[cfg(target_arch = "x86_64")]
    bald_memory_advice::process_heap::install_deferrer(initial::defer);
}
