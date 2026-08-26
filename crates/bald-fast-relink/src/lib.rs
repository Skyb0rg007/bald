//! Warm-relink cache entry points shared by linker backends.

use anyhow::Result;
use bald_fast_relink_commit as commit;
use bald_input_cache_state::CacheRef;
use bald_output as output;
use bald_timing::Timer;

pub use bald_fast_relink_cache::recent_fast_relink;
pub use bald_fast_relink_probe::{FastVerdict, cached_fast_relink, direct_input_paths};

/// Finish a null/patch verdict, or return `None` when a full link is needed.
pub fn complete_fast_relink(
    cache: CacheRef<'_>,
    verdict: FastVerdict,
    output_path: &std::path::Path,
    stats: bool,
    timer: &mut Timer,
) -> Option<Result<()>> {
    match verdict {
        FastVerdict::Null(plan) => {
            commit::commit_null(cache, &plan);
            commit::mark_recent_fast_relink(cache);
            timer.phase("null-link");
            Some(Ok(()))
        }
        FastVerdict::Patch(plan) => match output::patch_output(output_path, &plan.output) {
            Ok(()) => {
                commit::commit_patch(cache, &plan);
                commit::mark_recent_fast_relink(cache);
                timer.phase("patch-link");
                Some(Ok(()))
            }
            Err(error) => {
                if stats {
                    eprintln!("bald: patch fell back to full link: {error}");
                }
                None
            }
        },
        FastVerdict::Full => None,
    }
}
