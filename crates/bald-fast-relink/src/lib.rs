//! Warm-relink cache entry points shared by linker backends.

use anyhow::Result;
use bald_fast_relink_commit as commit;
use bald_input_cache_state::CacheCommit;
use bald_output_io::OutputTransaction;
use bald_output_patch::patch_output;
use bald_timing::Timer;

use bald_fast_relink_plan::FastVerdict;

/// Finish a null/patch verdict, or return `None` when a full link is needed.
pub fn complete_fast_relink(
    cache: CacheCommit<'_>,
    verdict: FastVerdict,
    output_path: &std::path::Path,
    output_transaction: &OutputTransaction,
    stats: bool,
    timer: &mut Timer,
) -> Option<Result<()>> {
    match verdict {
        FastVerdict::Null(plan) => {
            let result = commit::commit_null(cache, &plan).map_err(Into::into);
            if result.is_ok() {
                bald_input_cache_state::set_recent_fast_relink_best_effort(cache, true);
                timer.phase("null-link");
            }
            Some(result)
        }
        FastVerdict::Patch(plan) => {
            match patch_output(output_path, &plan.output, output_transaction) {
                Ok(()) => {
                    commit::commit_patch(cache, &plan);
                    bald_input_cache_state::set_recent_fast_relink_best_effort(cache, true);
                    timer.phase("patch-link");
                    Some(Ok(()))
                }
                Err(error) => {
                    if stats {
                        eprintln!("bald: patch fell back to full link: {error}");
                    }
                    None
                }
            }
        }
        FastVerdict::Full(reason) => {
            if stats {
                eprintln!("bald: fast relink fell back to full link: {reason}");
            }
            None
        }
    }
}
