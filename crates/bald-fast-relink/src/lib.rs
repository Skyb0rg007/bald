//! Warm-relink cache entry points shared by linker backends.

use anyhow::Result;
use bald_args_types as args;
use bald_input_cache as cache;
use bald_output as output;
use bald_timing::Timer;

/// Finish a null/patch verdict, or return `None` when a full link is needed.
pub fn complete_fast_relink(
    verdict: cache::FastVerdict,
    args: &args::Args,
    timer: &mut Timer,
) -> Option<Result<()>> {
    match verdict {
        cache::FastVerdict::Null => {
            cache::mark_recent_fast_relink();
            timer.phase("null-link");
            Some(Ok(()))
        }
        cache::FastVerdict::Patch(plan) => match output::patch_output(&args.output, &plan) {
            Ok(()) => {
                cache::commit_patch(&plan);
                cache::mark_recent_fast_relink();
                timer.phase("patch-link");
                Some(Ok(()))
            }
            Err(error) => {
                cache::cancel_fast_relink();
                if args.stats {
                    eprintln!("bald: patch fell back to full link: {error}");
                }
                None
            }
        },
        cache::FastVerdict::Full => None,
    }
}

pub fn direct_input_paths(args: &args::Args) -> impl Iterator<Item = &'static str> + '_ {
    args.inputs
        .iter()
        .filter_map(|input| match (&input.kind, input.direct) {
            (args::InputKind::File(path), true) => Some(*path),
            _ => None,
        })
}

pub fn cached_fast_relink(args: &args::Args) -> cache::FastVerdict {
    cache::fast_relink(&|| direct_input_paths(args).collect())
}
