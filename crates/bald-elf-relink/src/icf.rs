//! Writable-data payload edits preserve every ELF folding candidate.
use bald_fast_relink_plan::FastPatchPlan;

pub fn unchanged(plan: &FastPatchPlan) -> bool {
    plan.output
        .files
        .iter()
        .all(|file| file.symsize_commits.is_empty() && file.facts().icf_data_only())
}
