//! Compact input-arena sizing before a link starts its workers.

use bald_args_common::{Input, InputKind};
use bald_elf_estimate::InputEstimate;
use bald_pool_policy::PRODUCTION as POOL_POLICY;

/// Reuse compact first blocks for small RISC-V links and wide pools whose
/// estimated input bytes fit the aggregate first-block budget. Pricing only
/// total bytes makes many lightly loaded workers fault whole huge pages.
/// Substantial per-worker inputs retain the ordinary huge-page arena;
/// compiler-driver DSO links retain the correction for nominal `-l` sizes.
pub fn riscv_arena_seed(
    storage: &bald_input_storage::LinkStorage,
    inputs: &[Input<'_>],
    estimate: InputEstimate,
    workers: usize,
) -> Option<bald_input_storage::CompactArenaSeed> {
    const FIRST_BLOCK: usize = 512 * 1024;
    if estimate.small_dynamic_link
        || estimate.bytes.is_some_and(|bytes| {
            let policy = bald_performance_policy::estimate::PRODUCTION;
            // Below the early-return threshold and metadata-probe cap,
            // the estimate includes every input. Remove its nominal DSO
            // search allowance before sizing actual first-block storage.
            // Truncated estimates remain conservatively unadjusted.
            let allowance =
                if !POOL_POLICY.is_byte_large(bytes) && inputs.len() <= policy.max_stats() {
                    inputs
                        .iter()
                        .filter(|input| {
                            matches!(input.kind, InputKind::Lib(_) | InputKind::Framework(_))
                                && !input.link_static
                                && !input.whole_archive
                        })
                        .count() as u64
                        * policy.nominal_library_bytes()
                } else {
                    0
                };
            let bytes = bytes.saturating_sub(allowance);
            POOL_POLICY.is_small_link(bytes)
                || bytes <= (workers as u64).saturating_mul(FIRST_BLOCK as u64)
        })
    {
        bald_input_storage::CompactArenaSeed::reserve_with_block(
            storage.clone(),
            workers,
            FIRST_BLOCK,
        )
    } else {
        None
    }
}
