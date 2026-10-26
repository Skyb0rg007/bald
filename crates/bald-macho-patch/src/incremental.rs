//! Reuse a proven plain-byte plan without rebuilding incremental tables.
use crate::patch::{PatchRequest, commit};
use bald_fast_relink_plan::ForeignChanges;
use bald_macho_incr_state::StateView;

/// `None` declines without writing: structural edits keep the general placer.
/// Once publication starts, any error is returned to the driver for a full link.
pub fn patch(
    request: &PatchRequest<'_, '_, '_>,
    changes: &ForeignChanges,
    state: &StateView<'_>,
) -> Option<Result<(), String>> {
    if !changes
        .files
        .iter()
        .any(|input| input.data.len() >= 1 << 20)
    {
        return None;
    }
    let cache = request.cache.cache_path()?;
    let plan =
        bald_macho_patch_proof::prove(request.context, cache, request.output, changes, true, None)
            .ok()?;
    // Names and atom coordinates in the state stay identical only when the
    // ordinary proof preserved the complete input and output structure.
    if plan.renamed || plan.snapshot.uuid != state.uuid {
        return None;
    }
    let next = state.encode_with_uuid(plan.uuid);
    let result = commit(request, changes, plan);
    if result.is_ok() {
        let (output, cache) = (request.output.to_owned(), cache.to_owned());
        let state_path = bald_macho_incr_state::path_beside(&cache);
        request.context.defer(move |context| {
            use std::io::Write as _;
            bald_output_clone::cleanup::with_retention(
                context.mac_cleanup_executor(),
                || bald_output_retain::retain(&output, &cache),
                || {
                    if bald_atomic_write::replace_with(&state_path, |file| file.write_all(&next))
                        .is_err()
                    {
                        let _ = std::fs::remove_file(&state_path);
                    }
                },
            );
        });
    }
    Some(result)
}
