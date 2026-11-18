//! An in-place patch of an image that re-placing patches have changed.
//!
//! The in-place patch's records are of the image its full link wrote. A
//! re-placing patch moves the objects it lays out again, and the tables
//! that describe them: the symbol table, the unwind records, the debug
//! sections. What it leaves where the link put it is every other object's
//! loaded sections. So an edit of such an object that only changes bytes
//! of those, each section the size it was and its relocations the ones it
//! had, is still patched where the object is; any other is re-placed, as
//! every edit was once one patch had been (a changed constant in a shared
//! library of RocksDB: 112 ms, which a link that re-places nothing patches
//! in 14).
use bald_fast_relink_plan::FastPatchPlan;
use bald_input_cache_patch::PatchMode;
use bald_input_cache_state::CacheRead;

/// The most bytes of changed inputs such a patch is looked for in: the
/// proof of one fingerprints them all, which for a rebuilt library is
/// every member (20 to 30 ms of a 45 ms patch of an optimized RocksDB),
/// and it is an object or two that an edit of this kind changes.
pub(crate) const MOST: u64 = 8 << 20;

/// Whether `plan` writes only what no re-placing patch has moved.
pub(crate) fn holds(cache: CacheRead<'_>, plan: &FastPatchPlan) -> bool {
    let output = &plan.output;
    let plain = output.metadata.is_none()
        && output.originals.is_empty()
        && output.repairs.is_empty()
        && output.code_rewrites.is_empty()
        && plan.cache.rename.is_none()
        && !plan.cache.output_restored
        && !output.changes_debug_sections();
    let bytes_only = |file: &bald_input_cache_patch::PatchFile| {
        file.protected_tails.is_empty()
            && file.route_changes.is_empty()
            && file.member_drifts.is_none()
            && file.key_renames.is_empty()
            && file.symsize_commits.is_empty()
            && !file.branches_changed
            && !file.symbol_sizes_changed
            && file.secs.iter().all(|section| matches!(section.mode, PatchMode::Window { .. } | PatchMode::Gaps { .. }))
    };
    if !plain || !output.files.iter().all(bytes_only) {
        return false;
    }
    // None of the objects is one a patch laid out again, or added to.
    let Some((loaded, path)) = cache.loaded().zip(cache.cache_path()) else {
        return false;
    };
    let state = bald_elf_replace_state::beside(path);
    match bald_elf_replace_state::State::read_matching(&state, &loaded.generation, loaded.out_size) {
        Ok(Some(state)) => output.files.iter().all(|file| {
            let key = bald_elf_replace_old::stable(&file.path);
            state.objects.iter().all(|object| object.key != key)
        }),
        Ok(None) | Err(_) => false,
    }
}
