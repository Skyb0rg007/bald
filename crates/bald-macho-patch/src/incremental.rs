//! Reuse a proven plain-byte plan without rebuilding incremental tables.
use crate::patch::{PatchRequest, commit};
use bald_fast_relink_plan::ForeignChanges;
use bald_macho_incr_state::{ObjectNames, StateView};

/// `None` declines without writing: structural edits keep the general placer.
/// Once publication starts, any error is returned to the driver for a full link.
/// `declined` receives the snapshot the proof decoded, unchanged, when it
/// declines before changing it.
pub fn patch(
    request: &PatchRequest<'_, '_, '_>,
    changes: &ForeignChanges,
    state: &ObjectNames<'_>,
    declined: &mut Option<Box<bald_macho_patch_snapshot::Snapshot>>,
) -> Option<Result<(), String>> {
    if !changes.files.iter().any(|input| input.data.len() >= 1 << 20) {
        return None;
    }
    let cache = request.cache.cache_path()?;
    let plan =
        match bald_macho_patch_proof::prove_or_return(request.context, cache, request.output, changes, true, None) {
            Ok(plan) => plan,
            Err((_, snapshot)) => {
                *declined = snapshot;
                return None;
            }
        };
    // Atom coordinates in the state stay identical only when the ordinary
    // proof preserved the complete input and output structure. Objects
    // keep their names but for renames, which keep their lengths: rustc's
    // codegen units, renamed each session, and their archives.
    if plan.snapshot.uuid != state.uuid {
        return None;
    }
    let (paths, members) = &plan.renamed;
    let (paths, members) = (by_old(paths), by_old(members));
    let rename = |name: &str| {
        // A member's new name, under its archive's old path; then the path,
        // a whole input's or an archive's before its member.
        let member = members.get(name).copied().unwrap_or(name);
        let path = |path: &str| paths.get(path).copied();
        let moved = path(member).map(str::to_owned).or_else(|| {
            let (archive, rest) = member.split_once('(')?;
            path(archive).map(|new| format!("{new}({rest}"))
        });
        moved.or_else(|| (member != name).then(|| member.to_owned()))
    };
    let renamed: rustc_hash::FxHashMap<String, String> =
        (state.names.iter()).filter_map(|&name| Some((name.to_owned(), rename(name)?))).collect();
    // The state is renamed in place, after the link: it is large.
    if renamed.iter().any(|(old, new)| old.len() != new.len()) {
        return None;
    }
    let (old_uuid, uuid) = (state.uuid, plan.uuid);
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
                    let next = bald_input_cache_io::read_regular(&state_path).ok().and_then(|bytes| {
                        let state = StateView::parse(&bytes).filter(|state| state.uuid == old_uuid)?;
                        state.encode_renamed(uuid, |name| renamed.get(name).cloned())
                    });
                    let written = next.is_some_and(|next| {
                        bald_atomic_write::replace_with(&state_path, |file| file.write_all(&next)).is_ok()
                    });
                    if !written {
                        let _ = std::fs::remove_file(&state_path);
                    }
                },
            );
        });
    }
    Some(result)
}

/// Each old name's new one: the first pair's, as a search finds it.
fn by_old(pairs: &[(String, String)]) -> rustc_hash::FxHashMap<&str, &str> {
    (pairs.iter()).rev().map(|(old, new)| (old.as_str(), new.as_str())).collect()
}
