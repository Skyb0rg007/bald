//! Compact correctness records made from a cold link's actual input ledger.
use bald_args_types::Args;
use bald_env::CacheMode;
use bald_fast_relink_plan::FastVerdict;
use bald_input_cache_state::{CacheHandles, CacheSession, open_for_output};
use bald_input_format::InputFormat;
use bald_input_storage::LinkStorage;
use std::path::{Path, PathBuf};
pub mod publish;

pub fn path(cache: &Path) -> PathBuf {
    bald_input_cache_io::side_file(cache, ".null")
}

/// Select the compact record only after a complete read-only null proof.
/// The backend repeats that proof and owns its ordinary transactional commit.
/// Changed inputs keep the primary cache and its recovery/learning path.
#[inline]
pub fn prefer<'a>(
    storage: &'a LinkStorage,
    primary: &mut Option<CacheSession<'a>>,
    args: &Args<'_>,
    format: InputFormat,
    paths: Option<&bald_cache_path_policy::CachePaths>,
) {
    if primary
        .as_ref()
        .and_then(CacheSession::loaded)
        .is_some_and(|loaded| loaded.args_hash == 0 && loaded.rename_args_hash == 0)
        && let Some(session) = select(storage, primary, args, format, paths)
    {
        *primary = Some(session);
    }
}

#[cold]
fn select<'a>(
    storage: &'a LinkStorage,
    primary: &Option<CacheSession<'a>>,
    args: &Args<'_>,
    format: InputFormat,
    paths: Option<&bald_cache_path_policy::CachePaths>,
) -> Option<CacheSession<'a>> {
    if !cfg!(unix)
        || format != InputFormat::Elf
        || !args.elf.linking.incremental
        || args.common.chroot.is_some()
        || args.common.map_file.is_some()
        || bald_driver_reports::reports_reading_inputs(args)
    {
        return None;
    }
    let main = primary.as_ref()?;
    let loaded = main.loaded()?;
    if loaded.args_hash != 0 || loaded.rename_args_hash != 0 {
        return None;
    }
    let arguments = main.arguments();
    let side = path(main.cache_path());
    let metadata = std::fs::metadata(&side).ok()?;
    if !metadata.is_file() || metadata.len() > (16 << 20) + 4096 {
        return None;
    }
    let expected = prove(
        storage,
        &side,
        &args.common.output,
        arguments.args_hash(),
        paths,
    )?;
    let session = open_for_output(
        storage,
        &CacheMode::Path(side),
        &args.common.output,
        arguments.args_hash(),
        1,
        0,
        false,
    )?;
    (session.loaded()?.file == expected).then_some(session)
}

fn prove(
    storage: &LinkStorage,
    side: &Path,
    output: &Path,
    arguments: u64,
    paths: Option<&bald_cache_path_policy::CachePaths>,
) -> Option<bald_input_name::MetadataIdentity> {
    let session = open_for_output(
        storage,
        &CacheMode::Path(side.to_owned()),
        output,
        arguments,
        1,
        0,
        false,
    )?;
    let handles = CacheHandles::new(Some(&session));
    let proof = handles.commit().read().loaded()?;
    if !proof.index.is_empty()
        || proof.args_hash == 0
        || proof.rename_args_hash != 0
        || proof.out_digest.is_none()
    {
        return None;
    }
    let mut notes =
        bald_input_cache_notes::DecodedCacheNotes::decode(proof.notes, proof.notes_off)?;
    if !(129..=65536).contains(&notes.counts.notes) {
        return None;
    }
    // Refuse changed generations cheaply before the full verifier. This
    // is only a prefilter; stamp-zero/racy files still require content proof.
    for _ in 0..notes.counts.notes {
        let note = notes.cursor.next_note()?;
        let mut metadata = std::fs::symlink_metadata(note.path).ok()?;
        if let Some(policy) = paths {
            policy.check(Path::new(note.path)).ok()?;
        }
        if metadata.file_type().is_symlink() {
            if let Some(policy) = paths {
                policy.check(&std::fs::canonicalize(note.path).ok()?).ok()?;
            }
            metadata = std::fs::metadata(note.path).ok()?;
        }
        if let Some(policy) = paths {
            policy
                .check_opened(Path::new(note.path), None, Some(&metadata))
                .ok()?;
        }
        let time = bald_input_name::note_time(&metadata);
        if !metadata.is_file()
            || metadata.len() != note.size
            || time.mtime_ns != note.mtime_ns
            || (note.stamp != 0 && time.stamp != note.stamp)
        {
            return None;
        }
    }
    let (metadata, identity) = bald_input_cache_io::stat_path(output)?;
    if !metadata.is_file()
        || !bald_input_cache_io::is_loaded_output(proof, &metadata, identity, false)
    {
        return None;
    }
    if !matches!(
        bald_fast_relink_cache::fast_relink(handles.commit().read(), &Vec::new),
        FastVerdict::Null(_)
    ) {
        return None;
    }
    Some(proof.file)
}
