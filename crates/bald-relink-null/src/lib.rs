//! Compact correctness records made from a cold link's actual input ledger.
use bald_args_types::Args;
use bald_cache_session_config::Recovery;
use bald_env::CacheMode;
use bald_input_cache_format::recorded::RecordedCommand;
use bald_input_cache_state::{CacheSession, open_for_output};
use bald_input_format::InputFormat;
use bald_input_storage::LinkStorage;
use std::path::{Path, PathBuf};
pub mod publish;

pub fn path(cache: &Path) -> PathBuf {
    bald_input_cache_io::side_file(cache, ".null")
}

/// Select a prospective compact record; the backend owns its single full proof.
/// A declined proof switches to primary recording in the same invocation.
/// Unsupported changed inputs keep the primary recovery/learning path.
#[inline]
pub fn prefer<'a>(
    storage: &'a LinkStorage,
    primary: &mut Option<CacheSession<'a>>,
    args: &Args<'_>,
    format: InputFormat,
    paths: Option<&bald_cache_path_policy::CachePaths>,
    allow_broad: impl FnOnce(&CacheSession<'a>) -> bool,
) {
    if primary
        .as_ref()
        .and_then(CacheSession::loaded)
        .is_some_and(|loaded| loaded.recorded_command() == RecordedCommand::Unrecorded)
        && let Some((session, broad)) = select(storage, primary, args, format, paths)
        && (!broad || allow_broad(primary.as_ref().unwrap()))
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
) -> Option<(CacheSession<'a>, bool)> {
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
    if loaded.recorded_command() != RecordedCommand::Unrecorded {
        return None;
    }
    let arguments = main.arguments();
    let side = path(main.cache_path());
    let metadata = std::fs::metadata(&side).ok()?;
    if !metadata.is_file() || metadata.len() > (16 << 20) + 4096 {
        return None;
    }
    let session =
        open_for_output(storage, &CacheMode::Path(side), &args.common.output, arguments.args_hash(), 1, 0, true)?;
    let (work, lazy, broad) = prefilter(
        session.loaded()?,
        &args.common.output,
        session.arguments().args_hash(),
        paths,
        session.cache_path(),
    )?;
    Some((session.with_recovery(Recovery { path: main.cache_path().to_owned(), arguments, work, lazy }), broad))
}

fn prefilter(
    proof: &bald_input_cache_format::Loaded<'_>,
    output: &Path,
    arguments: u64,
    paths: Option<&bald_cache_path_policy::CachePaths>,
    compact: &Path,
) -> Option<(u64, bool, bool)> {
    // A compact proof records only the strict command.
    if !matches!(proof.recorded_command(), RecordedCommand::Strict(strict) if strict.get() == arguments)
        || !proof.index.is_empty()
        || proof.out_digest.is_none()
    {
        return None;
    }
    let mut notes = bald_input_cache_notes::DecodedCacheNotes::decode(proof.notes, proof.notes_off)?;
    if !(129..=65536).contains(&notes.counts.notes) {
        return None;
    }
    // Refuse changed generations cheaply before the full verifier. This
    // is only a prefilter; stamp-zero/racy files still require content proof.
    let mut work = (notes.counts.notes as u64).checked_mul(4096)?;
    let mut changed = Vec::new();
    for _ in 0..notes.counts.notes {
        let note = notes.cursor.next_note()?;
        work = work.checked_add(note.size)?;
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
            policy.check_opened(Path::new(note.path), None, Some(&metadata)).ok()?;
        }
        let time = bald_input_name::note_time(&metadata);
        if !metadata.is_file() || metadata.len() != note.size {
            return None;
        }
        if time.mtime_ns != note.mtime_ns || (note.stamp != 0 && time.stamp != note.stamp) {
            changed.push(note.path);
            if changed.len() > 128 {
                return None;
            }
        }
    }
    if !changed.is_empty() {
        // A link that ran LTO is reused only when nothing changed.
        for _ in 0..notes.counts.misses {
            if bald_input_cache_notes::null_only::is_marker(notes.cursor.next_path()?.path) {
                return None;
            }
        }
        let blueprint = bald_relink_lazy_layout::codec::load(compact, proof.generation, proof.args_hash)?;
        if changed.iter().any(|name| !blueprint.records.contains_key(*name)) {
            return None;
        }
    }
    let (metadata, identity) = bald_input_cache_io::stat_path(output)?;
    if !metadata.is_file() || !bald_input_cache_io::is_loaded_output(proof, &metadata, identity, false) {
        return None;
    }
    Some((work, !changed.is_empty(), changed.len() >= 128))
}
