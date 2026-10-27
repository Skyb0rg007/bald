//! The re-placing ELF patch in a relink (`docs/elf-incremental.md`): which
//! objects changed, where they are in the image now, and the commit.

mod complete;
mod old;
mod unchanged;

use bald_args_elf::{LinkArgs, OutputKind};
use bald_elf_replace::{Changed, Options};
use bald_elf_replace_object::Object;
use bald_elf_replace_state::State;
use bald_fast_relink_plan::{FastRelinkMiss, FastVerdict, ForeignChanges, ForeignVerdict};
use bald_input_cache_state::{CacheCommit, CacheRead};
use bald_input_load::InputContext;
use std::os::unix::fs::FileExt as _;

/// A relink the re-placing patch may take, with its changed inputs.
pub struct Attempt {
    changes: ForeignChanges,
    gc: bool,
    relax: bool,
}

fn state_path(cache: &std::path::Path) -> std::path::PathBuf {
    bald_input_cache_io::side_file(cache, ".elf-replace")
}

/// The state the last re-placing patch left, if it describes this cache's
/// output.
fn load_state(cache: CacheRead<'_>) -> Option<State> {
    let loaded = cache.loaded()?;
    let bytes = std::fs::read(state_path(cache.cache_path()?)).ok()?;
    State::decode(&bytes).filter(|state| {
        state.generation == loaded.generation && state.output_size == loaded.out_size
    })
}

/// Whether a re-placing patch changed the output since its full link: the
/// in-place patch's records then describe another image.
pub fn active(cache: CacheRead<'_>) -> bool {
    load_state(cache).is_some()
}

/// The relink's changed inputs, if the in-place patch declined in a way the
/// re-placing patch may handle; else why not, when it is worth saying.
pub fn prepare(
    context: &InputContext<'_>,
    args: &LinkArgs<'_, '_>,
    verdict: &FastVerdict,
) -> Result<Attempt, Option<String>> {
    let elf = args.elf;
    let FastVerdict::Full(miss) = verdict else {
        return Err(None);
    };
    if !elf.linking.incremental {
        return Err(None);
    }
    if !matches!(
        miss,
        FastRelinkMiss::PatchProofFailed
            | FastRelinkMiss::InspectionBytePolicy { .. }
            | FastRelinkMiss::InspectionFilePolicy { .. }
            | FastRelinkMiss::ResizeCountPolicy { .. }
    ) {
        return Err(Some(format!("the relink needs a full link ({miss:?})")));
    }
    if !matches!(elf.output_kind, OutputKind::Executable | OutputKind::Pie)
        || elf.script.script_sections.is_some()
        || elf.optimization.emit_relocs
        || args.common.map_file.is_some()
        || args.common.icf != bald_args_common::IcfArg::None
    {
        return Err(Some(
            "its output kind, script, map or ICF is not re-placed".into(),
        ));
    }
    match bald_fast_relink_probe::cached_foreign_relink(
        context.cache_read(),
        &args.common.inputs,
        None,
    ) {
        ForeignVerdict::Changed(changes) => Ok(Attempt {
            changes,
            gc: elf.layout.gc_sections,
            relax: elf.optimization.relax,
        }),
        ForeignVerdict::Full(miss) => Err(Some(format!("its changed inputs: {miss:?}"))),
        ForeignVerdict::Null(_) => Err(None),
    }
}

/// Patch the output and commit, or say why the link must run in full.
pub fn run(
    attempt: &Attempt,
    cache: CacheCommit<'_>,
    output: &std::path::Path,
    transaction: &bald_output_io::OutputTransaction,
    timer: &mut bald_timing::Timer,
) -> Result<(), String> {
    timer.phase("replace-prove");
    let read = cache.read();
    let loaded = read.loaded().ok_or("the cache is unreadable")?;
    let cache_path = read.cache_path().ok_or("no relink cache")?;
    let state = load_state(read);
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(output)
        .map_err(|_| "the output cannot be opened")?;
    // SAFETY: the output, whose identity the relink proof checked; the
    // patch reads it before it writes anything.
    let map = unsafe { memmap2::Mmap::map(&file) }.map_err(|_| "the output cannot be mapped")?;
    let image: &[u8] = &map;
    let inputs = old::changed_objects(loaded, image, state.as_ref(), &attempt.changes)?;
    timer.phase("replace-inputs");
    let mut changed = Vec::with_capacity(inputs.len());
    for input in inputs {
        changed.push(Changed {
            key: input.key,
            hash: input.hash,
            object: Object::parse(input.data)?,
            old: input.old,
        });
    }
    let shelf = unchanged::Shelf::new(loaded, &attempt.changes, state.as_ref());
    let parsed = bald_elf_replace_image::Image::parse(image)?;
    let (changed, unused) = complete::complete(loaded, &parsed, state.as_ref(), changed, &shelf)?;
    timer.phase("replace-scan");
    let options = Options {
        gc: attempt.gc,
        relax: attempt.relax,
        unused,
    };
    let patched =
        bald_elf_replace::patch(image, state.clone(), &changed, &options, loaded.generation)?;
    timer.phase("replace-plan");
    drop(changed);
    drop(map);
    bald_output_io::stage_for_patch(
        output,
        &file,
        transaction,
        bald_output_io::OutputMode::Executable,
    )
    .map_err(|error| error.to_string())?;
    let mut dirty = Vec::with_capacity(patched.writes.bytes.len());
    let written = (|| -> std::io::Result<()> {
        file.set_len(patched.length)?;
        let mut buffer = vec![0; 4 << 20];
        for &(from, to, length) in &patched.writes.copies {
            let mut done = 0;
            while done < length {
                let chunk = &mut buffer[..(length - done).min(4 << 20) as usize];
                file.read_exact_at(chunk, from + done)?;
                file.write_all_at(chunk, to + done)?;
                done += chunk.len() as u64;
            }
            dirty.push(to as usize..(to + length) as usize);
        }
        for (offset, bytes) in &patched.writes.bytes {
            file.write_all_at(bytes, *offset)?;
            dirty.push(*offset as usize..*offset as usize + bytes.len());
        }
        if let Some((at, len)) = patched.build_id {
            // SAFETY: the staged output this process alone writes.
            let mut map = unsafe { memmap2::MmapMut::map_mut(&file) }?;
            let field = at as usize..at as usize + len;
            map[field.clone()].fill(0);
            let digest = bald_output_patch::build_id_bytes(&map, len);
            map[field.clone()].copy_from_slice(&digest);
            dirty.push(field);
        }
        Ok(())
    })();
    if written.is_err() || transaction.publish().is_err() {
        let _ = transaction.discard(output);
        return Err("the patched output could not be written".into());
    }
    timer.phase("replace-write");
    bald_fast_relink_commit::commit_foreign(cache, &attempt.changes, &dirty);
    let saved = state_path(cache_path);
    let temporary = bald_input_cache_io::side_file(cache_path, ".elf-replace.tmp");
    if std::fs::write(&temporary, patched.state.encode()).is_err()
        || std::fs::rename(&temporary, &saved).is_err()
    {
        let _ = std::fs::remove_file(&saved);
    }
    bald_input_cache_state::set_recent_fast_relink_best_effort(cache, true);
    timer.phase("replace-link");
    Ok(())
}
