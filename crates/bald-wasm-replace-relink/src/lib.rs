//! Where a WebAssembly link tries a re-placing patch (`bald_wasm_replace`),
//! and how it records what one needs and commits one.
mod inputs;

use bald_wasm_replace_state::State;
use hashbrown::HashSet;

/// Re-place the codegen units rustc moved, when the proof refused for
/// them alone; whether it did. Every `--incremental` link leaves its churn
/// record (`bald_elf_replace_churn`) for the next.
pub fn after_churn<'a>(
    cache: bald_input_cache_state::CacheCommit<'_>,
    opts: &bald_wasm_options::Options,
    verdict: &bald_fast_relink_plan::ForeignVerdict,
    current: &dyn Fn() -> Vec<&'a str>,
) -> bool {
    let previous = opts.incremental.then(|| bald_elf_replace_churn::exchange(cache.read())).flatten();
    use bald_fast_relink_plan::FastRelinkMiss::{CommandChanged, ManifestRejected};
    let churned = matches!(verdict, bald_fast_relink_plan::ForeignVerdict::Full(CommandChanged | ManifestRejected));
    if !churned || !opts.incremental {
        return false;
    }
    let replaced = bald_elf_replace_churn::churned_paths(cache.read(), previous, current())
        .and_then(|changes| relink(cache, opts, &changes, (false, current)));
    report(opts, replaced)
}

/// Re-place changed inputs an in-place patch declined: rustc's codegen
/// units, or any input of an image a re-placing patch wrote, which only
/// another can follow. Other edits to an image a full link wrote take the
/// byte-identical paths. Whether it did.
pub fn after_decline<'a>(
    cache: bald_input_cache_state::CacheCommit<'_>,
    opts: &bald_wasm_options::Options,
    changes: &bald_fast_relink_plan::ForeignChanges,
    current: &dyn Fn() -> Vec<&'a str>,
) -> bool {
    // rustc's codegen units alone take a layout of their own, as when they
    // churn; anything else keeps an image a full link wrote byte-identical.
    let units = changes.files.iter().all(|f| f.path.ends_with(".rcgu.o"));
    opts.incremental && report(opts, relink(cache, opts, changes, (!units, current)))
}

fn report(opts: &bald_wasm_options::Options, result: Result<(), String>) -> bool {
    match result {
        Ok(()) => true,
        Err(why) => {
            if opts.stats {
                eprintln!("bald: re-place declined: {why}");
            }
            false
        }
    }
}

/// After a full link's cache is stored: the snapshot an in-place patch
/// starts from and the state a re-placing one does, from where the link put
/// each input (`placed`) and where its data ends; or neither, since an old
/// one describes another output.
pub fn record(
    opts: &bald_wasm_options::Options,
    cache_path: &std::path::Path,
    files: &[bald_wasm_incr_snapshot::record::InputFile<'_>],
    placed: Option<(Vec<bald_wasm_incr_snapshot::record::Placed>, u64)>,
) {
    let (mut placed, data_end) = placed.map_or((None, 0), |(placed, end)| (Some(placed), end));
    let path = bald_wasm_incr_snapshot::path_beside(cache_path);
    let take = |p: &mut bald_wasm_incr_snapshot::record::Placed| (p.name.clone(), std::mem::take(&mut p.replace));
    let replace = placed.as_mut().map(|placed| placed.iter_mut().map(take).collect());
    let saved = placed
        .and_then(|placed| bald_wasm_incr_snapshot::record::record_output(&opts.output, files, placed)?.save(&path));
    if saved.is_none() {
        let _ = std::fs::remove_file(&path);
    }
    // With no room in memory, none is free: new data declines the patch.
    let data_end = if opts.reserves_memory_room() { Some(data_end) } else { None };
    let layout = (opts.global_base, opts.stack_first.then_some(opts.stack_size), data_end);
    bald_wasm_replace_state::record(&opts.output, cache_path, replace.filter(|_| saved.is_some()), layout);
}

/// Re-place `changes` into the output, or say why the link runs in full;
/// `current` gives the link's direct inputs, which a patch may pull unused
/// definitions from. Nothing is written unless the whole patch is planned.
pub fn relink<'a>(
    cache: bald_input_cache_state::CacheCommit<'_>,
    opts: &bald_wasm_options::Options,
    changes: &bald_fast_relink_plan::ForeignChanges,
    (after_replace, current): (bool, &dyn Fn() -> Vec<&'a str>),
) -> Result<(), String> {
    if !opts.reserves_room() {
        return Err("the image keeps no room".into());
    }
    let cache_path = cache.cache_path().ok_or("no relink cache")?;
    let mut state = State::load(cache_path).ok_or("no re-place state")?;
    if after_replace && !state.replaced {
        return Err("a full link wrote the image".into());
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&opts.output)
        .map_err(|_| String::from("the output cannot be opened"))?;
    let (_, identity) = bald_input_cache_io::stat_path(&opts.output).ok_or("the output cannot be read")?;
    // rustc deletes its output before each link; the proof put the kept
    // copy back, the cached output's bytes as a new file.
    let restored = bald_output_retain::restored(cache.read(), &opts.output) && identity.size == state.output.0;
    if (identity.size, identity.mtime_ns) != state.output && !restored {
        return Err("the re-place state describes another output".into());
    }
    let added: HashSet<&str> = changes.churn.iter().flat_map(|c| &c.added).map(String::as_str).collect();
    let stable = |path: &str| bald_input_name::stable_input_name(path).into_owned();
    let mut replaced: Vec<String> = changes.churn.iter().flat_map(|c| &c.removed).map(|p| stable(p)).collect();
    replaced.extend(changes.files.iter().filter(|f| !added.contains(f.path.as_str())).map(|f| stable(&f.cache_path)));
    let replaced: HashSet<&str> = replaced.iter().map(String::as_str).collect();
    let inputs: Vec<(String, &[u8])> = changes.files.iter().map(|f| (f.path.clone(), f.data)).collect();
    // SAFETY: a read-only view of the output this process alone writes,
    // dropped before the patch is written.
    let image = unsafe { memmap2::Mmap::map(&file) }.map_err(|_| String::from("the output cannot be mapped"))?;
    // Unchanged inputs, mapped once a patch needs one.
    let link_inputs = inputs::LinkInputs::new(current);
    let planned =
        bald_wasm_replace::plan::plan(opts, &image, &state, &replaced, &inputs, &inputs::Pulls(&link_inputs))?;
    drop(image);
    write(&opts.output, file, &planned.writes, planned.size)?;
    let dirty: Vec<_> = (planned.writes.iter()).map(|(at, bytes)| *at as usize..*at as usize + bytes.len()).collect();
    match &changes.churn {
        Some(churn) => bald_elf_replace_churn::commit(cache, changes, churn, &dirty),
        None => bald_fast_relink_commit::commit_foreign(cache, changes, &dirty),
    }
    // The in-place patch's snapshot describes the image before this one.
    let _ = std::fs::remove_file(bald_wasm_incr_snapshot::path_beside(cache_path));
    state = planned.state;
    match bald_input_cache_io::stat_path(&opts.output) {
        Some((_, identity)) => {
            state.output = (identity.size, identity.mtime_ns);
            // Saved once the build is released (`settle`): the cache's lock,
            // held to the end, keeps the next link waiting for it.
            *PENDING.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some((cache_path.to_owned(), state));
        }
        None => {
            let _ = std::fs::remove_file(State::path(cache_path));
        }
    }
    Ok(())
}

/// The state a re-placing patch left, to save after the build is released.
static PENDING: std::sync::Mutex<Option<(std::path::PathBuf, State)>> = std::sync::Mutex::new(None);

/// Save the state a re-placing patch in this process left, if any. A
/// 5.5 MB state took a third of ripgrep's 16 ms patch.
pub fn settle() {
    if let Some((cache, state)) = PENDING.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take() {
        state.save(&cache);
    }
}

/// Write the planned patch into the output through a staged transaction,
/// as an in-place patch does (`bald_wasm_incr`), then stamp it.
fn write(path: &std::path::Path, file: std::fs::File, writes: &[(u64, Vec<u8>)], size: u64) -> Result<(), String> {
    let transaction = bald_output_io::OutputTransaction::default();
    bald_output_io::stage_for_patch(path, &file, &transaction, bald_output_io::OutputMode::Executable)
        .map_err(|error| format!("the output cannot be staged: {error}"))?;
    bald_output_patch_write::write_ranges(&file, writes.iter().map(|(at, bytes)| (*at, bytes.as_slice())), Some(size))
        .map_err(|_| String::from("the output cannot be written"))?;
    drop(file);
    transaction.commit().map_err(|failure| format!("the output cannot be published: {}", failure.error))?;
    bald_input_cache_io::touch_modified(path).map_err(|_| String::from("the output cannot be touched"))
}
