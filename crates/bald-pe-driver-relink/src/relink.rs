//! PE guards around the shared null-link proof and commit machinery.
use bald_input_cache_io::stat_path;
use bald_input_cache_state::{CacheCommit, veto_null};
use bald_input_load::InputContext;
use bald_pe_driver_types::LinkRequest;
use std::{
    io::Write,
    path::{Path, PathBuf},
};

const PDB_KEPT: &str = ".pdb-output";

/// Keep the image and PDB beside the cache, so a relink can patch them after
/// rustc deletes them. Run once the outputs are in place.
pub fn retain_outputs(output: &Path, pdb: Option<&Path>, cache: &Path) {
    bald_output_retain::retain(output, cache);
    if let Some(pdb) = pdb {
        bald_output_retain::retain_side(pdb, cache, PDB_KEPT);
    }
}

fn proof_path(cache: CacheCommit<'_>) -> Option<PathBuf> {
    let mut path = cache.cache_path()?.as_os_str().to_owned();
    path.push(".pe-outputs");
    Some(path.into())
}
/// The side outputs at `paths` as they are now, published: the proof records
/// their ctime, which the rename into place moves, so it is taken after it.
fn output_proof(paths: &[PathBuf]) -> Option<Vec<u8>> {
    let mut bytes = b"BPEOUT\0\x01".to_vec();
    for path in paths {
        let name = path.to_str()?;
        bytes.extend_from_slice(&u32::try_from(name.len()).ok()?.to_le_bytes());
        bytes.extend_from_slice(name.as_bytes());
        if let Some((metadata, id)) = stat_path(path) {
            if !metadata.is_file() {
                return None;
            }
            bytes.push(1);
            let ctime_ns = bald_input_name::change_time_ns(&metadata);
            for value in [id.size, id.mtime_ns, id.inode, id.device, ctime_ns] {
                bytes.extend_from_slice(&value.to_le_bytes());
            }
        } else if !path.exists() {
            bytes.push(0);
        } else {
            return None;
        }
    }
    Some(bytes)
}

/// Prove all PE side outputs before allowing the shared cache to reuse an image.
pub fn try_relink(
    context: &InputContext<'_>,
    cache: CacheCommit<'_>,
    request: &LinkRequest<'_, '_>,
    stats: bool,
    timer: &mut bald_timing::Timer,
) -> Option<bald_error::Result<()>> {
    if !context.cache_read().is_enabled() {
        return None;
    }
    // rustc deletes the image and its PDB before every link; the shared
    // probe restores the image, and the side-output proof checks the PDB.
    if let (Some(pdb), Some(cache_path)) = (&request.options.pdb, cache.cache_path()) {
        bald_output_retain::restore_side(pdb, cache_path, PDB_KEPT);
    }
    let valid = proof_path(cache)
        .and_then(|path| read_bounded(&path, 1 << 20))
        .zip(output_proof(&request.side_outputs()))
        .is_some_and(|(old, now)| old == now);
    if !valid {
        if stats {
            eprintln!(
                "bald: fast relink fell back to full link: PE side outputs changed or proof unavailable"
            );
        }
        return None;
    }
    // Without the full link's warnings, which a relink prints again, link in full.
    let Some(warned) = cache.cache_path().and_then(bald_pe_relink_warnings::load) else {
        if stats {
            eprintln!("bald: fast relink fell back to full link: no recorded warnings");
        }
        return None;
    };
    let verdict = bald_fast_relink_probe::cached_fast_relink(context.cache_read(), request.inputs);
    // A changed command line may differ only in rustc's codegen units,
    // which the patch can add and remove.
    // A link map describes the full link's layout, which a patch would move
    // out from under it. A null or in-place relink keeps the layout, and the
    // side-output proof above has checked the map is the one it wrote.
    // So does a base file.
    let maps = !request.map_files().is_empty() || request.options.base_file.is_some();
    let patchable = matches!(
        verdict,
        bald_fast_relink_plan::FastVerdict::Full(
            bald_fast_relink_plan::FastRelinkMiss::PatchProofFailed
                | bald_fast_relink_plan::FastRelinkMiss::CommandChanged
        )
    );
    if maps && patchable && stats {
        eprintln!("bald: incremental patch skipped: a link map was requested");
    }
    if !maps && patchable {
        match patch(context, cache, request, timer, stats, &warned) {
            Ok(result) => return Some(result),
            Err(miss) => {
                mark_hot(context, &miss.changed);
                grow_reserve(context, &miss.reason);
                if stats {
                    eprintln!(
                        "bald: incremental patch fell back to full link: {}",
                        miss.reason
                    );
                }
            }
        }
    }
    if !matches!(verdict, bald_fast_relink_plan::FastVerdict::Full(_)) {
        context.record_cached_dependencies();
    }
    let relinked = !matches!(verdict, bald_fast_relink_plan::FastVerdict::Full(_));
    let result = bald_fast_relink::complete_fast_relink(
        cache,
        verdict,
        request.output,
        request.output_transaction,
        stats,
        timer,
    );
    if relinked && matches!(result, Some(Ok(()))) {
        (warned.iter()).for_each(|w| request.diagnostics.warn(format_args!("{w}")));
    }
    result.map(|r| r.map_err(|e| bald_error::categorize(bald_error::ErrorKind::Environment, e)))
}

pub fn record_outputs<'a>(
    context: &InputContext<'a>,
    cache: CacheCommit<'a>,
    transaction: &bald_output_io::OutputTransaction,
    paths: &[PathBuf],
) {
    if !context.cache_read().is_enabled() {
        return;
    }
    let Some(path) = proof_path(cache) else {
        return;
    };
    // No proof until the outputs are published: a link that stops before
    // then leaves the next one to link in full.
    if std::fs::remove_file(&path).is_err() && path.exists() {
        veto_null(context.cache_recorder());
        return;
    }
    let paths = paths.to_vec();
    transaction.after_publish(move || {
        if output_proof(&paths)
            .and_then(|bytes| save_bytes(&path, &bytes))
            .is_none()
        {
            let _ = std::fs::remove_file(&path);
        }
    });
}

fn hot_path(cache: bald_input_cache_state::CacheRead<'_>) -> Option<PathBuf> {
    let mut path = cache.cache_path()?.as_os_str().to_owned();
    path.push(".pe-hot");
    Some(path.into())
}

fn reserve_path(cache: bald_input_cache_state::CacheRead<'_>) -> Option<PathBuf> {
    let mut path = cache.cache_path()?.as_os_str().to_owned();
    path.push(".pe-reserve");
    Some(path.into())
}

/// How much more room than its default each output section's reserve gets
/// (`<cache>.pe-reserve`, a section name and a factor per line): a reserve
/// that ran out gets twice as much at the next full link, up to 16 times.
pub fn reserve_scales(context: &InputContext<'_>) -> Vec<(Vec<u8>, u32)> {
    reserve_path(context.cache_read())
        .and_then(|path| read_bounded(&path, 1 << 16))
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .map(|text| {
            text.lines()
                .filter_map(|line| {
                    let (name, scale) = line.rsplit_once(' ')?;
                    Some((name.as_bytes().to_vec(), scale.parse().ok()?))
                })
                .collect()
        })
        .unwrap_or_default()
}

fn grow_reserve(context: &InputContext<'_>, reason: &str) {
    let Some(name) = reason
        .split("the reserve of ")
        .nth(1)
        .and_then(|rest| rest.split(' ').next())
    else {
        return;
    };
    let Some(path) = reserve_path(context.cache_read()) else {
        return;
    };
    let mut scales = reserve_scales(context);
    match scales.iter_mut().find(|(n, _)| n == name.as_bytes()) {
        Some((_, scale)) => *scale = (*scale * 2).min(16),
        None => scales.push((name.as_bytes().to_vec(), 2)),
    }
    let text: String = scales
        .iter()
        .map(|(n, s)| format!("{} {s}\n", String::from_utf8_lossy(n)))
        .collect();
    let _ = save_bytes(&path, text.as_bytes());
}

/// At most this many archive members keep patch records between links.
const HOT_LIMIT: usize = 512;

/// The objects a full incremental link records in detail beyond its loose
/// inputs: archive members that recent patches found changed, newest first.
pub fn hot_objects(context: &InputContext<'_>) -> rustc_hash::FxHashSet<String> {
    hot_path(context.cache_read())
        .and_then(|path| read_bounded(&path, 1 << 20))
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .map(|text| text.lines().map(str::to_owned).collect())
        .unwrap_or_default()
}

/// Put `names` at the front of the hot list, so the full link that follows
/// a missed patch records them and their next edit can patch.
fn mark_hot(context: &InputContext<'_>, names: &[String]) {
    let Some(path) = hot_path(context.cache_read()) else {
        return;
    };
    let old = read_bounded(&path, 1 << 20)
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .unwrap_or_default();
    let mut seen = rustc_hash::FxHashSet::default();
    let mut text = String::new();
    for name in names.iter().map(String::as_str).chain(old.lines()) {
        if seen.len() < HOT_LIMIT && !name.contains('\n') && seen.insert(name) {
            text.push_str(name);
            text.push('\n');
        }
    }
    let _ = save_bytes(&path, text.as_bytes());
}

fn patch_path(cache: bald_input_cache_state::CacheRead<'_>) -> Option<PathBuf> {
    let mut path = cache.cache_path()?.as_os_str().to_owned();
    path.push(".pe-patch");
    Some(path.into())
}
/// The largest re-placing state and in-place snapshot a patch reads. A
/// full link writes neither when bigger: a stale one goes instead, since
/// no patch could use it (a Chromium-sized link records gigabytes).
const STATE_LIMIT: usize = 1 << 30;
const SNAPSHOT_LIMIT: usize = 128 << 20;

/// Save `bytes` at `path` if a patch could read them back, else drop any
/// older copy.
fn save_within(path: &Path, bytes: &[u8], limit: usize) {
    if bytes.len() > limit {
        let _ = std::fs::remove_file(path);
    } else {
        let _ = save_bytes(path, bytes);
    }
}

fn save_bytes(path: &Path, bytes: &[u8]) -> Option<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    std::fs::create_dir_all(parent).ok()?;
    let mut file = tempfile::NamedTempFile::new_in(parent).ok()?;
    file.write_all(bytes).ok()?;
    file.persist(path).ok()?;
    Some(())
}
/// Where the re-placing patch's state (`bald_pe_incr_state`) is kept.
pub fn state_path(cache: bald_input_cache_state::CacheRead<'_>) -> Option<PathBuf> {
    let mut path = cache.cache_path()?.as_os_str().to_owned();
    path.push(".pe-incr");
    Some(path.into())
}

/// Drop the re-placing state before a full link writes the image: should
/// the link fail to write a new one, no patch reads the old.
pub fn forget_state(context: &InputContext<'_>) {
    (context.cache_read().cache_path().into_iter()).for_each(bald_pe_relink_warnings::forget);
    for path in state_path(context.cache_read())
        .into_iter()
        .chain(uses_paths(context.cache_read()).into_iter().flatten())
    {
        let _ = std::fs::remove_file(path);
    }
}

/// Where the re-placing state's use-count tables (`bald_pdb_uses`) are kept.
pub fn uses_paths(cache: bald_input_cache_state::CacheRead<'_>) -> Option<[PathBuf; 2]> {
    let path = state_path(cache)?;
    Some([".types", ".globals"].map(|suffix| {
        let mut path = path.clone().into_os_string();
        path.push(suffix);
        PathBuf::from(path)
    }))
}

/// Save a full link's re-placing state, or say why it could not be.
pub fn save_state(
    context: &InputContext<'_>,
    bytes: &[u8],
    uses: Option<&[Vec<u8>; 2]>,
) -> Result<(), String> {
    // The PDB's use counts, if it has a PDB to patch: without them a patch
    // would retire nothing, or the wrong records, so it links in full.
    if let Some(paths) = uses_paths(context.cache_read()) {
        let saved = match uses {
            Some(uses) => (paths.iter().zip(uses)).all(|(p, b)| save_bytes(p, b).is_some()),
            None => paths
                .iter()
                .all(|path| std::fs::remove_file(path).is_ok() || !path.exists()),
        };
        if !saved {
            forget_state(context);
            return Err("cannot write the incremental link's use counts".into());
        }
    }
    if let Some(path) = state_path(context.cache_read()) {
        if bytes.len() > STATE_LIMIT {
            let _ = std::fs::remove_file(&path);
        } else if save_bytes(&path, bytes).is_none() {
            let _ = std::fs::remove_file(&path);
            return Err(format!(
                "cannot write the incremental link state {}",
                path.display()
            ));
        }
    }
    if let Some(path) = churn_path(context.cache_read())
        && let Some(args) = bald_input_cache_state::args_identity(context.cache_read())
    {
        let _ = save_bytes(&path, &args.churn_args_hash().to_le_bytes());
    }
    Ok(())
}

/// Where the arguments' hash without rustc's codegen-unit objects is kept
/// (`ArgumentIdentity::churn_args_hash`), for links whose set of those
/// objects changed.
fn churn_path(cache: bald_input_cache_state::CacheRead<'_>) -> Option<PathBuf> {
    let mut path = cache.cache_path()?.as_os_str().to_owned();
    path.push(".pe-churn");
    Some(path.into())
}

pub fn save_patch(context: &InputContext<'_>, bytes: &[u8]) {
    if let Some(path) = patch_path(context.cache_read()) {
        save_within(&path, bytes, SNAPSHOT_LIMIT);
    }
}
/// Patch the output in place, or say why the link must run in full.
fn patch(
    context: &InputContext<'_>,
    cache: CacheCommit<'_>,
    request: &LinkRequest<'_, '_>,
    timer: &mut bald_timing::Timer,
    stats: bool,
    warned: &[String],
) -> Result<bald_error::Result<()>, bald_pe_incremental::incremental::Miss> {
    use bald_input_cache_io::read_stable_patch_candidate;
    use bald_input_cache_notes::{DecodedCacheNotes, note_stamp_field_offset};
    use bald_input_fingerprint::probe_hash;
    use bald_pe_incremental::incremental;
    use std::collections::BTreeMap;
    const CACHE: &str = "the relink cache is unreadable";
    let loaded = context.cache_read().loaded().ok_or(CACHE)?;
    let args = bald_input_cache_state::args_identity(context.cache_read()).ok_or(CACHE)?;
    // rustc deletes the image before every link. The shared proof puts the
    // kept copy back, unless the command line changed first.
    if let Some(cache_path) = cache.cache_path() {
        bald_output_retain::restore(
            request.output,
            cache_path,
            loaded.out_size,
            loaded.out_mtime_ns,
        );
    }
    // A PE link's rename hash names direct inputs by their stable names.
    // Failing both, the arguments may differ only in rustc's codegen-unit
    // objects, which a re-placing patch adds and removes.
    let mismatched = loaded.args_hash != args.args_hash()
        && (args.rename_args_hash() == 0 || loaded.rename_args_hash != args.rename_args_hash());
    // Whether the arguments are the full link's but for codegen units.
    let churn_matches = args.churn_args_hash() != 0
        && churn_path(context.cache_read())
            .and_then(|path| read_bounded(&path, 8))
            .is_some_and(|bytes| bytes == args.churn_args_hash().to_le_bytes());
    if mismatched && !churn_matches {
        return Err("the link's arguments changed".into());
    }
    if request.icf.enabled() {
        return Err("/OPT:ICF links do not patch".into());
    }
    if request.options.auto_import {
        return Err("auto-import links do not patch".into());
    }
    let mut notes = DecodedCacheNotes::decode(loaded.notes, loaded.notes_off).ok_or(CACHE)?;
    // Whether a note names an input by an old temporary path: the cache
    // then keeps its old strict hash, so the next link matches by stable
    // names and maps each note to its current path.
    let mut renamed = false;
    // A recorded input from rustc's last temporary directory is this link's
    // input of the same stable name.
    let current: rustc_hash::FxHashMap<String, &str> = request
        .inputs
        .iter()
        .filter_map(|input| match &input.kind {
            bald_args_common::InputKind::File(path) => Some(path.as_ref()),
            _ => None,
        })
        .map(|path| (bald_input_name::stable_input_name(path).into_owned(), path))
        .collect();
    let mut changed = BTreeMap::new();
    let mut repairs = Vec::new();
    let mut budget = 0u64;
    let mut noted = rustc_hash::FxHashSet::default();
    let mut removed = Vec::new();
    let mut recorded = Vec::with_capacity(notes.counts.notes);
    for _ in 0..notes.counts.notes {
        recorded.push(notes.cursor.next_note().ok_or(CACHE)?);
    }
    // Each input's current path and stat, in parallel: a big link has tens
    // of thousands, and Windows opens each one to stat it. A codegen unit
    // rustc no longer makes has neither.
    let checks: Vec<_> = {
        use rayon::prelude::*;
        recorded
            .par_iter()
            .map(|note| {
                let name = bald_input_name::stable_input_name(note.path);
                if churn_matches
                    && name.ends_with(".rcgu.o")
                    && !current.contains_key(name.as_ref())
                {
                    return (name, None);
                }
                let path = current.get(name.as_ref()).copied().unwrap_or(note.path);
                // An input whose attributes by path match its note is
                // unchanged; only the others are opened and stat-ed.
                let unchanged =
                    bald_input_name::path_note_time(Path::new(path)).is_some_and(|(size, time)| {
                        size == note.size
                            && time.mtime_ns == note.mtime_ns
                            && time.stamp == note.stamp
                    });
                let stat = (!unchanged).then(|| stat_path(Path::new(path)));
                (name, Some((path, stat)))
            })
            .collect()
    };
    for (note, (name, checked)) in recorded.iter().zip(checks) {
        noted.insert(name.clone().into_owned());
        let Some((path, stat)) = checked else {
            removed.push(name.into_owned());
            continue;
        };
        renamed |= path != note.path;
        let Some(stat) = stat else {
            continue;
        };
        let (metadata, id) = stat.ok_or_else(|| format!("{path} is gone"))?;
        let stat_time = bald_input_name::note_time(&metadata);
        if id.size == note.size
            && stat_time.mtime_ns == note.mtime_ns
            && stat_time.stamp == note.stamp
        {
            continue;
        }
        // Rebuilt Debug static libraries run to hundreds of MiB each.
        const BUDGET: u64 = 4 << 30;
        budget = budget.saturating_add(id.size);
        if budget > BUDGET {
            return Err("more than 4 GiB of inputs changed".into());
        }
        // Map large inputs (rebuilt Debug libraries): the patches compare
        // their objects' digests, so their whole-file hash is not needed.
        let (data, time, digest) = if id.size >= 4 << 20 {
            let (map, time) = bald_input_cache_io::open_stable_patch_candidate(path, id)
                // SAFETY: a read-only map of an input whose identity was just
                // checked; the patch only reads it.
                .and_then(|(file, time)| Some((unsafe { memmap2::Mmap::map(&file) }.ok()?, time)))
                .ok_or_else(|| format!("{path} changed while it was read"))?;
            (
                InputBytes::Mapped(map),
                time,
                bald_input_fingerprint::UNKNOWN_CONTENT_HASH,
            )
        } else {
            let (data, time) = read_stable_patch_candidate(path, id, BUDGET)
                .ok_or_else(|| format!("{path} changed while it was read"))?;
            let digest = probe_hash(&data);
            (InputBytes::Owned(data), time, digest)
        };
        let size = data.as_ref().len() as u64;
        repairs.push((note.size_field_offset, size.to_le_bytes().to_vec()));
        repairs.push((
            note.mtime_field_offset,
            time.mtime_ns.to_le_bytes().to_vec(),
        ));
        repairs.push((
            note_stamp_field_offset(note.mtime_field_offset),
            time.stamp.to_le_bytes().to_vec(),
        ));
        repairs.push((
            note.content_hash_field_offset,
            digest.to_le_bytes().to_vec(),
        ));
        // An unknown hash (an unhashed large input) proves nothing.
        if digest == bald_input_fingerprint::UNKNOWN_CONTENT_HASH || digest != note.content_hash {
            changed.insert(name.into_owned(), data);
        }
    }
    // Codegen-unit objects the cache has no record of: whole, as objects
    // the patch adds (or added before, and proves by their bytes).
    let mut added = false;
    for (name, path) in &current {
        if churn_matches && name.ends_with(".rcgu.o") && !noted.contains(name) {
            added = true;
            let data = std::fs::read(path).map_err(|_| format!("{path} is unreadable"))?;
            changed.insert(name.clone(), InputBytes::Owned(data));
        }
    }
    // The cache keeps naming the full link's units: its strict hash stays.
    let churned = added || !removed.is_empty();
    renamed |= churned;
    if changed.is_empty() && removed.is_empty() {
        return Err("no input's contents changed".into());
    }
    // The full link's warnings that still hold, by each input's path.
    let path_of = |name: &str| current.get(name).copied().unwrap_or(name).to_owned();
    let warnings = bald_pe_relink_warnings::replay(
        warned,
        changed.iter().map(|(n, d)| (path_of(n), d.as_ref())),
        removed.iter().map(|n| path_of(n)),
    )?;
    let snapshot_path = patch_path(context.cache_read()).ok_or(CACHE)?;
    let encoded = read_bounded(&snapshot_path, SNAPSHOT_LIMIT);
    let unreadable = "the output is missing, larger than 4 GiB or changing";
    let (_, identity) = stat_path(request.output).ok_or(unreadable)?;
    // Re-placing first: it covers nearly every edit the in-place patch
    // does, and more. The in-place patch, with its own snapshot, is the
    // fallback; whichever commits retires the other's state.
    let replacing = replace(
        Commit {
            context,
            cache,
            request,
            identity,
            pdb: None,
            writes: Vec::new(),
            len: None,
            saves: Vec::new(),
            tails: Vec::new(),
            removes: vec![snapshot_path.clone()],
            repairs: repairs.clone(),
            renamed,
            old_args_hash: loaded.args_hash,
            args,
            warnings: warnings.clone(),
        },
        &changed,
        &removed,
        timer,
    );
    let replace_miss = match replacing {
        Ok(result) => return Ok(result),
        Err(miss) => miss,
    };
    if churned {
        return Err(replace_miss);
    }
    if stats {
        eprintln!(
            "bald: incremental patch tries in place: {}",
            replace_miss.reason
        );
    }
    let both = |miss: incremental::Miss| {
        let mut changed = miss.changed;
        changed.extend(replace_miss.changed.iter().cloned());
        incremental::Miss {
            reason: format!("{}; in place: {}", replace_miss.reason, miss.reason),
            changed,
        }
    };
    let Some(encoded) = &encoded else {
        return Err(both(
            "the patch snapshot is missing or larger than 128 MiB".into(),
        ));
    };
    let (mut image, _) = request
        .output
        .to_str()
        .and_then(|path| read_stable_patch_candidate(path, identity, 4u64 << 30))
        .ok_or_else(|| both(unreadable.into()))?;
    timer.phase("pe-patch-load");
    let mut plan = incremental::prepare(encoded, &changed, &image).map_err(both)?;
    timer.phase("pe-patch-image");
    let pdb = if let Some(path) = &request.options.pdb {
        let unreadable = "the PDB is missing, larger than 4 GiB or changing";
        let (_, id) = stat_path(path).ok_or(unreadable)?;
        let (bytes, _) = path
            .to_str()
            .and_then(|path| read_stable_patch_candidate(path, id, 4u64 << 30))
            .ok_or(unreadable)?;
        timer.phase("pe-patch-pdb-load");
        let writes = incremental::prepare_pdb(
            &mut plan,
            &bytes,
            request.options.pdb_page_size,
            &mut |name| timer.phase(name),
        )
        .map_err(|why| both(why.into()))?;
        timer.phase("pe-patch-pdb-prepare");
        Some((path, id, writes))
    } else {
        None
    };
    for (at, bytes) in &plan.writes {
        image
            .get_mut(*at..at.saturating_add(bytes.len()))
            .ok_or("a patch write is outside the output")?
            .copy_from_slice(bytes);
    }
    let snapshot = incremental::finish_snapshot(plan.snapshot, &image);
    commit(
        &Commit {
            context,
            cache,
            request,
            identity,
            pdb,
            writes: plan.writes,
            len: None,
            saves: vec![(snapshot_path, snapshot)],
            tails: Vec::new(),
            removes: (state_path(context.cache_read()).into_iter())
                .chain(uses_paths(context.cache_read()).into_iter().flatten())
                .collect(),
            repairs,
            renamed,
            old_args_hash: loaded.args_hash,
            args,
            warnings: warnings.clone(),
        },
        timer,
    )
}

/// Lay the changed objects out again (`bald_pe_incr`) when the in-place
/// patch cannot apply, and commit the result.
fn replace(
    mut c: Commit<'_, '_, '_, '_, '_>,
    changed: &std::collections::BTreeMap<String, InputBytes>,
    removed: &[String],
    timer: &mut bald_timing::Timer,
) -> Result<bald_error::Result<()>, bald_pe_incremental::incremental::Miss> {
    if !bald_env::pe_replace() {
        return Err("re-placing is off (BALD_INTERNAL_TEST_PE_REPLACE=0)".into());
    }
    let Some((state_path, state)) = state_path(c.context.cache_read())
        .and_then(|path| read_bounded(&path, STATE_LIMIT).map(|state| (path, state)))
    else {
        return Err("the re-placing state is missing".into());
    };
    // Map the output and PDB: a patch reads only what it changes. The maps
    // close before the commit, which may resize the files.
    let map = |path: &Path, id: bald_input_name::MetadataIdentity| -> Option<memmap2::Mmap> {
        let file = std::fs::File::open(path).ok()?;
        if bald_input_cache_io::stat_file(&file) != Some(id) {
            return None;
        }
        // SAFETY: a read-only map of a file whose identity was just checked;
        // the commit rechecks it before writing.
        unsafe { memmap2::Mmap::map(&file) }.ok()
    };
    let output = map(c.request.output, c.identity).ok_or("the output is missing or changing")?;
    let pdb = match &c.request.options.pdb {
        Some(path) => {
            let unreadable = "the PDB is missing or changing";
            let (_, id) = stat_path(path).ok_or(unreadable)?;
            Some((path, id, map(path, id).ok_or(unreadable)?))
        }
        None => None,
    };
    timer.phase("pe-replace-map");
    // The use counts the re-placing patch retires the PDB's records by.
    let uses_paths = uses_paths(c.context.cache_read());
    // Mapped: a patch reads only the counts it changes.
    let uses: Option<Vec<memmap2::Mmap>> = (uses_paths.iter().flatten())
        .map(|path| {
            let file = bald_input_cache_io::open_regular(path, false).ok()?;
            // SAFETY: a read-only map of a state file only Bald writes; it
            // closes before the commit rewrites the file.
            unsafe { memmap2::Mmap::map(&file) }.ok()
        })
        .collect();
    let source_path = (c.request.options.pdb_source_path.as_ref()).map(|p| p.to_string_lossy());
    let input = pdb
        .as_ref()
        .map(|(_, _, bytes)| bald_pe_incr_pdb::PdbInput {
            bytes,
            page_size: c.request.options.pdb_page_size,
            code_publics: !c.request.options.lld_link,
            uses: uses
                .as_deref()
                .and_then(|uses| Some([&uses.first()?[..], &uses.get(1)?[..]])),
            source_path: source_path.as_deref(),
            fixed_guid: !c.request.options.lld_link && c.request.gnu_build_id.flatten().is_some(),
        });
    let patched = bald_pe_incr::patch(&state, changed, removed, &output, input, &mut |name| {
        timer.phase(name)
    })
    .map_err(|miss| bald_pe_incremental::incremental::Miss {
        reason: format!("re-placing: {}", miss.reason),
        changed: miss.cold,
    })?;
    timer.phase("pe-replace");
    c.len = (patched.len != output.len()).then_some(patched.len as u64);
    drop(output);
    drop(uses);
    c.writes = patched.writes;
    if let (Some((path, id, map)), Some(writes)) = (pdb, patched.pdb) {
        drop(map);
        let paths = uses_paths.into_iter().flatten();
        let written = writes.uses.into_iter().flatten();
        c.tails.extend(paths.zip(written));
        c.pdb = Some((
            path,
            id,
            bald_pe_incremental::incremental::PdbPlan {
                writes: writes.writes,
                len: writes.len,
            },
        ));
    }
    // The state's name tables are the full link's; rewrite only the rest,
    // in place, rather than a whole new file of tens of MiB.
    let (at, tail) = patched.state;
    let len = (at + tail.len()) as u64;
    c.tails.push((state_path, (vec![(at as u64, tail)], len)));
    commit(&c, timer)
}

/// A changed input: read whole, or mapped when large.
enum InputBytes {
    Owned(Vec<u8>),
    Mapped(memmap2::Mmap),
}

impl AsRef<[u8]> for InputBytes {
    fn as_ref(&self) -> &[u8] {
        match self {
            InputBytes::Owned(bytes) => bytes,
            InputBytes::Mapped(map) => map,
        }
    }
}

/// Everything a patch writes, prepared before any of it is.
struct Commit<'r, 'c, 'k, 'v, 'a> {
    context: &'r InputContext<'c>,
    cache: CacheCommit<'k>,
    request: &'r LinkRequest<'v, 'a>,
    identity: bald_input_name::MetadataIdentity,
    pdb: Option<(
        &'r PathBuf,
        bald_input_name::MetadataIdentity,
        bald_pe_incremental::incremental::PdbPlan,
    )>,
    writes: Vec<(usize, Vec<u8>)>,
    /// The image's new length, if it changes.
    len: Option<u64>,
    /// Patch state files to write, and to remove, once the image is written.
    saves: Vec<(PathBuf, Vec<u8>)>,
    /// State files to rewrite in place: writes at offsets, and new lengths.
    tails: Vec<(PathBuf, bald_pdb_uses::uses::FileWrites)>,
    removes: Vec<PathBuf>,
    /// Cache note fields to rewrite: an offset and its little-endian bytes.
    repairs: Vec<(usize, Vec<u8>)>,
    renamed: bool,
    old_args_hash: u64,
    args: bald_cache_metadata_types::ArgumentIdentity,
    warnings: Vec<String>, // The full link's warnings that still hold.
}

/// Write a prepared patch: the cache is invalidated first, so a crash
/// leaves no reusable proof for a partly written image.
fn commit(
    c: &Commit<'_, '_, '_, '_, '_>,
    timer: &mut bald_timing::Timer,
) -> Result<bald_error::Result<()>, bald_pe_incremental::incremental::Miss> {
    use bald_input_cache_format::CacheHeader;
    use bald_input_cache_io::{stat_file, write_all_at};
    const CACHE: &str = "the relink cache is unreadable";
    let request = c.request;
    // Open all destinations and recheck identities before modifying anything.
    let raced = "the output or PDB changed during the patch";
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(request.output)
        .map_err(|e| format!("cannot open the output: {e}"))?;
    if stat_file(&file) != Some(c.identity) {
        return Err(raced.into());
    }
    let pdb_file = if let Some((path, id, writes)) = &c.pdb {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .map_err(|e| format!("cannot open the PDB: {e}"))?;
        if stat_file(&file) != Some(*id) {
            return Err(raced.into());
        }
        Some((*path, file, writes))
    } else {
        None
    };
    let cache_file = c
        .cache
        .cache_path()
        .zip(c.cache.read().loaded())
        .and_then(|(path, loaded)| bald_input_cache_io::open_loaded_cache(path, loaded.file))
        .ok_or(CACHE)?;
    let result = (|| -> anyhow::Result<()> {
        // Invalidate both argument routes before mutation.
        for patch in [
            CacheHeader::args_hash_patch(0),
            CacheHeader::rename_args_hash_patch(0),
        ] {
            write_all_at(&cache_file, patch.bytes(), patch.offset() as u64)?;
        }
        // Staged, so a patch interrupted outright leaves neither torn.
        bald_output_io::stage_for_patch(
            request.output,
            &file,
            request.output_transaction,
            bald_output_io::OutputMode::Executable,
        )?;
        if let Some((path, pdb, _)) = &pdb_file {
            bald_output_io::stage_for_patch(
                path,
                pdb,
                request.output_transaction,
                bald_output_io::OutputMode::Regular,
            )?;
        }
        write_mapped(&file, &c.writes, c.len)?;
        if let Some((_, pdb, writes)) = &pdb_file {
            write_mapped(pdb, &writes.writes, Some(writes.len as u64))?;
        }
        request.output_transaction.publish()?;
        if let Some(digests) = bald_input_cache_state::output_digests(c.cache.read()) {
            let dirty: Vec<_> = (c.writes.iter()).map(|(at, b)| *at..at + b.len()).collect();
            digests.note_patched(request.output, &dirty);
        }
        // No fsync, as full links write without one: the next link proves the
        // outputs by identity and hash. Syncing flushed every page a recent
        // full link left dirty, over a second for a 1 GiB PDB.
        bald_input_cache_io::touch_modified(request.output)?;
        timer.phase("pe-patch-write");
        // Commit the new patch state before restoring the reusable cache header.
        let mut valid = c
            .saves
            .iter()
            .all(|(path, bytes)| save_bytes(path, bytes).is_some());
        for (path, (writes, len)) in &c.tails {
            let rewritten = std::fs::OpenOptions::new()
                .write(true)
                .open(path)
                .and_then(|file| {
                    for (at, bytes) in writes {
                        write_all_at(&file, bytes, *at)?;
                    }
                    file.set_len(*len)
                });
            if rewritten.is_err() {
                let _ = std::fs::remove_file(path);
                valid = false;
            }
        }
        for path in &c.removes {
            let _ = std::fs::remove_file(path);
        }
        timer.phase("pe-patch-state");
        for (at, bytes) in &c.repairs {
            valid &= write_all_at(&cache_file, bytes, *at as u64).is_ok();
        }
        valid &= bald_fast_relink_commit::reseal_notes(&cache_file);
        // Published above: the proof sees the side outputs in place.
        valid &= proof_path(c.cache)
            .zip(output_proof(&request.side_outputs()))
            .is_some_and(|(p, b)| save_bytes(&p, &b).is_some());
        timer.phase("pe-patch-proof");
        if valid && let Some((md, id)) = stat_path(request.output) {
            let identity_patch =
                CacheHeader::output_identity_patch(bald_input_cache_io::output_digest::seal(
                    bald_input_cache_format::CacheOutputIdentity::of(&md, id),
                    request.output,
                    None,
                    bald_input_cache_state::output_digests(c.cache.read()),
                ));
            write_all_at(
                &cache_file,
                identity_patch.bytes(),
                identity_patch.offset() as u64,
            )?;
            for patch in [
                CacheHeader::rename_args_hash_patch(c.args.rename_args_hash()),
                CacheHeader::args_hash_patch(if c.renamed {
                    c.old_args_hash
                } else {
                    c.args.args_hash()
                }),
            ] {
                write_all_at(&cache_file, patch.bytes(), patch.offset() as u64)?;
            }
        }
        c.context.record_cached_dependencies();
        bald_input_cache_state::mark_fast_relink_committed(c.cache);
        timer.phase("pe-patch-cache");
        if let Some(cache_path) = c.cache.cache_path() {
            retain_outputs(request.output, request.options.pdb.as_deref(), cache_path);
            bald_pe_relink_warnings::save(cache_path, &c.warnings);
        }
        timer.phase("patch-link");
        (c.warnings.iter()).for_each(|w| request.diagnostics.warn(format_args!("{w}")));
        Ok(())
    })();
    Ok(result.map_err(|e| bald_error::categorize(bald_error::ErrorKind::Environment, e)))
}

/// Apply a patch's writes through a writable map, resizing the file to
/// `len`. Right after a full link, the system cache holds a GiB or more of
/// its dirty pages, and Windows throttles ordinary writes until they flush
/// (over half a second for a Debug clang link); mapped writes are not.
fn write_mapped(
    file: &std::fs::File,
    writes: &[(usize, Vec<u8>)],
    len: Option<u64>,
) -> std::io::Result<()> {
    let old = file.metadata()?.len();
    let new = len.unwrap_or(old);
    if new > old {
        file.set_len(new)?;
    }
    let end = writes
        .iter()
        .map(|(at, bytes)| at + bytes.len())
        .max()
        .unwrap_or(0);
    if end as u64 > new {
        return Err(std::io::Error::other(
            "a patch write is past the file's end",
        ));
    }
    if end > 0 {
        // SAFETY: the commit holds the file open and has checked its
        // identity; this process is its only writer for the commit.
        let mut map = unsafe { memmap2::MmapOptions::new().len(end).map_mut(file) }?;
        for (at, bytes) in writes {
            map[*at..*at + bytes.len()].copy_from_slice(bytes);
        }
    }
    if new < old {
        file.set_len(new)?;
    }
    Ok(())
}

fn read_bounded(path: &Path, maximum: usize) -> Option<Vec<u8>> {
    use std::io::Read;
    let file = bald_input_cache_io::open_regular(path, false).ok()?;
    if file.metadata().ok()?.len() > maximum as u64 {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(maximum as u64 + 1).read_to_end(&mut bytes).ok()?;
    (bytes.len() <= maximum).then_some(bytes)
}
