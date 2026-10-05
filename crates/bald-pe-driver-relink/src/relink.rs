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
fn output_proof(paths: &[PathBuf]) -> Option<Vec<u8>> {
    let mut bytes = b"BPEOUT\0\0".to_vec();
    for path in paths {
        let name = path.to_str()?;
        bytes.extend_from_slice(&u32::try_from(name.len()).ok()?.to_le_bytes());
        bytes.extend_from_slice(name.as_bytes());
        if let Some((metadata, id)) = stat_path(path) {
            if !metadata.is_file() {
                return None;
            }
            bytes.push(1);
            for value in [id.size, id.mtime_ns, id.inode, id.device] {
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
    let verdict = bald_fast_relink_probe::cached_fast_relink(context.cache_read(), request.inputs);
    if matches!(
        verdict,
        bald_fast_relink_plan::FastVerdict::Full(
            bald_fast_relink_plan::FastRelinkMiss::PatchProofFailed
        )
    ) {
        match patch(context, cache, request, timer) {
            Ok(result) => return Some(result),
            Err(miss) => {
                mark_hot(context, &miss.changed);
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
        record_cached_dependencies(context);
    }
    bald_fast_relink::complete_fast_relink(
        cache,
        verdict,
        request.output,
        request.output_transaction,
        stats,
        timer,
    )
    .map(|r| r.map_err(|e| bald_error::categorize(bald_error::ErrorKind::Environment, e)))
}

/// Record the cached link's inputs as dependencies of this one.
fn record_cached_dependencies(context: &InputContext<'_>) {
    if let Some(loaded) = context.cache_read().loaded()
        && let Some(mut notes) =
            bald_input_cache_format::DecodedCacheNotes::decode(loaded.notes, loaded.notes_off)
    {
        for _ in 0..notes.counts.notes {
            if let Some(note) = notes.cursor.next_note() {
                context.record_cached_dependency(Path::new(note.path));
            }
        }
    }
}

pub fn record_outputs<'a>(context: &InputContext<'a>, cache: CacheCommit<'a>, paths: &[PathBuf]) {
    if !context.cache_read().is_enabled() {
        return;
    }
    let Some(path) = proof_path(cache) else {
        return;
    };
    if output_proof(paths)
        .and_then(|bytes| save_bytes(&path, &bytes))
        .is_none()
    {
        veto_null(context.cache_recorder());
    }
}

fn hot_path(cache: bald_input_cache_state::CacheRead<'_>) -> Option<PathBuf> {
    let mut path = cache.cache_path()?.as_os_str().to_owned();
    path.push(".pe-hot");
    Some(path.into())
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

pub fn save_state(context: &InputContext<'_>, bytes: &[u8]) {
    if let Some(path) = state_path(context.cache_read()) {
        let _ = save_bytes(&path, bytes);
    }
}

pub fn save_patch(context: &InputContext<'_>, bytes: &[u8]) {
    if let Some(path) = patch_path(context.cache_read()) {
        let _ = save_bytes(&path, bytes);
    }
}
/// Patch the output in place, or say why the link must run in full.
fn patch(
    context: &InputContext<'_>,
    cache: CacheCommit<'_>,
    request: &LinkRequest<'_, '_>,
    timer: &mut bald_timing::Timer,
) -> Result<bald_error::Result<()>, bald_pe_incremental::incremental::Miss> {
    use bald_input_cache_format::{CacheHeader, DecodedCacheNotes};
    use bald_input_cache_io::{read_stable_patch_candidate, stat_file, write_at};
    use bald_input_fingerprint::probe_hash;
    use bald_pe_incremental::incremental;
    use std::collections::BTreeMap;
    const CACHE: &str = "the relink cache is unreadable";
    let loaded = context.cache_read().loaded().ok_or(CACHE)?;
    let args = bald_input_cache_state::args_identity(context.cache_read()).ok_or(CACHE)?;
    // A PE link's rename hash names direct inputs by their stable names.
    if loaded.args_hash != args.args_hash()
        && (args.rename_args_hash() == 0 || loaded.rename_args_hash != args.rename_args_hash())
    {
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
    for _ in 0..notes.counts.notes {
        let note = notes.cursor.next_note().ok_or(CACHE)?;
        let name = bald_input_name::stable_input_name(note.path);
        let path = current.get(name.as_ref()).copied().unwrap_or(note.path);
        renamed |= path != note.path;
        let (_, id) = stat_path(Path::new(path)).ok_or_else(|| format!("{path} is gone"))?;
        if id.size == note.size && id.mtime_ns == note.mtime_ns {
            continue;
        }
        // Rebuilt Debug static libraries run to hundreds of MiB each.
        const BUDGET: u64 = 4 << 30;
        budget = budget.saturating_add(id.size);
        if budget > BUDGET {
            return Err("more than 4 GiB of inputs changed".into());
        }
        let (data, mtime) = read_stable_patch_candidate(path, id, BUDGET)
            .ok_or_else(|| format!("{path} changed while it was read"))?;
        let digest = probe_hash(&data);
        repairs.push((note.size_field_offset, data.len() as u64));
        repairs.push((note.mtime_field_offset, mtime));
        repairs.push((note.content_hash_field_offset, digest));
        if digest != note.content_hash {
            changed.insert(name.into_owned(), data);
        }
    }
    if changed.is_empty() {
        return Err("no input's contents changed".into());
    }
    let snapshot_path = patch_path(context.cache_read()).ok_or(CACHE)?;
    let encoded = read_bounded(&snapshot_path, 128 << 20)
        .ok_or("the patch snapshot is missing or larger than 128 MiB")?;
    let unreadable = "the output is missing, larger than 4 GiB or changing";
    let (_, identity) = stat_path(request.output).ok_or(unreadable)?;
    let (mut image, _) = request
        .output
        .to_str()
        .and_then(|path| read_stable_patch_candidate(path, identity, 4u64 << 30))
        .ok_or(unreadable)?;
    timer.phase("pe-patch-load");
    let mut plan = incremental::prepare(&encoded, &changed, &image)?;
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
        )?;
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
    // Open all destinations and recheck identities before modifying anything.
    let raced = "the output or PDB changed during the patch";
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(request.output)
        .map_err(|e| format!("cannot open the output: {e}"))?;
    if stat_file(&file) != Some(identity) {
        return Err(raced.into());
    }
    let pdb_file = if let Some((path, id, writes)) = pdb {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .map_err(|e| format!("cannot open the PDB: {e}"))?;
        if stat_file(&file) != Some(id) {
            return Err(raced.into());
        }
        Some((path, file, writes))
    } else {
        None
    };
    let cache_file = cache
        .cache_path()
        .and_then(|path| std::fs::OpenOptions::new().write(true).open(path).ok())
        .ok_or(CACHE)?;
    let write_all = |file: &std::fs::File, mut bytes: &[u8], mut at: u64| -> std::io::Result<()> {
        while !bytes.is_empty() {
            let n = write_at(file, bytes, at)?;
            if n == 0 {
                return Err(std::io::ErrorKind::WriteZero.into());
            }
            bytes = &bytes[n..];
            at += n as u64;
        }
        Ok(())
    };
    let result = (|| -> anyhow::Result<()> {
        // Invalidate both argument routes before mutation. A crash or failed
        // cache write cannot leave a reusable proof for a partially patched image.
        for patch in [
            CacheHeader::args_hash_patch(0),
            CacheHeader::rename_args_hash_patch(0),
        ] {
            write_all(&cache_file, patch.bytes(), patch.offset() as u64)?;
        }
        request
            .output_transaction
            .track_opened(request.output, &file)?;
        if let Some((path, pdb, _)) = &pdb_file {
            request.output_transaction.track_opened(path, pdb)?;
        }
        for (at, bytes) in &plan.writes {
            write_all(&file, bytes, *at as u64)?;
        }
        if let Some((_, pdb, writes)) = &pdb_file {
            for (at, bytes) in &writes.writes {
                write_all(pdb, bytes, *at as u64)?;
            }
            pdb.set_len(writes.len as u64)?;
            pdb.sync_data()?;
        }
        file.sync_data()?;
        bald_input_cache_io::touch_modified(request.output)?;
        timer.phase("pe-patch-write");
        // Commit the new snapshot before restoring the reusable cache header.
        let mut valid = save_bytes(&snapshot_path, &snapshot).is_some();
        for (at, value) in repairs {
            valid &= write_all(&cache_file, &value.to_le_bytes(), at as u64).is_ok();
        }
        valid &= proof_path(cache)
            .zip(output_proof(&request.side_outputs()))
            .is_some_and(|(p, b)| save_bytes(&p, &b).is_some());
        if valid && let Some((_, id)) = stat_path(request.output) {
            let identity_patch = CacheHeader::output_identity_patch(id);
            write_all(
                &cache_file,
                identity_patch.bytes(),
                identity_patch.offset() as u64,
            )?;
            for patch in [
                CacheHeader::rename_args_hash_patch(args.rename_args_hash()),
                CacheHeader::args_hash_patch(if renamed {
                    loaded.args_hash
                } else {
                    args.args_hash()
                }),
            ] {
                write_all(&cache_file, patch.bytes(), patch.offset() as u64)?;
            }
        }
        record_cached_dependencies(context);
        bald_input_cache_state::mark_fast_relink_committed(cache);
        if let Some(cache_path) = cache.cache_path() {
            retain_outputs(request.output, request.options.pdb.as_deref(), cache_path);
        }
        timer.phase("patch-link");
        Ok(())
    })();
    Ok(result.map_err(|e| bald_error::categorize(bald_error::ErrorKind::Environment, e)))
}

fn read_bounded(path: &Path, maximum: usize) -> Option<Vec<u8>> {
    use std::io::Read;
    let file = std::fs::File::open(path).ok()?;
    if file.metadata().ok()?.len() > maximum as u64 {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(maximum as u64 + 1).read_to_end(&mut bytes).ok()?;
    (bytes.len() <= maximum).then_some(bytes)
}
