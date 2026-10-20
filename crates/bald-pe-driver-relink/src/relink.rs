//! PE guards around the shared null-link proof and commit machinery.
use bald_fast_relink_plan::{FastRelinkMiss, FastVerdict};
use bald_input_cache_io::stat_path;
use bald_input_cache_state::{CacheCommit, veto_null};
use bald_input_load::InputContext;
use bald_output_retain::side::{read_bounded, save_bytes};
use bald_pe_driver_types::LinkRequest;
use bald_pe_incr_files::{STATE_LIMIT, grow_reserve, mark_hot, patch_path, state_path, uses_paths};
use bald_pe_relink_artifact::{Proof, Update};
use std::path::{Path, PathBuf};

const PDB_KEPT: &str = ".pdb-output";

/// Keep the image and PDB beside the cache, so a relink can patch them after
/// rustc deletes them. Run once the outputs are in place.
pub fn retain_outputs(output: &Path, pdb: Option<&Path>, cache: &Path) {
    bald_output_retain::retain(output, cache);
    if let Some(pdb) = pdb {
        bald_output_retain::retain_side(pdb, cache, PDB_KEPT);
    }
}

/// Attempt the early native route and report whether fresh extraction can help.
pub fn try_relink(
    context: &InputContext<'_>,
    cache: CacheCommit<'_>,
    request: &LinkRequest<'_, '_>,
    stats: bool,
    timer: &mut bald_timing::Timer,
    retry_selection: &mut bool,
) -> Option<bald_error::Result<()>> {
    attempt(context, cache, request, stats, timer, None, retry_selection)
}
/// Retry after extraction, without repeating layout or full image emission.
pub fn try_selected(
    context: &InputContext<'_>,
    cache: CacheCommit<'_>,
    request: &LinkRequest<'_, '_>,
    timer: &mut bald_timing::Timer,
    selected: bald_pe_incr_selection::Selected,
) -> Option<bald_error::Result<()>> {
    attempt(
        context,
        cache,
        request,
        request.stats,
        timer,
        Some(selected),
        &mut false,
    )
}
/// Prove all PE side outputs before allowing the shared cache to reuse an image.
fn attempt(
    context: &InputContext<'_>,
    cache: CacheCommit<'_>,
    request: &LinkRequest<'_, '_>,
    stats: bool,
    timer: &mut bald_timing::Timer,
    selected: Option<bald_pe_incr_selection::Selected>,
    retry_selection: &mut bool,
) -> Option<bald_error::Result<()>> {
    if !context.cache_read().is_enabled() {
        return None;
    }
    // rustc deletes the image and its PDB before every link; the shared
    // probe restores the image, and the side-output proof checks the PDB.
    if cfg!(windows)
        && let (Some(pdb), Some(cache_path)) = (&request.options.pdb, cache.cache_path())
    {
        bald_output_retain::restore_side(pdb, cache_path, PDB_KEPT);
    }
    let Some(proof) = Proof::read(cache.read(), request) else {
        if stats {
            eprintln!("bald: fast relink declined: PE side outputs changed or proof unavailable");
        }
        return None;
    };
    // Without the full link's warnings, which a relink prints again, link in full.
    let Some(warned) = cache.cache_path().and_then(bald_pe_relink_warnings::load) else {
        if stats {
            eprintln!("bald: fast relink declined: no recorded warnings");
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
    // A prior CGU birth keeps the cold positional manifest. Its count no
    // longer matches; invite the independent native proof only when the
    // authenticated non-CGU arguments still match exactly.
    let churned_manifest = matches!(verdict, FastVerdict::Full(FastRelinkMiss::ManifestRejected))
        && bald_input_cache_state::args_identity(cache.read()).is_some_and(|args| {
            args.churn_args_hash() != 0
                && bald_pe_incr_files::churn_hash(cache.read())
                    .is_some_and(|hash| hash == args.churn_args_hash().to_le_bytes())
        });
    let patchable = churned_manifest
        || matches!(
            verdict,
            FastVerdict::Full(
                FastRelinkMiss::PatchProofFailed
                    | FastRelinkMiss::CommandChanged
                    | FastRelinkMiss::InspectionBytePolicy { .. }
                    | FastRelinkMiss::InspectionFilePolicy { .. }
            )
        );
    if maps && matches!(verdict, FastVerdict::Full(FastRelinkMiss::CommandChanged)) {
        if stats {
            eprintln!("bald: incremental patch skipped: a link map was requested");
        }
        return None;
    }
    if matches!(&verdict, FastVerdict::Full(miss) if miss.kind() == bald_relink_reason::Kind::Performance)
    {
        bald_input_cache_state::veto_replan(context.cache_read());
    }
    if patchable {
        match patch(context, cache, request, timer, stats, &warned, selected) {
            Ok(result) => return Some(result),
            Err(miss) => {
                if miss.kind == bald_relink_reason::Kind::Performance {
                    bald_input_cache_state::veto_replan(context.cache_read());
                }
                *retry_selection = miss.kind == bald_relink_reason::Kind::Proof
                    && (miss.reason.contains("may now select different members")
                        || miss.reason.contains("a new import changes the build ID")
                        || miss
                            .reason
                            .contains("archive selection dependencies changed"));
                mark_hot(context, &miss.changed);
                grow_reserve(context, &miss.reason);
                if stats {
                    eprintln!(
                        "bald: incremental patch declined: {}",
                        bald_relink_reason::Decline::new(miss.kind, &miss.reason)
                    );
                }
                return None;
            }
        }
    }
    if !matches!(verdict, FastVerdict::Full(_)) {
        context.record_cached_dependencies();
    }
    let relinked = !matches!(verdict, FastVerdict::Full(_));
    let update = if matches!(&verdict, FastVerdict::Null(plan) if plan.rename.is_none()) {
        Update::Null
    } else {
        Update::Image
    };
    let mut result = bald_fast_relink::complete_fast_relink(
        cache,
        verdict,
        request.output,
        request.output_transaction,
        request.diagnostics,
        stats,
        timer,
    );
    if relinked && matches!(result, Some(Ok(()))) {
        let replay = proof
            .stage(request)
            .and_then(|()| request.output_transaction.publish());
        if let Err(error) = replay {
            result = Some(Err(error));
        } else if !proof.finish(cache.read(), request, update) {
            veto_null(context.cache_recorder());
        }
    }
    if relinked && matches!(result, Some(Ok(()))) {
        match bald_pe_relink_warnings::refresh_metadata(
            &warned,
            request.options.dependent_load_flags.is_some(),
            request.options.guard_cf,
            request.output,
        ) {
            Ok(warnings) => warnings
                .iter()
                .for_each(|w| request.diagnostics.warn(format_args!("{w}"))),
            Err(error) => result = Some(Err(error.into())),
        }
    }
    result.map(|r| r.map_err(|e| bald_error::categorize(bald_error::ErrorKind::Environment, e)))
}

/// Patch the output in place, or say why the link must run in full.
fn patch(
    context: &InputContext<'_>,
    cache: CacheCommit<'_>,
    request: &LinkRequest<'_, '_>,
    timer: &mut bald_timing::Timer,
    stats: bool,
    warned: &[String],
    selected: Option<bald_pe_incr_selection::Selected>,
) -> Result<bald_error::Result<()>, bald_pe_incremental::incremental::Miss> {
    use bald_input_cache_io::read_stable_patch_candidate;
    use bald_input_cache_notes::{DecodedCacheNotes, note_stamp_field_offset};
    use bald_input_fingerprint::probe_hash;
    use bald_pe_incremental::incremental;
    use std::collections::BTreeMap;
    const CACHE: &str = "the relink cache is unreadable";
    let loaded = context.cache_read().loaded().ok_or(CACHE)?;
    let args = bald_input_cache_state::args_identity(context.cache_read()).ok_or(CACHE)?;
    let preserve_geometry = !request.map_files().is_empty() || request.options.base_file.is_some();
    if preserve_geometry && loaded.args_hash != args.args_hash() {
        return Err("a link map requires unchanged input names and arguments".into());
    }
    // rustc deletes the image before every link. The shared proof puts the
    // kept copy back, unless the command line changed first.
    if let Some(cache_path) = cache.cache_path() {
        bald_output_retain::restore(request.output, cache_path, loaded.output().identity());
    }
    // A PE link's rename hash names direct inputs by their stable names.
    // Failing both, the arguments may differ only in rustc's codegen-unit
    // objects, which a re-placing patch adds and removes.
    let mismatched = loaded.args_hash != args.args_hash()
        && (args.rename_args_hash() == 0 || loaded.rename_args_hash != args.rename_args_hash());
    // Whether the arguments are the full link's but for codegen units.
    let churn_matches = args.churn_args_hash() != 0
        && bald_pe_incr_files::churn_hash(context.cache_read())
            .is_some_and(|bytes| bytes == args.churn_args_hash().to_le_bytes());
    if mismatched && !churn_matches {
        return Err("the link's arguments changed".into());
    }
    if request.icf.enabled() {
        return Err("/OPT:ICF links do not patch".into());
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
            return Err(bald_relink_reason::Decline::new(
                bald_relink_reason::Kind::Performance,
                "more than 4 GiB of inputs changed",
            )
            .into());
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
    let (encoded, recorded) = bald_pe_incr_files::load(context.cache_read());
    if loaded.code_root == [0; 16]
        || !(recorded
            .as_deref()
            .and_then(bald_pe_incr_state::state::State::recorded_revision)
            == Some(loaded.code_root)
            || encoded
                .as_deref()
                .and_then(incremental::recorded_generation)
                == Some(loaded.code_root))
    {
        return Err(bald_relink_reason::Decline::new(
            bald_relink_reason::Kind::State,
            "the patch proofs belong to another cache generation or committed PE update",
        )
        .into());
    }
    let unreadable = "the output is missing, larger than 4 GiB or changing";
    let (_, identity) = stat_path(request.output).ok_or(unreadable)?;
    // Re-placing first: it covers nearly every edit the in-place patch
    // does, and more. The in-place patch, with its own snapshot, is the
    // fallback; whichever commits retires the other's state.
    let pseudo = recorded
        .as_deref()
        .is_some_and(|state| bald_pe_incr_container::recorded_pseudo(state) == Some(true));
    let replacing = if preserve_geometry {
        Err("the map or base file requires fixed contribution geometry".into())
    } else {
        replace(
            Commit {
                absolute: None,
                context,
                cache,
                request,
                identity,
                pdb: None,
                writes: Vec::new(),
                revision: loaded.code_root,
                len: None,
                saves: Vec::new(),
                tails: Vec::new(),
                removes: vec![snapshot_path.clone()],
                repairs: repairs.clone(),
                renamed,
                old_args_hash: loaded.args_hash,
                args,
                warnings_changed: warnings != warned,
                warnings: warnings.clone(),
            },
            &changed,
            &removed,
            encoded.as_deref(),
            recorded,
            timer,
            selected,
        )
    };
    let replace_miss = match replacing {
        Ok(result) => return Ok(result),
        Err(miss) => miss,
    };
    if churned
        || request.options.auto_import
        || pseudo
        || replace_miss
            .reason
            .contains("archive selection dependencies changed")
    {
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
            kind: replace_miss.kind,
            reason: format!("{}; in place: {}", replace_miss.reason, miss.reason),
            changed,
        }
    };
    let Some(encoded) = &encoded else {
        return Err(both(
            "the patch snapshot is missing or larger than 128 MiB".into(),
        ));
    };
    if loaded.generation == [0; 16]
        || incremental::recorded_generation(encoded) != Some(loaded.code_root)
    {
        return Err(both(
            bald_relink_reason::Decline::new(
                bald_relink_reason::Kind::State,
                "the patch snapshot belongs to another cache generation",
            )
            .into(),
        ));
    }
    let (mut image, _) = request
        .output
        .to_str()
        .and_then(|path| read_stable_patch_candidate(path, identity, 4u64 << 30))
        .ok_or_else(|| both(unreadable.into()))?;
    timer.phase("pe-patch-load");
    let mut plan = if preserve_geometry {
        incremental::prepare_fixed_geometry(encoded, &changed, &image)
    } else {
        incremental::prepare(encoded, &changed, &image)
    }
    .map_err(both)?;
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
    let revision = bald_cache_generation::fresh();
    let mut snapshot = plan.snapshot;
    incremental::bind_revision(&mut snapshot, revision)
        .ok_or("cannot commit the patch snapshot revision")?;
    let snapshot = incremental::finish_snapshot(snapshot, &image);
    commit(
        &Commit {
            absolute: None,
            context,
            cache,
            request,
            identity,
            pdb,
            writes: plan.writes,
            revision,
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
            warnings_changed: warnings != warned,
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
    snapshot: Option<&[u8]>,
    preloaded: Option<Vec<u8>>,
    timer: &mut bald_timing::Timer,
    selected: Option<bald_pe_incr_selection::Selected>,
) -> Result<bald_error::Result<()>, bald_pe_incremental::incremental::Miss> {
    if !bald_env::pe_replace() {
        return Err("re-placing is off (BALD_INTERNAL_TEST_PE_REPLACE=0)".into());
    }
    // The full link drops these sections from, and applies `--wrap`'s
    // renames to, every object; the patch reads changed objects as they are.
    if !c.request.options.discard_sections.is_empty() || !c.request.wrap.is_empty() {
        return Err("re-placing applies neither /DISCARD-SECTION nor --wrap".into());
    }
    let Some((state_path, state)) = state_path(c.context.cache_read()).and_then(|path| {
        preloaded
            .or_else(|| read_bounded(&path, STATE_LIMIT))
            .map(|state| (path, state))
    }) else {
        return Err("the re-placing state is missing".into());
    };
    if c.request.options.auto_import
        && bald_pe_incr_container::recorded_pseudo(&state) != Some(true)
    {
        return Err("auto-import link lacks its runtime source ledger".into());
    }
    let generation = c
        .context
        .cache_read()
        .loaded()
        .map(|loaded| loaded.generation)
        .filter(|g| *g != [0; 16])
        .ok_or("the cache generation is unavailable")?;
    if bald_pe_incr_state::state::State::recorded_generation(&state) != Some(generation) {
        return Err(bald_relink_reason::Decline::new(
            bald_relink_reason::Kind::State,
            "the re-placing state belongs to another cache generation",
        )
        .into());
    }
    let revision = c
        .context
        .cache_read()
        .loaded()
        .map(|loaded| loaded.code_root)
        .ok_or("missing PE commit revision")?;
    if bald_pe_incr_state::state::State::recorded_revision(&state) != Some(revision) {
        return Err(bald_relink_reason::Decline::new(
            bald_relink_reason::Kind::State,
            "the re-placing state belongs to another committed PE update",
        )
        .into());
    }
    let snapshot = snapshot.filter(|bytes| {
        bald_pe_incremental::incremental::recorded_generation(bytes) == Some(revision)
    });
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
    let packed = bald_pe_incr_container::View::parse(&state);
    let packed_uses = packed.as_ref().and_then(|p| p.counts());
    // Mapped: a patch reads only the counts it changes.
    let uses: Option<Vec<memmap2::Mmap>> = if packed_uses.is_some() {
        None
    } else {
        (uses_paths.iter().flatten())
            .map(|path| {
                let file = bald_input_cache_io::open_regular(path, false).ok()?;
                // SAFETY: a read-only map of a state file only Bald writes; it
                // closes before the commit rewrites the file.
                unsafe { memmap2::Mmap::map(&file) }.ok()
            })
            .collect()
    };
    let source_path = (c.request.options.pdb_source_path.as_ref()).map(|p| p.to_string_lossy());
    let input = pdb
        .as_ref()
        .map(|(_, _, bytes)| bald_pe_incr_pdb::PdbInput {
            bytes,
            page_size: c.request.options.pdb_page_size,
            code_publics: !c.request.options.lld_link,
            uses: packed_uses.or_else(|| {
                uses.as_deref()
                    .and_then(|uses| Some([&uses.first()?[..], &uses.get(1)?[..]]))
            }),
            source_path: source_path.as_deref(),
            fixed_guid: !c.request.options.lld_link && c.request.gnu_build_id.flatten().is_some(),
        });
    let narrow = bald_pe_incr_narrow::patch(
        &state,
        snapshot,
        changed,
        removed,
        &output,
        input.as_ref(),
        &mut |name| timer.phase(name),
    );
    let mut next_snapshot = None;
    let patched = if let Some((patched, snapshot)) = narrow {
        if packed.is_some() {
            next_snapshot = Some(snapshot);
            c.removes.clear();
        } else if let Some(path) = c.removes.pop() {
            c.saves.push((path, snapshot));
        }
        Ok(patched)
    } else {
        let paths = std::cell::OnceCell::new();
        let resolve = |name: &str| {
            let paths = paths.get_or_init(|| {
                c.request
                    .inputs
                    .iter()
                    .filter_map(|input| match &input.kind {
                        bald_args_common::InputKind::File(path) => Some((
                            bald_input_name::stable_input_name(path).into_owned(),
                            path.to_string(),
                        )),
                        _ => None,
                    })
                    .collect::<rustc_hash::FxHashMap<_, _>>()
            });
            paths.get(name).cloned().unwrap_or_else(|| name.to_owned())
        };
        let mut source = bald_pe_incr::replay::Output::new(&output, c.cache.read());
        source.selected = selected;
        bald_pe_incr::replay::patch(
            &state,
            changed,
            removed,
            source,
            input,
            &resolve,
            &mut |name| timer.phase(name),
        )
    }
    .map_err(|miss| bald_pe_incremental::incremental::Miss {
        kind: miss.kind,
        reason: format!("re-placing: {}", miss.reason),
        changed: miss.cold,
    })?;
    let prefix = packed
        .as_ref()
        .map(|p| {
            p.update(
                next_snapshot.as_deref(),
                patched.pdb.as_ref().and_then(|p| p.uses.as_ref()),
            )
            .ok_or("packed state update exceeds its proof")
        })
        .transpose()?;
    if let Some(tables) = prefix.as_ref().and_then(|p| p.spill.as_ref()) {
        c.saves.extend(
            uses_paths
                .iter()
                .flatten()
                .cloned()
                .zip(tables.iter().cloned()),
        );
    }
    timer.phase("pe-replace");
    c.len = (patched.len != output.len()).then_some(patched.len as u64);
    drop(output);
    drop(uses);
    c.absolute = patched.absolute;
    c.writes = patched.writes;
    c.revision = patched.revision;
    if let (Some((path, id, map)), Some(writes)) = (pdb, patched.pdb) {
        drop(map);
        let paths = uses_paths.into_iter().flatten();
        let written = writes.uses.into_iter().flatten();
        if packed_uses.is_none() {
            c.tails.extend(paths.zip(written));
        }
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
    let mut state_writes = prefix.map_or_else(Vec::new, |p| p.writes);
    state_writes.push((at as u64, tail));
    c.tails.push((state_path, (state_writes, len)));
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
    absolute: Option<bald_pe_incr_source_state::Pending>,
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
    revision: [u8; 16],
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
    warnings_changed: bool,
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
    let side_outputs = Proof::read(c.cache.read(), request)
        .ok_or("the side outputs changed during patch preparation")?;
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
        side_outputs.stage(request)?;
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
        bald_output_patch_mapped::write_mapped(&file, &c.writes, c.len)?;
        if let Some((_, pdb, writes)) = &pdb_file {
            bald_output_patch_mapped::write_mapped(pdb, &writes.writes, Some(writes.len as u64))?;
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
        valid &= side_outputs.finish(
            c.cache.read(),
            request,
            if c.pdb.is_some() {
                Update::Pdb
            } else {
                Update::Image
            },
        );
        timer.phase("pe-patch-proof");
        if valid && let Some((md, id)) = stat_path(request.output) {
            let revision = CacheHeader::code_root_patch(c.revision);
            write_all_at(&cache_file, revision.bytes(), revision.offset() as u64)?;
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
            if let Some(pending) = &c.absolute {
                pending.record();
            }
        }
        c.context.record_cached_dependencies();
        bald_input_cache_state::mark_fast_relink_committed(c.cache);
        timer.phase("pe-patch-cache");
        let warnings = bald_pe_relink_warnings::refresh_metadata(
            &c.warnings,
            request.options.dependent_load_flags.is_some(),
            request.options.guard_cf,
            request.output,
        )?;
        if let Some(cache_path) = c.cache.cache_path() {
            retain_outputs(request.output, request.options.pdb.as_deref(), cache_path);
            // Reuse the verified ledger when neither input replay nor metadata
            // changed its contents. A failed previous write leaves an absent
            // ledger, which the next attempt already rejects before patching.
            if c.warnings_changed || warnings.as_ref() != c.warnings {
                bald_pe_relink_warnings::save(cache_path, &warnings);
            }
        }
        timer.phase("patch-link");
        warnings
            .iter()
            .for_each(|w| request.diagnostics.warn(format_args!("{w}")));
        Ok(())
    })();
    Ok(result.map_err(|e| bald_error::categorize(bald_error::ErrorKind::Environment, e)))
}
