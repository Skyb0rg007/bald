use bald_binary_read::endian::{ByteOrder, Le};
use bald_fast_relink_plan::{FastRelinkMiss, FastVerdict};
use bald_input_cache_io::stat_path;
use bald_input_cache_state::{CacheCommit, veto_null};
use bald_input_load::InputContext;
use bald_pe_driver_types::{GnuBuildId, LinkRequest};
use bald_pe_incr_files::{grow_reserve, mark_hot, patch_path, state_check_path, state_path, uses_paths};
use bald_pe_relink_artifact::{Proof, Update};
use std::path::Path;

use bald_pe_driver_relink_commit::{Commit, PDB_KEPT, commit};

/// Attempt the early native route and report whether fresh extraction can help.
pub fn try_relink(
    context: &InputContext<'_>,
    cache: CacheCommit<'_>,
    request: &LinkRequest<'_, '_>,
    stats: bool,
    timer: &mut bald_timing::Timer,
    retry_selection: &mut bool,
) -> Option<bald_error_core::Result<()>> {
    attempt(context, cache, request, stats, timer, None, retry_selection)
}
/// Retry after extraction, without repeating layout or full image emission.
pub fn try_selected(
    context: &InputContext<'_>,
    cache: CacheCommit<'_>,
    request: &LinkRequest<'_, '_>,
    timer: &mut bald_timing::Timer,
    selected: bald_pe_incr_selection::Selected,
) -> Option<bald_error_core::Result<()>> {
    attempt(context, cache, request, request.stats, timer, Some(selected), &mut false)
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
) -> Option<bald_error_core::Result<()>> {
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
    if !request.options.lld_link && !request.ld_lld {
        use std::io::Read;
        let mut header = [0u8; 512];
        let count = std::fs::File::open(request.output).ok()?.read(&mut header).ok()?;
        let pe = Le::read::<u32>(&header, 60)? as usize;
        let at = pe.checked_add(88)?;
        let checksum: [u8; 4] = if at.checked_add(4)? <= count {
            header[at..at + 4].try_into().ok()?
        } else {
            use std::io::{Seek, SeekFrom};
            let mut file = std::fs::File::open(request.output).ok()?;
            file.seek(SeekFrom::Start(at as u64)).ok()?;
            let mut bytes = [0u8; 4];
            file.read_exact(&mut bytes).ok()?;
            bytes
        };
        if checksum == [0; 4] {
            return None;
        }
    }
    // A changed command line may differ only in rustc's codegen units, which
    // the patch can add and remove. A link map or base file describes the full
    // link's layout, which a patch would move; a null or in-place relink keeps
    // it, and the side-output proof above checked the map is the one it wrote.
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
    // A performance decline keeps the full link from replanning. A patch
    // still reads the derived facts it needs, so veto only on falling back.
    let performance =
        matches!(&verdict, FastVerdict::Full(miss) if miss.kind() == bald_relink_reason::Kind::Performance);
    if patchable {
        if !request.section_starts.is_empty() {
            if performance {
                bald_input_cache_state::veto_replan(context.cache_read());
            }
            return None;
        }
        let first = selected.is_none();
        match patch(context, cache, request, timer, stats, &warned, selected) {
            Ok(result) => return Some(result),
            Err(miss) => {
                *retry_selection = miss.kind == bald_relink_reason::Kind::Proof
                    && miss.causes().iter().any(|cause| cause.selection_may_change());
                // A retry with the archives' selection patches again.
                if (performance || miss.kind == bald_relink_reason::Kind::Performance) && !(first && *retry_selection) {
                    bald_input_cache_state::veto_replan(context.cache_read());
                }
                mark_hot(context, &miss.changed);
                if let Some(section) = miss.causes().into_iter().find_map(|cause| match cause {
                    bald_relink_reason::Cause::ReserveFull(section) => Some(section),
                    bald_relink_reason::Cause::Other
                    | bald_relink_reason::Cause::ArchiveSelectionChanged
                    | bald_relink_reason::Cause::ArchiveMayReselect
                    | bald_relink_reason::Cause::NewImportChangesBuildId
                    | bald_relink_reason::Cause::InputManifest => None,
                }) {
                    grow_reserve(context, section);
                }
                if stats {
                    eprintln!(
                        "bald: incremental patch declined: {}",
                        bald_relink_reason::Decline::new(miss.kind, &miss.reason)
                    );
                }
                return None;
            }
        }
    } else if performance {
        bald_input_cache_state::veto_replan(context.cache_read());
    }
    if !matches!(verdict, FastVerdict::Full(_)) {
        context.record_cached_dependencies();
    }
    let relinked = !matches!(verdict, FastVerdict::Full(_));
    let update =
        if matches!(&verdict, FastVerdict::Null(plan) if plan.rename.is_none()) { Update::Null } else { Update::Image };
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
        let replay = proof.stage(request).and_then(|()| request.output_transaction.publish());
        if let Err(error) = replay {
            result = Some(Err(error));
        } else {
            let (finished, payload) = proof.finish(cache.read(), request, update);
            if !finished {
                veto_null(context.cache_recorder());
            }
            if let Some(payload) = payload {
                context.defer_before_cache(move |context| payload.save(context.cache_read()));
            }
        }
    }
    if relinked && matches!(result, Some(Ok(()))) {
        match bald_pe_relink_warnings::refresh_metadata(
            &warned,
            request.options.dependent_load_flags.is_some(),
            [request.options.guard_cf, request.options.guard_longjmp, request.options.guard_ehcont],
            request.output,
        ) {
            Ok(warnings) => warnings.iter().for_each(|w| request.diagnostics.warn(format_args!("{w}"))),
            Err(error) => result = Some(Err(error.into())),
        }
    }
    result.map(|r| r.map_err(|e| bald_error::categorize(bald_error_core::ErrorKind::Environment, e)))
}

/// Patch the output in place, or say why the link must run in full.
fn patch(
    context: &InputContext<'_>,
    cache: CacheCommit<'_>,
    request: &LinkRequest<'_, '_>,
    timer: &mut bald_timing::Timer,
    stats: bool,
    warned: &[bald_pe_warning::Warning],
    selected: Option<bald_pe_incr_selection::Selected>,
) -> Result<bald_error_core::Result<()>, bald_pe_incremental::incremental::Miss> {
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
        .filter_map(|input| input.kind.file_path())
        .map(|path| (bald_input_name::stable_input_name(path).into_owned(), path))
        .collect();
    let mut changed = BTreeMap::new();
    let mut repairs = Vec::new();
    let mut budget = 0u64;
    let mut extra_inputs = Vec::new();
    let mut removed = Vec::new();
    let mut recorded = Vec::with_capacity(notes.counts.notes);
    for _ in 0..notes.counts.notes {
        recorded.push(notes.cursor.next_note().ok_or(CACHE)?);
    }
    // Direct provenance distinguishes compiler units from thin-library
    // dependencies whose filenames also end in .rcgu.o. Index only the direct
    // manifest.
    for _ in 0..notes.counts.misses {
        notes.cursor.next_path().ok_or(CACHE)?;
    }
    let old_order = (0..notes.counts.direct_inputs)
        .map(|_| notes.cursor.next_path().map(|p| p.path).ok_or(CACHE))
        .collect::<Result<Vec<_>, _>>()?;
    // A command line may name one input more than once (CMake repeats
    // system libraries); only one name standing for two paths is ambiguous.
    let mut old_direct = rustc_hash::FxHashMap::default();
    for &path in &old_order {
        if *old_direct.entry(bald_input_name::stable_input_name(path)).or_insert(path) != path {
            return Err(bald_relink_reason::Decline::because(
                bald_relink_reason::Cause::InputManifest,
                "ambiguous prior direct input manifest",
            )
            .into());
        }
    }
    let was: Vec<_> = old_order
        .iter()
        .map(|p| bald_input_name::stable_input_name(p))
        .filter(|p| current.contains_key(p.as_ref()))
        .collect();
    let now: Vec<_> = request
        .inputs
        .iter()
        .filter_map(|input| match &input.kind {
            bald_args_common::InputKind::File(p) => Some(bald_input_name::stable_input_name(p)),
            bald_args_common::InputKind::ScriptFile(f) => f.path.to_str().map(bald_input_name::stable_input_name),
            bald_args_common::InputKind::NativeFile(_)
            | bald_args_common::InputKind::Lib(_)
            | bald_args_common::InputKind::Framework(_) => None,
        })
        .filter(|p| old_direct.contains_key(p.as_ref()))
        .collect();
    if was != now {
        return Err("retained direct inputs changed order".into());
    }
    if !notes.cursor.is_finished() {
        return Err(CACHE.into());
    }
    // Each input's current path and stat, in parallel: a big link has tens
    // of thousands, and Windows opens each one to stat it. A codegen unit
    // rustc no longer makes has neither.
    let checks: Vec<_> = {
        use rayon::prelude::*;
        recorded
            .par_iter()
            .map(|note| {
                let stable = bald_input_name::stable_input_name(note.path);
                let direct = old_direct.get(stable.as_ref()).is_some_and(|path| *path == note.path);
                let name = if direct { stable } else { std::borrow::Cow::Borrowed(note.path) };
                if churn_matches && name.ends_with(".rcgu.o") && direct && !current.contains_key(name.as_ref()) {
                    return (name, None);
                }
                let path = current.get(name.as_ref()).copied().unwrap_or(note.path);
                // An input whose attributes by path match its note is
                // unchanged; only the others are opened and stat-ed.
                let unchanged = bald_input_name::path_note_time(Path::new(path)).is_some_and(|(size, time)| {
                    size == note.size && time.mtime_ns == note.mtime_ns && time.stamp == note.stamp
                });
                let stat = (!unchanged).then(|| stat_path(Path::new(path)));
                (name, Some((path, stat)))
            })
            .collect()
    };
    for (note, (name, checked)) in recorded.iter().zip(checks) {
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
        if id.size == note.size && stat_time.mtime_ns == note.mtime_ns && stat_time.stamp == note.stamp {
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
            (InputBytes::Mapped(map), time, bald_input_fingerprint::UNKNOWN_CONTENT_HASH)
        } else {
            let (data, time) = read_stable_patch_candidate(path, id, BUDGET)
                .ok_or_else(|| format!("{path} changed while it was read"))?;
            let digest = probe_hash(&data);
            (InputBytes::Owned(data), time, digest)
        };
        let size = data.as_ref().len() as u64;
        repairs.push((note.size_field_offset, size.to_le_bytes().to_vec()));
        repairs.push((note.mtime_field_offset, time.mtime_ns.to_le_bytes().to_vec()));
        repairs.push((note_stamp_field_offset(note.mtime_field_offset), time.stamp.to_le_bytes().to_vec()));
        repairs.push((note.content_hash_field_offset, digest.to_le_bytes().to_vec()));
        // An unknown hash (an unhashed large input) proves nothing.
        if digest == bald_input_fingerprint::UNKNOWN_CONTENT_HASH || digest != note.content_hash {
            changed.insert(name.into_owned(), data);
        }
    }
    // Codegen-unit objects the cache has no record of: whole, as objects
    // the patch adds (or added before, and proves by their bytes).
    let mut added = false;
    for (name, path) in &current {
        if churn_matches && name.ends_with(".rcgu.o") && !old_direct.contains_key(name.as_str()) {
            added = true;
            let source =
                bald_input_cache_manifest::read(path).ok_or_else(|| format!("{path} changed while it was read"))?;
            extra_inputs.push(source.note.clone());
            changed.insert(name.clone(), InputBytes::Source(source));
        }
    }
    // A successful membership change will publish a complete current manifest.
    let removed_paths: Vec<_> =
        removed.iter().filter_map(|name| old_direct.get(name.as_str()).map(|path| (*path).to_owned())).collect();
    let churned = added || !removed.is_empty();
    renamed |= churned;
    if changed.is_empty() && removed.is_empty() {
        return Err("no input's contents changed".into());
    }
    // The full link's warnings that still hold, by each input's path.
    let path_of = |name: &str| current.get(name).copied().unwrap_or(name).to_owned();
    let weak_warnings = std::cell::OnceCell::new();
    let warnings = bald_pe_relink_warnings::replay_with_weak(
        warned,
        changed.iter().map(|(n, d)| (path_of(n), d.as_ref())),
        removed.iter().map(|n| path_of(n)),
        |_, _| {
            if !request.options.lld_link
                || request.options.allow_duplicate_weak.unwrap_or(request.options.lld_mingw)
                || !request.options.force_multiple
                || churned
                || renamed
                || selected.is_some()
            {
                return false;
            }
            *weak_warnings.get_or_init(|| {
                let prove = || {
                    let bytes = bald_pe_incr_files::read_state(context.cache_read())?;
                    let state = bald_pe_incr_state::state::State::decode(&bytes)?;
                    bald_pe_incr_weak_state::warnings::unchanged(
                        context.cache_read(),
                        &state,
                        changed.iter().map(|(name, data)| (name.as_str(), data.as_ref())),
                        warned.iter().filter_map(|warning| bald_pe_relink_warnings::duplicate_weak_warning(warning)),
                    )
                };
                prove().is_some()
            })
        },
    )?;
    let snapshot_path = patch_path(context.cache_read()).ok_or(CACHE)?;
    let (encoded, recorded) = bald_pe_incr_files::load(context.cache_read());
    if loaded.code_root == [0; 16]
        || !(recorded.as_deref().and_then(bald_pe_incr_state::state::State::recorded_revision)
            == Some(loaded.code_root)
            || encoded.as_deref().and_then(incremental::recorded_generation) == Some(loaded.code_root))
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
    let pseudo = recorded.as_deref().is_some_and(|state| bald_pe_incr_container::recorded_pseudo(state) == Some(true));
    let replacing = if preserve_geometry {
        Err("the map or base file requires fixed contribution geometry".into())
    } else {
        replace(
            Commit {
                absolute: None,
                extra_inputs: extra_inputs.clone(),
                removed_inputs: removed.clone(),
                removed_paths: removed_paths.clone(),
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
        || matches!(
            replace_miss.cause,
            bald_relink_reason::Cause::InputManifest | bald_relink_reason::Cause::ArchiveSelectionChanged
        )
    {
        return Err(replace_miss);
    }
    if stats {
        eprintln!("bald: incremental patch tries in place: {}", replace_miss.reason);
    }
    let both = |miss: incremental::Miss| {
        let mut changed = miss.changed;
        changed.extend(replace_miss.changed.iter().cloned());
        incremental::Miss {
            kind: replace_miss.kind,
            cause: miss.cause,
            replace_cause: replace_miss.cause.clone(),
            reason: format!("{}; in place: {}", replace_miss.reason, miss.reason),
            changed,
        }
    };
    let Some(encoded) = &encoded else {
        return Err(both("the patch snapshot is missing or larger than 128 MiB".into()));
    };
    if loaded.generation == [0; 16] || incremental::recorded_generation(encoded) != Some(loaded.code_root) {
        return Err(both(
            bald_relink_reason::Decline::new(
                bald_relink_reason::Kind::State,
                "the patch snapshot belongs to another cache generation",
            )
            .into(),
        ));
    }
    // Prove the plan against a read-only map first: most declines (a symbol
    // count, a moved section) need no private copy of the whole image.
    if let Some(mapped) = std::fs::File::open(request.output)
        .ok()
        .filter(|file| bald_input_cache_io::stat_file(file) == Some(identity))
        // SAFETY: a read-only map of the output whose identity was just
        // checked; the copy below is read and checked again before use.
        .and_then(|file| unsafe { memmap2::Mmap::map(&file) }.ok())
    {
        let proof = if preserve_geometry {
            incremental::prepare_fixed_geometry(encoded, &changed, &mapped)
        } else {
            incremental::prepare(encoded, &changed, &mapped)
        };
        proof.map_err(both)?;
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
        let (bytes, _) =
            path.to_str().and_then(|path| read_stable_patch_candidate(path, id, 4u64 << 30)).ok_or(unreadable)?;
        timer.phase("pe-patch-pdb-load");
        let writes =
            incremental::prepare_pdb(&mut plan, &bytes, request.options.pdb_page_size, &mut |name| timer.phase(name))
                .map_err(|why| both(why.into()))?;
        timer.phase("pe-patch-pdb-prepare");
        Some((path, id, writes))
    } else {
        None
    };
    let mut overlay = bald_pe_incr_image::image::Image::new(&image);
    for (at, bytes) in &plan.writes {
        overlay.write(*at, bytes).map_err(|why| both(why.into()))?;
    }
    overlay.discard_unchanged_pages();
    let checksum = overlay.refresh_pe_checksum().map_err(|why| both(why.into()))?;
    drop(overlay);
    if let Some(write) = checksum {
        plan.writes.push(write);
    }
    for (at, bytes) in &plan.writes {
        image
            .get_mut(*at..at.saturating_add(bytes.len()))
            .ok_or("a patch write is outside the output")?
            .copy_from_slice(bytes);
    }
    let revision = bald_cache_generation::fresh();
    let mut snapshot = plan.snapshot;
    incremental::bind_revision(&mut snapshot, revision).ok_or("cannot commit the patch snapshot revision")?;
    let snapshot = incremental::finish_snapshot(snapshot, &image);
    commit(
        &Commit {
            absolute: None,
            extra_inputs,
            removed_inputs: removed.clone(),
            removed_paths,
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
) -> Result<bald_error_core::Result<()>, bald_pe_incremental::incremental::Miss> {
    if !bald_env::pe_replace() {
        return Err("re-placing is off (BALD_INTERNAL_TEST_PE_REPLACE=0)".into());
    }
    // The full link drops these sections from, and applies `--wrap`'s
    // renames to, every object; the patch reads changed objects as they are.
    if !c.request.options.discard_sections.is_empty() || !c.request.wrap.is_empty() {
        return Err("re-placing applies neither /DISCARD-SECTION nor --wrap".into());
    }
    let Some((state_path, state)) = state_path(c.context.cache_read()).and_then(|path| {
        preloaded.or_else(|| bald_pe_incr_files::read_state(c.context.cache_read())).map(|state| (path, state))
    }) else {
        return Err("the re-placing state is missing".into());
    };
    if c.request.options.auto_import && bald_pe_incr_container::recorded_pseudo(&state) != Some(true) {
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
    let revision =
        c.context.cache_read().loaded().map(|loaded| loaded.code_root).ok_or("missing PE commit revision")?;
    if bald_pe_incr_state::state::State::recorded_revision(&state) != Some(revision) {
        return Err(bald_relink_reason::Decline::new(
            bald_relink_reason::Kind::State,
            "the re-placing state belongs to another committed PE update",
        )
        .into());
    }
    let snapshot =
        snapshot.filter(|bytes| bald_pe_incremental::incremental::recorded_generation(bytes) == Some(revision));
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
    let source_path = (c.request.options.pdb_source_path.as_ref()).map(|p| bald_input_file_name::of_path(p));
    let input = pdb.as_ref().map(|(_, _, bytes)| bald_pe_incr_pdb::PdbInput {
        bytes,
        page_size: c.request.options.pdb_page_size,
        code_publics: !c.request.options.lld_link,
        uses: packed_uses.or_else(|| uses.as_deref().and_then(|uses| Some([&uses.first()?[..], &uses.get(1)?[..]]))),
        source_path: source_path.as_deref(),
        fixed_guid: !c.request.options.lld_link && c.request.gnu_build_id.and_then(GnuBuildId::guid).is_some(),
    });
    let narrow = bald_pe_incr_narrow::patch(&state, snapshot, changed, removed, &output, input.as_ref(), &mut |name| {
        timer.phase(name)
    });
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
                        bald_args_common::InputKind::File(path) => {
                            Some((bald_input_name::stable_input_name(path).into_owned(), path.to_string()))
                        }
                        bald_args_common::InputKind::ScriptFile(file) => file
                            .path
                            .to_str()
                            .map(|path| (bald_input_name::stable_input_name(path).into_owned(), path.to_owned())),
                        bald_args_common::InputKind::NativeFile(_)
                        | bald_args_common::InputKind::Lib(_)
                        | bald_args_common::InputKind::Framework(_) => None,
                    })
                    .collect::<rustc_hash::FxHashMap<_, _>>()
            });
            paths.get(name).cloned().unwrap_or_else(|| name.to_owned())
        };
        let mut source = bald_pe_incr::replay::Output::new(&output, c.cache.read());
        source.append_import_dlls = !c.request.options.lld_link && !c.request.ld_lld;
        source.weak_duplicate_diagnostics = c.request.options.lld_link
            && !c.request.options.allow_duplicate_weak.unwrap_or(c.request.options.lld_mingw);
        source.added_units =
            Some(c.extra_inputs.iter().map(|n| bald_input_name::stable_input_name(&n.path).into_owned()).collect());
        source.removed_paths = c.removed_paths.clone();
        source.selected = selected;
        bald_pe_incr::replay::patch(&state, changed, removed, source, input, &resolve, &mut |name| timer.phase(name))
    }
    .map_err(|miss| bald_pe_incremental::incremental::Miss {
        kind: miss.kind,
        cause: miss.cause,
        replace_cause: bald_relink_reason::Cause::Other,
        reason: format!("re-placing: {}", miss.reason),
        changed: miss.cold,
    })?;
    let prefix = packed
        .as_ref()
        .map(|p| {
            p.update(next_snapshot.as_deref(), patched.pdb.as_ref().and_then(|p| p.uses.as_ref()))
                .ok_or("packed state update exceeds its proof")
        })
        .transpose()?;
    if let Some(tables) = prefix.as_ref().and_then(|p| p.spill.as_ref()) {
        c.saves.extend(uses_paths.iter().flatten().cloned().zip(tables.iter().cloned()));
    }
    timer.phase("pe-replace");
    c.len = (patched.len != output.len()).then_some(patched.len as u64);
    drop(output);
    drop(uses);
    c.absolute = patched.absolute;
    c.extra_inputs.extend(patched.extra_inputs);
    c.writes = patched.writes;
    c.revision = patched.revision;
    if let (Some((path, id, map)), Some(writes)) = (pdb, patched.pdb) {
        drop(map);
        let paths = uses_paths.into_iter().flatten();
        let written = writes.uses.into_iter().flatten();
        if packed_uses.is_none() {
            c.tails.extend(paths.zip(written));
        }
        c.pdb = Some((path, id, bald_pe_incremental::incremental::PdbPlan { writes: writes.writes, len: writes.len }));
    }
    // The state's name tables are the full link's; rewrite only the rest,
    // in place, rather than a whole new file of tens of MiB.
    let (at, tail) = patched.state;
    let len = (at + tail.len()) as u64;
    let mut state_writes = prefix.map_or_else(Vec::new, |p| p.writes);
    state_writes.push((at as u64, tail));
    // The state's checksum as the rewrite leaves it, from the bytes read.
    let check = bald_input_cache_check::rewritten_file_check(&state, &state_writes, len)
        .ok_or("cannot check the rewritten re-placing state")?;
    let check_path = state_check_path(c.context.cache_read()).ok_or("the relink cache is unreadable")?;
    c.saves.push((check_path, check.to_le_bytes().to_vec()));
    c.tails.push((state_path, (state_writes, len)));
    commit(&c, timer)
}

/// A changed input: read whole, or mapped when large.
enum InputBytes {
    Owned(Vec<u8>),
    Mapped(memmap2::Mmap),
    Source(bald_input_cache_manifest::Source),
}

impl AsRef<[u8]> for InputBytes {
    fn as_ref(&self) -> &[u8] {
        match self {
            InputBytes::Owned(bytes) => bytes,
            InputBytes::Mapped(map) => map,
            InputBytes::Source(source) => source.bytes(),
        }
    }
}
