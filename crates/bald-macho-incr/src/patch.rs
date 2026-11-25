//! Patch an `--incremental` image: re-place the changed objects, rewrite
//! the tables they appear in, re-sign, and record the new state.

use bald_fast_relink_plan::ForeignChanges;
use bald_input_cache_state::CacheCommit;
use bald_input_load::InputContext;
use bald_macho_incr_changed::{Changed, Changes, changed_objects, selected_first};
use bald_macho_incr_image::image::OutputImage;
use bald_macho_incr_image::overlay::Overlay;
use bald_macho_incr_linkedit::linkedit::SymbolOptions;
use bald_macho_incr_place::place::Split;
use bald_macho_incr_slots::{LocalSlot, LocalSource, NewSlots};
use bald_macho_incr_state::StateView;
use bald_macho_patch_snapshot::{MemberKind, MemberRecord, ObjectRecord, Snapshot};
use bald_output_io::OutputTransaction;
use std::path::Path;

pub struct PatchRequest<'a, 'link, 'cache> {
    pub context: &'a InputContext<'link>,
    pub cache: CacheCommit<'cache>,
    pub output: &'a Path,
    pub transaction: &'a OutputTransaction,
    pub split: Split,
    pub symbols: SymbolOptions<'a>,
    pub dylibs: bald_macho_incr_imports::DylibSearch<'a>,
    pub no_weak_imports: bool,
    pub optimize_hints: bool,
    pub no_inits: bool,
    pub hidden_archives: &'a [std::path::PathBuf],
    /// Names command-line roots require to remain defined. Their values may
    /// change when no retained address consumer prevents it.
    pub required: &'a [&'a str],
    pub entry: Option<&'a str>,
    pub static_executable: bool,
    pub init: Option<&'a str>,
    /// Whether the full link moves constant `__DATA` sections to
    /// `__DATA_CONST` for an image of this architecture, renaming nothing else.
    pub data_const: &'a dyn Fn(bald_macho_core::Arch) -> bool,
}

/// `phase` names each finished stage, for `--stats`.
pub fn patch(
    request: &PatchRequest<'_, '_, '_>,
    changes: &ForeignChanges,
    phase: &mut dyn FnMut(&str),
) -> Result<(), bald_relink_reason::Decline> {
    let cache_path = request.cache.cache_path().ok_or("no relink cache")?;
    let state_path = bald_macho_incr_state::path_beside(cache_path);
    let snapshot_path = bald_macho_patch_snapshot::path_beside(cache_path);
    let state_file = match bald_input_cache_io::open_regular(&state_path, false) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            // Some derived layouts retain only the ordinary snapshot. It
            // proves unchanged shapes and relocation windows before copying
            // body bytes; structural edits still decline and fully relink.
            #[cfg(not(unix))]
            return Err("no incremental state".into());
            #[cfg(unix)]
            return bald_macho_patch::patch::patch(
                &bald_macho_patch::patch::PatchRequest {
                    context: request.context,
                    cache: request.cache,
                    output: request.output,
                    transaction: request.transaction,
                },
                changes,
            )
            .map_err(bald_relink_reason::Decline::proof);
        }
        Err(_) => return Err("no incremental state".into()),
    };
    // SAFETY: a read-only view of a state file that is only ever replaced by renaming a new one over it, which leaves this mapping intact.
    let state_map = unsafe { memmap2::Mmap::map(&state_file) }.map_err(|_| "no incremental state")?;
    // A plain-byte patch reads only object names here, and renames them in
    // a checked copy after the link; the general placer checks it first.
    let state = bald_macho_incr_state::ObjectNames::read(&state_map).ok_or("the incremental state is unreadable")?;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(!cfg!(target_os = "macos"))
        .open(request.output)
        .map_err(|_| "the output cannot be opened")?;
    let loaded = request.context.cache_read().loaded().ok_or("no relink cache")?;
    let (metadata, identity) =
        bald_input_cache_io::stat_file_with_metadata(&file).ok_or("the output cannot be read")?;
    // A restored copy of the output is a new file with the old contents.
    if !bald_input_cache_io::is_loaded_output(loaded, &metadata, identity, changes.cache.output_restored) {
        return Err("the output changed".into());
    }
    let image = OutputImage::read(&file).ok_or("the output is not an incremental image bald wrote")?;
    let uuid = &image.head[image.uuid_field..image.uuid_field + 16];
    if uuid != state.uuid {
        return Err("the incremental state describes another image".into());
    }
    // The plain-byte proof reads and checks the snapshot itself, and hands
    // it on if it declines without changing it.
    #[cfg_attr(not(unix), expect(unused_mut))]
    let mut declined: Option<Box<Snapshot>> = None;
    #[cfg(unix)]
    if let Some(result) = bald_macho_patch::incremental::patch(
        &bald_macho_patch::patch::PatchRequest {
            context: request.context,
            cache: request.cache,
            output: request.output,
            transaction: request.transaction,
        },
        changes,
        &state,
        &mut declined,
    ) {
        phase("patch-plain");
        return result.map_err(Into::into);
    }
    let state = StateView::parse(&state_map).ok_or("the incremental state is unreadable")?;
    let mut snapshot = match declined {
        Some(snapshot) => *snapshot,
        None => bald_input_cache_io::read_regular(&snapshot_path)
            .ok()
            .and_then(|bytes| Snapshot::decode(&bytes))
            .ok_or("no patch snapshot")?,
    };
    if snapshot.generation != loaded.generation {
        return Err("the patch snapshot describes another cache generation".into());
    }
    if uuid != snapshot.uuid {
        return Err("the patch snapshot describes another image".into());
    }
    // Use the same candidate spelling and order as the full writer. The command may name `foo` while the selected symbol is `_foo`.
    let entry = request
        .entry
        .map(|name| {
            bald_macho_core::entry_candidates(name, request.static_executable)
                .into_iter()
                .find(|name| {
                    state
                        .global(name)
                        .is_some_and(|g| g.addr != 0 || g.flags & bald_macho_incr_state::GlobalState::ABSOLUTE != 0)
                })
                .ok_or("the recorded entry definition is missing")
        })
        .transpose()?;
    let roots = crate::roots::Roots::new(request.symbols.aliases, request.required);
    let entry_target = entry.as_deref().map(|name| roots.target(name));
    let init_target = request.init.map(|name| roots.target(name));
    phase("patch-load");
    let Changes { objects: mut changed, removed, mut archives, renamed, unlinked_defines, mut candidates } =
        changed_objects(request.context, &state, &snapshot, changes)?;
    // An edit large enough that patching would not beat a full link links in full, which also restores the reserves.
    let changed_bytes: u64 = changed.iter().map(|object| object.data.len() as u64).sum();
    if !bald_performance_policy::macho::PRODUCTION.incremental_patch_pays(changed_bytes, state.object_bytes)
        && !(changed.len() == 1
            && bald_macho_incr_data::pays(changed[0].data)
            && changes.files.iter().all(|input| input.read_time.is_some()))
    {
        return Err(bald_relink_reason::Decline::new(
            bald_relink_reason::Kind::Performance,
            format!(
                "the edit changes {changed_bytes} of {} object bytes, more than a patch pays for",
                state.object_bytes
            ),
        ));
    }
    let maybe_dense =
        cfg!(target_os = "macos") && changed_bytes > 2 << 20 && changed_bytes > u64::from(image.signature.offset) / 4;
    let prepared = if maybe_dense {
        None
    } else {
        bald_output_io::prepare_signed_patch(request.output, Some(&file), request.transaction)
            .map_err(|error| format!("the output clone cannot be prepared: {error}"))?
    };
    let mut costed_objects = changed.len();
    // The changed objects' old atoms and the symbol table are read later: have the system fetch them meanwhile.
    let mut ahead: Vec<(u64, u64)> = (changed.iter())
        .flat_map(|object| state.atoms(object.index))
        .filter_map(|atom| Some((image.file_offset(atom.addr)?, atom.slot.max(1))))
        .collect();
    ahead.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::new();
    for (at, len) in ahead {
        match merged.last_mut() {
            Some((start, run)) if at <= *start + *run + (64 << 10) => {
                *run = (*run).max(at + len - *start);
            }
            _ => merged.push((at, len)),
        }
    }
    merged.push((u64::from(image.symtab.symoff), u64::from(image.symtab.nsyms) * 16));
    bald_macho_incr_image::image::read_ahead(&file, &merged);
    let old_bytes =
        |address: u64, len: usize| image.file_offset(address).and_then(|at| OutputImage::read_at(&file, at, len));
    // Objects whose dropped definitions the changed ones need join them up front; another round finds any this misses.
    // Weak names this image exports (MH_WEAK_DEFINES) may have been coalesced with by other images; its own references to weak names
    // (MH_BINDS_TO_WEAK) go through dyld.
    let header_flags = u32::from_le_bytes(image.head[24..28].try_into().unwrap_or_default());
    let split = bald_macho_incr_place::place::Split {
        weak_exports: header_flags & 0x8000 != 0,
        binds_to_weak: header_flags & 0x1_0000 != 0,
        data_const: (request.data_const)(image.arch),
        ..request.split
    };
    let parse = |changed: &[Changed]| {
        bald_macho_incr_changed::parse(changed, request.hidden_archives, request.no_inits, request.dylibs.platform)
    };
    let mut parsed = parse(&changed)?;
    bald_macho_incr_changed::selection::check(
        &state,
        &changed,
        &parsed,
        &removed,
        (request.context, &snapshot, changes, &renamed),
        &roots.required().chain(entry_target).chain(init_target).collect::<Vec<_>>(),
    )?;
    let pulled = bald_macho_incr_pull::dropped_definers(&changed, &parsed, &state, &removed);
    if !pulled.is_empty() {
        let loaded = bald_macho_incr_pull::load_objects(request.context, &state, &pulled, &renamed)?;
        parsed.extend(parse(&loaded)?);
        changed.extend(loaded);
    }
    let mut parsed = Some(parsed);

    let mut flat_providers = rustc_hash::FxHashMap::default();
    let mut new_imports = rustc_hash::FxHashMap::default();
    let mut mini = loop {
        if changed.len() != costed_objects {
            let changed_bytes: u64 = changed.iter().map(|object| object.data.len() as u64).sum();
            if !bald_performance_policy::macho::PRODUCTION.incremental_patch_pays(changed_bytes, state.object_bytes) {
                return Err(bald_relink_reason::Decline::new(
                    bald_relink_reason::Kind::Performance,
                    format!(
                        "the dependency closure changes {changed_bytes} of {} object bytes, more than a patch pays for",
                        state.object_bytes
                    ),
                ));
            }
            costed_objects = changed.len();
        }
        let before = (changed.len(), new_imports.len());
        let objects = match parsed.take() {
            Some(objects) => objects,
            None => parse(&changed)?,
        };
        match bald_macho_incr_place::place::prepare(
            image.arch,
            &changed,
            objects,
            &state,
            split,
            &old_bytes,
            &new_imports,
            &removed,
            &|name| entry_target == Some(name) || init_target == Some(name),
            &|name| roots.requires(name),
            (request.symbols.exported, request.symbols.unexported),
        ) {
            Ok(mini) => break mini,
            Err(bald_macho_incr_place::place::Refusal::Fail(reason)) => return Err(reason),
            Err(bald_macho_incr_place::place::Refusal::More { pull, mut imports }) => {
                // A member an archive gained is selected by what it defines.
                for candidate in &mut candidates {
                    if candidate.linked.is_some() || !(candidate.defines.iter()).any(|name| imports.contains(name)) {
                        continue;
                    }
                    selected_first(&snapshot, &archives, &candidate.defines, &imports)?;
                    let dylibs = (request.context, &image, &request.dylibs);
                    bald_macho_incr_imports::unexported(dylibs, &candidate.defines, &imports)?;
                    imports.retain(|name| !candidate.defines.contains(name));
                    let index = state.object_count()
                        + (changed.iter()).filter(|object| object.index >= state.object_count()).count();
                    candidate.linked = Some(index);
                    changed.push(Changed { index, name: candidate.name.clone(), data: candidate.data });
                    archives[candidate.archive].1[candidate.member].unlinked = None;
                }
                if let Some(name) = imports.iter().find(|name| unlinked_defines.contains(*name)) {
                    return Err(format!("{name} is newly needed, and a member the link left out defines it").into());
                }
                if !imports.is_empty() {
                    bald_macho_incr_changed::check_archive_imports(
                        request.context,
                        &snapshot,
                        changes,
                        &archives,
                        &renamed,
                        &imports,
                    )?;
                    let optional = if header_flags & 0x80 == 0 {
                        state
                            .imports()
                            .enumerate()
                            .filter(|(index, _)| state.strong_import_users(*index) != 0)
                            .map(|(_, import)| import.name.to_owned())
                            .collect()
                    } else {
                        Vec::new()
                    };
                    let resolved = bald_macho_incr_imports::resolve(
                        request.context,
                        &image,
                        &request.dylibs,
                        &imports,
                        &optional,
                    )?;
                    new_imports.extend(resolved.imports);
                    flat_providers.extend(resolved.providers);
                }
                // What the pulled objects pull in turn, from the names each refers to, so that one more round places them all.
                let mut present: rustc_hash::FxHashSet<usize> =
                    (changed.iter()).map(|object| object.index).chain(removed.iter().copied()).collect();
                let pull = bald_macho_incr_pull::dependency_closure(&state, pull, &mut present);
                changed.extend(bald_macho_incr_pull::load_objects(request.context, &state, &pull, &renamed)?);
                if (changed.len(), new_imports.len()) == before {
                    return Err("the dependency closure made no progress".into());
                }
            }
        }
    };
    if let Some(candidate) =
        (candidates.iter()).find(|candidate| candidate.linked.is_none() && candidate.selection_unknown)
    {
        return Err(format!("whether a full link selects {}, which nothing needs, is not known", candidate.name).into());
    }
    bald_macho_incr_objc::prepare(&mut mini, &state, &new_imports)?;
    if let Some((requested, selected)) = request.entry.zip(entry.as_deref()) {
        for name in bald_macho_core::entry_candidates(requested, request.static_executable) {
            if name == selected {
                break;
            }
            if mini.names.find(name.as_bytes()).is_some_and(|name| mini.globals.contains_key(&name)) {
                return Err("a newly defined symbol changes entry-point selection".into());
            }
        }
    }
    let mut added_optional = if !new_imports.is_empty() || mini.declared_imports.values().any(|&weak| weak) {
        bald_macho_incr_imports::policy::prepare(
            (request.context, &request.dylibs, &flat_providers),
            request.no_weak_imports,
            &image,
            &state,
            &mut mini,
        )?
    } else {
        Vec::new()
    };
    // A full link drops an import nothing uses any more; a patch does not unbind one.
    let mut uses: rustc_hash::FxHashMap<usize, (i64, i64)> = rustc_hash::FxHashMap::default();
    for &object in mini.old.iter().chain(&mini.removed) {
        for (import, weak, live) in state.import_declarations(object) {
            let delta = uses.entry(import).or_default();
            delta.0 -= i64::from(live);
            delta.1 -= i64::from(!weak);
        }
    }
    for object in 0..mini.objects.len() {
        let (refs, weak_refs, dead_refs) = bald_macho_incr_next::mini_refs(&mini, object);
        for name in refs {
            if let Some(import) = state.import_index(&name) {
                let delta = uses.entry(import).or_default();
                delta.0 += i64::from(dead_refs.binary_search(&name).is_err());
                let weak = weak_refs.binary_search(&name).is_ok();
                delta.1 += i64::from(!weak);
            }
        }
    }
    let newly_used: Vec<String> = uses
        .iter()
        .filter(|(index, (delta, _))| *delta > 0 && state.import_users(**index) == 0)
        .map(|(&index, _)| state.import_at(index).name.to_owned())
        .collect();
    if !newly_used.is_empty() {
        bald_macho_incr_changed::check_archive_imports(
            request.context,
            &snapshot,
            changes,
            &archives,
            &renamed,
            &newly_used,
        )?;
    }
    let strengths = bald_macho_incr_imports::strength::update(
        (request.context, &request.dylibs, &flat_providers),
        request.no_weak_imports,
        &image,
        &state,
        &mut mini,
        &uses,
        &mut added_optional,
    )?;
    let mut slots = bald_macho_incr_slots::allocate(&mut mini, &state, &|name| {
        std::str::from_utf8(name).is_ok_and(|name| state.import(name).is_some())
    })?;
    bald_macho_incr_imports::validate_types(
        request.context,
        &image,
        &request.dylibs,
        &slots,
        &state,
        &new_imports,
        &flat_providers,
    )?;
    let selector_delta = bald_macho_incr_next::selector_deltas(&mini, &state);
    if selector_delta.values().any(|&delta| delta < 0) {
        for selector in state.objc_slots() {
            if selector_delta.get(&selector.stub).is_some_and(|&delta| i64::from(selector.users as u32) + delta <= 0) {
                return Err("a selector stub is no longer used".into());
            }
        }
    }
    if header_flags & 0x10000 != 0 {
        for (name, address) in image.weak_stubs(&file).ok_or("weak call stubs cannot be proved")? {
            let Some(id) = mini.names.find(&name) else {
                continue;
            };
            if !mini.hidden_weak.contains(&id)
                && std::str::from_utf8(&name)
                    .ok()
                    .and_then(|name| state.global(name))
                    .is_some_and(|global| global.flags & bald_macho_incr_state::GlobalState::WEAK != 0)
            {
                mini.imports.weak_stub.insert(id, address);
            }
        }
    }
    phase("patch-place");
    let borrowed_inputs: Vec<_> = if changes.files.iter().all(|input| input.read_time.is_some()) {
        changes.files.iter().map(|input| input.data).collect()
    } else {
        Vec::new()
    };
    let mut relocated =
        bald_macho_incr_tables::relocate::relocate(&mini, &image, request.optimize_hints, &borrowed_inputs)?;
    let (writes, fixups) = bald_macho_incr_imports::contents(&slots, &image)?;
    let mut replaced_fixups =
        bald_macho_incr_body::repair(&mini, &state, &image, &mut relocated, entry_target, init_target)?;
    replaced_fixups.extend(slots.iter().filter_map(|slot| match slot {
        NewSlots::Local(LocalSlot { source: LocalSource::Symbol { .. }, got, .. }) => Some((got.at, got.at + 8)),
        NewSlots::Local(_) | NewSlots::Import(_) | NewSlots::Objc { .. } => None,
    }));
    let fixup_ranges = if replaced_fixups.is_empty() {
        std::borrow::Cow::Borrowed(&mini.old_ranges)
    } else {
        let mut ranges = mini.old_ranges.clone();
        ranges.extend(replaced_fixups);
        std::borrow::Cow::Owned(ranges)
    };
    if slots.iter().any(|slot| slot.objc().is_some()) {
        relocated.writes.extend(bald_macho_incr_objc::emit::geometry(&mini, &image)?);
    }
    relocated.writes.extend(writes);
    relocated.fixups.extend(fixups);
    relocated.fixups.sort_unstable_by_key(|&(at, _)| at);
    phase("patch-relocate");

    let linkedit = image.segment("__LINKEDIT").ok_or("the image has no __LINKEDIT")?;
    if !linkedit.fileoff.is_multiple_of(bald_macho_incr_image::overlay::PAGE) {
        return Err("the image's link-edit data does not start a page".into());
    }
    // The body's writes stay below the link-edit data, which is rebuilt after them.
    let mut overlay = Overlay::new(&file, linkedit.fileoff);
    // Lay the new atoms down, merged into runs first, so that whole pages
    // need not be read: the reserve this patch fills, from each section's old cursor, held
    // nothing, so the gaps between its atoms are zeroed; elsewhere only
    // writes that touch merge.
    let fresh: Vec<(u64, u64)> = (0..state.section_count())
        .filter_map(|index| {
            let section = state.section(index);
            let from = image.file_offset(section.addr + section.cursor)?;
            let to = from + mini.cursors[index].saturating_sub(section.cursor);
            (section.offset != 0 && to > from).then_some((from, to))
        })
        .collect();
    let in_fresh = |from: u64, to: u64| fresh.iter().any(|&(start, end)| start <= from && to <= end);
    let mut writes: Vec<(u64, &[u8])> = relocated
        .borrowed
        .iter()
        .map(|&(at, bytes)| (at, bytes))
        .chain(relocated.writes.iter().map(|(at, bytes)| (*at, bytes.as_slice())))
        .collect();
    writes.sort_by_key(|(at, _)| *at);
    let spans: Vec<(u64, u64)> = (writes.iter()).map(|(at, bytes)| (*at, bytes.len() as u64)).collect();
    bald_macho_incr_clear::fill(&image, &mut overlay, &state, &mini, &spans)?;
    overlay.preload(&spans).ok_or("the output cannot be read")?;
    let mut run: Vec<u8> = Vec::new();
    let mut run_at = 0;
    let mut borrowed_end = None;
    for (at, bytes) in writes {
        if let Some(end) = borrowed_end.take()
            && at > end
            && at - end <= 4096
            && in_fresh(end, at)
        {
            overlay.zero(end, at - end).ok_or("a fresh gap lies outside the file")?;
        }
        if bytes.len() >= 1 << 20 {
            if !run.is_empty() {
                let end = run_at + run.len() as u64;
                overlay.write(run_at, &run).ok_or("a new atom lies outside the file")?;
                run.clear();
                if at > end && at - end <= 4096 && in_fresh(end, at) {
                    overlay.zero(end, at - end).ok_or("a fresh gap lies outside the file")?;
                }
            }
            overlay.write_borrowed(at, bytes).ok_or("a new atom lies outside the file")?;
            borrowed_end = Some(at + bytes.len() as u64);
            continue;
        }
        let end = run_at + run.len() as u64;
        let joins = !run.is_empty() && (at == end || (at > end && at - end <= 4096 && in_fresh(end, at)));
        if !joins && !run.is_empty() {
            overlay.write(run_at, &run).ok_or("a new atom lies outside the file")?;
            run.clear();
        }
        if run.is_empty() {
            run_at = at;
        }
        // Writes never overlap; a gap within a run is fresh reserve.
        run.resize((at - run_at) as usize, 0);
        run.extend_from_slice(bytes);
    }
    if !run.is_empty() {
        overlay.write(run_at, &run).ok_or("a new atom lies outside the file")?;
    }
    let weak_imports = if state.has_weak_dylib_exports {
        bald_macho_incr_imports::imported_weak(
            request.context,
            &image,
            &request.dylibs,
            &relocated.fixups,
            &flat_providers,
        )?
    } else {
        rustc_hash::FxHashSet::default()
    };
    // Dormant cached exports may still hold their provider ordinal. Once used,
    // chained bindings must coalesce weak definitions just like a cold link.
    if image.dyld_info.is_none() && header_flags & 0x80 != 0 && !weak_imports.is_empty() {
        for (_, fixup) in &mut relocated.fixups {
            if let bald_macho_incr_tables::relocate::Fixup::Bind { name, ordinal, .. } = fixup
                && weak_imports.contains(name)
            {
                *ordinal = -3;
            }
        }
        for slot in &mut slots {
            if let NewSlots::Import(import) = slot
                && weak_imports.contains(&import.name)
            {
                import.ordinal = -3;
            }
        }
        for name in &weak_imports {
            if let Some(id) = mini.names.find(name) {
                mini.import_ordinal.insert(id, bald_macho_ids::DylibOrdinal::from_raw(-3));
            }
        }
    }
    let dyld = match image.dyld_info {
        Some(info) => {
            let read = |(offset, size): (u32, u32)| {
                OutputImage::read_at(&file, u64::from(offset), size as usize).ok_or("the dyld info cannot be read")
            };
            if info.lazy_bind.1 != 0 {
                return Err("the image has lazy binds".into());
            }
            let old_bind = read(info.bind)?;
            let (rebase, bind) = bald_macho_incr_tables::classic::restream(
                &image,
                &read(info.rebase)?,
                &old_bind,
                &fixup_ranges,
                &relocated.fixups,
                &strengths,
            )?;
            let (weak_bind, needed) = bald_macho_incr_tables::weak::restream(
                &image,
                &read(info.weak_bind)?,
                &old_bind,
                &mini.old_ranges,
                &fixup_ranges,
                &relocated.fixups,
                &weak_imports,
            )?;
            bald_macho_incr_tables::weak::mark_header(&image, &mut overlay, needed)?;
            bald_macho_incr_linkedit::linkedit::Dyld::Classic { rebase, bind, weak_bind }
        }
        None => {
            if header_flags & 0x10000 != 0 || !weak_imports.is_empty() {
                let retained_weak = state.imports().enumerate().any(|(index, import)| {
                    (import.ordinal == -3 || (import.ordinal != 0 && import.weak_definition))
                        && i64::from(state.import_users(index)) + uses.get(&index).map_or(0, |d| d.0) > 0
                });
                bald_macho_incr_tables::weak::mark_header(
                    &image,
                    &mut overlay,
                    retained_weak || !weak_imports.is_empty(),
                )?;
            }
            let mut chained = OutputImage::read_at(&file, u64::from(image.chained.offset), image.chained.size as usize)
                .ok_or("the chained fixups cannot be read")?;
            bald_macho_incr_tables::fixups::rechain(
                &mut chained,
                &image,
                &mut overlay,
                &fixup_ranges,
                &relocated.fixups,
                &strengths,
            )?;
            bald_macho_incr_linkedit::linkedit::Dyld::Chained(chained)
        }
    };
    bald_macho_incr_tables::unwind::rewrite(&mini, &image, &mut overlay, &relocated.frames)?;
    let (trie_at, trie_len) = bald_macho_incr_linkedit::linkedit::export_trie(&image);
    // Borrowed from the image's map: an unchanged trie is only looked up.
    let (map, read);
    let trie: &[u8] = match overlay.map() {
        Some(mapped) if (trie_at as usize).checked_add(trie_len).is_some_and(|end| end <= mapped.len()) => {
            map = mapped;
            &map[trie_at as usize..trie_at as usize + trie_len]
        }
        _ => {
            read = OutputImage::read_at(&file, trie_at, trie_len).ok_or("the export trie cannot be read")?;
            &read
        }
    };
    let exports = bald_macho_incr_exports::rewrite(&bald_macho_incr_exports::Request {
        trie,
        mini: &mini,
        state: &state,
        exported: request.symbols.exported,
        unexported: request.symbols.unexported,
        aliases: request.symbols.aliases,
        base: image.base(),
        weak_defines: header_flags & 0x8000 != 0,
    })?;
    if exports.is_some() && image.dyld_info.is_some() && state.has_weak_dylib_exports {
        return Err("changed exports need a fresh classic weak-bind stream".into());
    }
    crate::coalescing::check(request, &image, &state, &mini, exports.as_deref().unwrap_or(trie), trie)?;
    let has_weak_exports = if let Some(exports) = &exports {
        let weak = bald_macho_incr_exports::has_weak(exports)?;
        let overrides = if state.has_weak_dylib_exports {
            let names = bald_macho_incr_imports::weak_exports(request.context, &image, &request.dylibs)?;
            bald_macho_incr_exports::has_strong_override(exports, &names)?
        } else {
            false
        };
        let bytes = overlay.read(24, 4).ok_or("the Mach-O header cannot be read")?;
        let flags = u32::from_le_bytes(bytes.try_into().unwrap());
        let flags = (flags & !0x8000) | if weak || overrides { 0x8000 } else { 0 };
        overlay.write(24, &flags.to_le_bytes()).ok_or("weak export header flags cannot be updated")?;
        weak
    } else {
        state.has_weak_exports
    };
    // Exporting a weak definition also means the image binds to weak symbols,
    // even when no relocation happens to reference that definition.
    let flags = overlay.read(24, 4).ok_or("the Mach-O header cannot be read")?;
    let flags = u32::from_le_bytes(flags.try_into().unwrap());
    if has_weak_exports {
        overlay.write(24, &(flags | 0x1_0000).to_le_bytes()).ok_or("weak export header flags cannot be updated")?;
    }
    let added_optional = bald_macho_incr_imports::policy::rewrite(
        (request.context, &request.dylibs, &flat_providers),
        &image,
        &state,
        &mini,
        &uses,
        &mut overlay,
        &added_optional,
    )?;
    phase("patch-tables");
    let tail = bald_macho_incr_linkedit::linkedit::rebuild(
        &file,
        &image,
        &mut overlay,
        &mini,
        &state,
        &renamed,
        &dyld,
        request.symbols,
        &slots,
        exports.as_deref(),
        &strengths,
        &weak_imports,
        &flat_providers,
        &uses,
    )?;
    phase("patch-linkedit");
    let signature = bald_macho_incr_sign::sign(&file, &image, &mut overlay, &tail, &mut snapshot.unsigned_hashes)?;
    phase("patch-sign");

    // Every change is proven: write it.
    let dense = cfg!(target_os = "macos")
        && tail.code_limit > 2 << 20
        && overlay.changed().map(|(_, bytes)| bytes.len() as u64).sum::<u64>() > tail.code_limit / 4;
    let replacement = if dense {
        drop(prepared);
        bald_output_io::fresh_signed_patch(request.output, request.transaction).map(Some)
    } else {
        bald_output_io::stage_prepared_signed_patch(request.output, &file, request.transaction, prepared)
    }
    .map_err(|error| format!("the output cannot be staged: {error}"))?;
    let source = &file;
    let file = replacement.as_ref().unwrap_or(source);
    let dirty = bald_output_clone::write_pages(
        file,
        source,
        overlay.changed().map(|(index, page)| (index * bald_macho_incr_image::overlay::PAGE, page)),
        tail.code_limit,
        &signature.bytes,
        dense,
        &signature.zeros,
    )
    .map_err(|error| format!("cannot write the signed patch: {error}"))?;
    #[cfg(not(unix))]
    if !relocated.borrowed.is_empty() {
        return Err("a borrowed patch input cannot be proved unchanged here".into());
    }
    #[cfg(unix)]
    if !relocated.borrowed.is_empty() && !bald_macho_patch::patch::borrowed_inputs_unchanged(request.context, changes) {
        return Err("a borrowed patch input changed before publication".into());
    }
    request.transaction.publish().map_err(|error| format!("the output cannot be published: {error}"))?;
    bald_input_cache_io::touch_modified(request.output).map_err(|_| "the output cannot be touched")?;
    bald_fast_relink_commit::commit_foreign(request.cache, changes, &dirty);

    // The state and snapshot the next patch reads, written after the link.
    let new_uuid: [u8; 16] = OutputImage::read_at(file, image.uuid_field as u64, 16)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or("the new UUID cannot be read")?;
    // General placement can move even unchanged dependency objects. The old
    // plain-byte atom coordinates are no longer a proof of this layout.
    for member in snapshot.files.iter_mut().flat_map(|file| &mut file.members) {
        if let MemberKind::Linked(object) = &mut member.kind {
            object.structure = None;
        }
    }
    update_snapshot(&mut snapshot, changes, &archives, &renamed);
    snapshot.uuid = new_uuid;
    // The next state is built after the link: it copies every name.
    let (retained_output, retained_cache) = (request.output.to_owned(), cache_path.to_owned());
    request.context.defer(move |context| {
        // APFS pushes a written file's dirty pages as it closes (8 ms for
        // rust-analyzer's): close the published file after the link.
        drop(replacement);
        let record = move || {
            let next = StateView::parse(&state_map).map(|state| {
                let mut next = bald_macho_incr_next::next_state(
                    &state,
                    &mini,
                    &changed,
                    &renamed,
                    &slots,
                    new_uuid,
                    tail.strings_used,
                );
                if !strengths.is_empty() {
                    for import in &mut next.imports {
                        if let Some(&weak) = strengths.get(&import.name) {
                            import.weak = weak;
                        }
                    }
                }
                next.has_weak_exports = has_weak_exports;
                for import in &mut next.imports {
                    import.weak_definition |= weak_imports.contains(import.name.as_bytes());
                }
                next.optional_dylibs.extend(added_optional);
                next.optional_dylibs.sort_unstable();
                next.optional_dylibs.dedup();
                next
            });
            if next.and_then(|next| next.save(&state_path)).is_none() {
                let _ = std::fs::remove_file(&state_path);
            }
            if snapshot.save(&snapshot_path).is_none() {
                let _ = std::fs::remove_file(&snapshot_path);
            }
        };
        bald_output_clone::warm(&retained_output);
        bald_output_clone::cleanup::with_retention(
            context.mac_cleanup_executor(),
            || bald_output_retain::retain(&retained_output, &retained_cache),
            record,
        );
    });
    Ok(())
}

/// The same-size snapshot's file paths and member hashes, which find the
/// next patch's changed members, follow the inputs.
fn update_snapshot(
    snapshot: &mut Snapshot,
    changes: &ForeignChanges,
    archives: &[(String, Vec<bald_macho_incr_changed::ArchiveMember>)],
    renamed: &[(String, String)],
) {
    let previous: rustc_hash::FxHashMap<_, _> = renamed.iter().map(|(old, new)| (new.as_str(), old.as_str())).collect();
    for changed in &changes.files {
        let original = previous.get(changed.path.as_str()).copied().unwrap_or(&changed.path);
        let Some(file) = snapshot.files.iter_mut().find(|file| file.path == original) else {
            continue;
        };
        if let Some((_, members)) = archives.iter().find(|(path, _)| *path == file.path) {
            // Members now, each keeping what was recorded of the member it
            // was; a new one is linked, and no same-size patch's to take.
            let mut was: Vec<Option<MemberRecord>> = std::mem::take(&mut file.members).into_iter().map(Some).collect();
            file.members = (members.iter())
                .map(|member| {
                    let previous =
                        member.recorded.and_then(|index| was.get_mut(index)?.take()).map(|recorded| recorded.kind);
                    let kind = match member.unlinked {
                        Some(symbols) => MemberKind::Unlinked { symbols },
                        None => previous.unwrap_or_else(|| {
                            MemberKind::Linked(ObjectRecord { structure: None, sections: Vec::new() })
                        }),
                    };
                    MemberRecord {
                        name: member.name.clone(),
                        content: member.content,
                        loading: member.loading,
                        providers: member.providers.clone(),
                        kind,
                    }
                })
                .collect();
        } else if let Some(member) = file.members.first_mut() {
            member.content = changed.content_hash;
        }
    }
    let current: rustc_hash::FxHashMap<_, _> = renamed.iter().map(|(old, new)| (old.as_str(), new)).collect();
    for file in &mut snapshot.files {
        if let Some(new) = current.get(file.path.as_str()) {
            file.path.clone_from(new);
        }
    }
}
