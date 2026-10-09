//! Patch an `--incremental` image: re-place the changed objects, rewrite
//! the tables they appear in, re-sign, and record the new state.

use bald_fast_relink_plan::ForeignChanges;
use bald_input_cache_io::write_all_at;
use bald_input_cache_state::CacheCommit;
use bald_input_load::InputContext;
use bald_macho_incr_changed::{Changed, Changes, changed_objects};
use bald_macho_incr_image::image::OutputImage;
use bald_macho_incr_image::overlay::Overlay;
use bald_macho_incr_linkedit::linkedit::SymbolOptions;
use bald_macho_incr_place::place::{Mini, Split};
use bald_macho_incr_state::{
    AtomState, GlobalState, IncrState, ObjectState, SectionState, StateView,
};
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
    pub dylibs: crate::imports::DylibSearch<'a>,
    /// Names whose address the image's own tables hold: its entry point
    /// and `-init` function.
    pub held: &'a [&'a str],
}

/// `phase` names each finished stage, for `--stats`.
pub fn patch(
    request: &PatchRequest<'_, '_, '_>,
    changes: &ForeignChanges,
    phase: &mut dyn FnMut(&str),
) -> Result<(), String> {
    let cache_path = request.cache.cache_path().ok_or("no relink cache")?;
    let state_path = bald_macho_incr_state::path_beside(cache_path);
    let snapshot_path = bald_macho_patch_snapshot::path_beside(cache_path);
    let state_file = std::fs::File::open(&state_path).map_err(|_| "no incremental state")?;
    // SAFETY: a read-only view of a state file that is only ever replaced
    // by renaming a new one over it, which leaves this mapping intact.
    let state_map =
        unsafe { memmap2::Mmap::map(&state_file) }.map_err(|_| "no incremental state")?;
    let state = StateView::parse(&state_map).ok_or("the incremental state is unreadable")?;
    let mut snapshot = std::fs::read(&snapshot_path)
        .ok()
        .and_then(|bytes| Snapshot::decode(&bytes))
        .ok_or("no patch snapshot")?;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(request.output)
        .map_err(|_| "the output cannot be opened")?;
    let loaded = request
        .context
        .cache_read()
        .loaded()
        .ok_or("no relink cache")?;
    let identity = bald_input_cache_io::stat_file(&file).ok_or("the output cannot be read")?;
    // A restored copy of the output is a new file with the old contents.
    let same_file = changes.cache.output_restored
        || (identity.inode, identity.device) == (loaded.out_ino, loaded.out_dev);
    if !same_file || (identity.size, identity.mtime_ns) != (loaded.out_size, loaded.out_mtime_ns) {
        return Err("the output changed".into());
    }
    let image =
        OutputImage::read(&file).ok_or("the output is not an incremental image bald wrote")?;
    let uuid = &image.head[image.uuid_field..image.uuid_field + 16];
    if uuid != state.uuid {
        return Err("the incremental state describes another image".into());
    }
    phase("patch-load");
    let Changes {
        objects: mut changed,
        removed,
        mut archives,
        renamed,
        unlinked_defines,
        mut candidates,
    } = changed_objects(request.context, &state, &snapshot, changes)?;
    // An edit large enough that patching would not beat a full link links
    // in full, which also restores the reserves.
    let changed_bytes: u64 = changed.iter().map(|object| object.data.len() as u64).sum();
    if !bald_performance_policy::macho::PRODUCTION
        .incremental_patch_pays(changed_bytes, state.object_bytes)
    {
        return Err(format!(
            "the edit changes {changed_bytes} of {} object bytes, more than a patch pays for",
            state.object_bytes
        ));
    }
    // The changed objects' old atoms and the symbol table are read later:
    // have the system fetch them meanwhile.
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
    merged.push((
        u64::from(image.symtab.symoff),
        u64::from(image.symtab.nsyms) * 16,
    ));
    bald_macho_incr_image::image::read_ahead(&file, &merged);
    let old_bytes = |address: u64, len: usize| {
        image
            .file_offset(address)
            .and_then(|at| OutputImage::read_at(&file, at, len))
    };
    // Objects whose dropped definitions the changed ones need join them,
    // a few rounds at most.
    // Objects whose dropped definitions the changed ones need join them up
    // front; another round finds any this misses.
    let refusal = |refusal| match refusal {
        bald_macho_incr_place::place::Refusal::Fail(reason) => reason,
        _ => "the changed objects cannot be parsed".to_owned(),
    };
    // Weak names this image exports (MH_WEAK_DEFINES) may have been
    // coalesced with by other images; its own references to weak names
    // (MH_BINDS_TO_WEAK) go through dyld.
    let header_flags = u32::from_le_bytes(image.head[24..28].try_into().unwrap_or_default());
    let split = bald_macho_incr_place::place::Split {
        weak_exports: header_flags & 0x8000 != 0,
        binds_to_weak: header_flags & 0x1_0000 != 0,
        ..request.split
    };
    let mut parsed = bald_macho_incr_place::place::parse(&changed).map_err(refusal)?;
    let pulled = crate::pull::dropped_definers(&changed, &parsed, &state, &removed);
    if !pulled.is_empty() {
        let loaded = crate::pull::load_objects(request.context, &state, &pulled, &renamed)?;
        parsed.extend(bald_macho_incr_place::place::parse(&loaded).map_err(refusal)?);
        changed.extend(loaded);
    }
    let mut parsed = Some(parsed);
    let mut rounds = 0;
    let mut new_imports = rustc_hash::FxHashMap::default();
    let mut mini = loop {
        let objects = match parsed.take() {
            Some(objects) => objects,
            None => bald_macho_incr_place::place::parse(&changed).map_err(refusal)?,
        };
        match bald_macho_incr_place::place::prepare(
            &changed,
            objects,
            &state,
            split,
            &old_bytes,
            &new_imports,
            &removed,
            &|name| request.held.contains(&name),
        ) {
            Ok(mini) => break mini,
            Err(bald_macho_incr_place::place::Refusal::Fail(reason)) => return Err(reason),
            Err(bald_macho_incr_place::place::Refusal::More { pull, mut imports }) => {
                rounds += 1;
                if rounds > 4 {
                    return Err("the changed objects keep needing more".into());
                }
                // A member an archive gained is selected by what it defines.
                for candidate in &mut candidates {
                    if candidate.object.index != usize::MAX
                        || !(candidate.defines.iter()).any(|name| imports.contains(name))
                    {
                        continue;
                    }
                    imports.retain(|name| !candidate.defines.contains(name));
                    candidate.object.index = state.object_count()
                        + (changed.iter())
                            .filter(|object| object.index >= state.object_count())
                            .count();
                    changed.push(Changed {
                        index: candidate.object.index,
                        name: candidate.object.name.clone(),
                        data: candidate.object.data,
                    });
                    archives[candidate.archive].1[candidate.member].unlinked = None;
                }
                if let Some(name) = imports.iter().find(|name| unlinked_defines.contains(*name)) {
                    return Err(format!(
                        "{name} is newly needed, and a member the link left out defines it"
                    ));
                }
                if !imports.is_empty() {
                    new_imports.extend(crate::imports::resolve(
                        request.context,
                        &image,
                        &request.dylibs,
                        &imports,
                    )?);
                }
                // What the pulled objects pull in turn, from the names each
                // refers to, so that one more round places them all.
                let mut present: rustc_hash::FxHashSet<usize> = (changed.iter())
                    .map(|object| object.index)
                    .chain(removed.iter().copied())
                    .collect();
                let mut queue: Vec<usize> = pull
                    .into_iter()
                    .filter(|&index| present.insert(index))
                    .collect();
                let mut pull = Vec::new();
                while let Some(index) = queue.pop() {
                    pull.push(index);
                    for global in state.refs(index) {
                        let global = state.global_at(global);
                        let definer = global.definer as usize;
                        if global.addr == 0 && global.definer != u32::MAX && present.insert(definer)
                        {
                            queue.push(definer);
                        }
                    }
                }
                pull.sort_unstable();
                changed.extend(crate::pull::load_objects(
                    request.context,
                    &state,
                    &pull,
                    &renamed,
                )?);
            }
        }
    };
    if let Some(candidate) = (candidates.iter())
        .find(|candidate| candidate.object.index == usize::MAX && candidate.selection_unknown)
    {
        return Err(format!(
            "whether a full link selects {}, which nothing needs, is not known",
            candidate.object.name
        ));
    }
    let slots = bald_macho_incr_slots::allocate(&mut mini, &|name| {
        std::str::from_utf8(name).is_ok_and(|name| state.import(name).is_some())
    })?;
    phase("patch-place");
    let mut relocated = bald_macho_incr_tables::relocate::relocate(&mini, &image)?;
    let (writes, fixups) = crate::imports::contents(&slots, &image)?;
    relocated.writes.extend(writes);
    relocated.fixups.extend(fixups);
    relocated.fixups.sort_unstable_by_key(|&(at, _)| at);
    phase("patch-relocate");

    let linkedit = image
        .segment("__LINKEDIT")
        .ok_or("the image has no __LINKEDIT")?;
    if !linkedit
        .fileoff
        .is_multiple_of(bald_macho_incr_image::overlay::PAGE)
    {
        return Err("the image's link-edit data does not start a page".into());
    }
    // The body's writes stay below the link-edit data, which is rebuilt
    // after them.
    let mut overlay = Overlay::new(&file, linkedit.fileoff);
    // Freed code traps; other old atoms keep their bytes: nothing reaches
    // them, and a literal may still serve another object's folded copy.
    bald_macho_incr_tables::trap::fill(&image, &mut overlay, &state, &mini)?;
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
    let in_fresh =
        |from: u64, to: u64| fresh.iter().any(|&(start, end)| start <= from && to <= end);
    let mut writes: Vec<&(u64, Vec<u8>)> = relocated.writes.iter().collect();
    writes.sort_unstable_by_key(|(at, _)| *at);
    let spans: Vec<(u64, u64)> = (writes.iter())
        .map(|(at, bytes)| (*at, bytes.len() as u64))
        .collect();
    overlay.preload(&spans).ok_or("the output cannot be read")?;
    let mut run: Vec<u8> = Vec::new();
    let mut run_at = 0;
    for (at, bytes) in writes {
        let end = run_at + run.len() as u64;
        let joins = !run.is_empty()
            && (*at == end || (*at > end && *at - end <= 4096 && in_fresh(end, *at)));
        if !joins && !run.is_empty() {
            overlay
                .write(run_at, &run)
                .ok_or("a new atom lies outside the file")?;
            run.clear();
        }
        if run.is_empty() {
            run_at = *at;
        }
        // Writes never overlap; a gap within a run is fresh reserve.
        run.resize((*at - run_at) as usize, 0);
        run.extend_from_slice(bytes);
    }
    if !run.is_empty() {
        overlay
            .write(run_at, &run)
            .ok_or("a new atom lies outside the file")?;
    }
    let dyld = match image.dyld_info {
        Some(info) => {
            let read = |(offset, size): (u32, u32)| {
                OutputImage::read_at(&file, u64::from(offset), size as usize)
                    .ok_or("the dyld info cannot be read")
            };
            if info.lazy_bind.1 != 0 {
                return Err("the image has lazy binds".into());
            }
            let (rebase, bind) = bald_macho_incr_tables::classic::restream(
                &image,
                &read(info.rebase)?,
                &read(info.bind)?,
                &mini.old_ranges,
                &relocated.fixups,
            )?;
            bald_macho_incr_linkedit::linkedit::Dyld::Classic { rebase, bind }
        }
        None => {
            let mut chained = OutputImage::read_at(
                &file,
                u64::from(image.chained.offset),
                image.chained.size as usize,
            )
            .ok_or("the chained fixups cannot be read")?;
            bald_macho_incr_tables::fixups::rechain(
                &mut chained,
                &image,
                &mut overlay,
                &mini.old_ranges,
                &relocated.fixups,
            )?;
            bald_macho_incr_linkedit::linkedit::Dyld::Chained(chained)
        }
    };
    bald_macho_incr_tables::unwind::rewrite(&mini, &image, &mut overlay, &relocated.frames)?;
    let (trie_at, trie_len) = bald_macho_incr_linkedit::linkedit::export_trie(&image);
    let trie =
        OutputImage::read_at(&file, trie_at, trie_len).ok_or("the export trie cannot be read")?;
    let exports = bald_macho_incr_exports::rewrite(&bald_macho_incr_exports::Request {
        trie: &trie,
        mini: &mini,
        state: &state,
        exported: request.symbols.exported,
        unexported: request.symbols.unexported,
        aliases: request.symbols.aliases,
        base: image.base(),
        weak_defines: header_flags & 0x8000 != 0,
    })?;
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
    )?;
    phase("patch-linkedit");
    let signature = bald_macho_incr_linkedit::sign::sign(&file, &image, &mut overlay, &tail)?;
    phase("patch-sign");

    // Every change is proven: write it.
    bald_output_io::stage_for_patch(
        request.output,
        &file,
        request.transaction,
        bald_output_io::OutputMode::Executable,
    )
    .map_err(|error| format!("the output cannot be staged: {error}"))?;
    let io = |result: std::io::Result<()>| {
        result.map_err(|error| format!("cannot write the output: {error}"))
    };
    // Runs of adjacent pages go out in one write each.
    let mut run: Vec<u8> = Vec::new();
    let mut run_start = 0;
    for (index, page) in overlay.changed() {
        let at = index * bald_macho_incr_image::overlay::PAGE;
        if run.is_empty() || run_start + run.len() as u64 != at || run.len() >= 8 << 20 {
            if !run.is_empty() {
                io(write_all_at(&file, &run, run_start))?;
            }
            run.clear();
            run_start = at;
        }
        run.extend_from_slice(page);
    }
    if !run.is_empty() {
        io(write_all_at(&file, &run, run_start))?;
    }
    io(write_all_at(&file, &signature, tail.code_limit))?;
    io(file.set_len(tail.code_limit + signature.len() as u64))?;
    request
        .transaction
        .publish()
        .map_err(|error| format!("the output cannot be published: {error}"))?;
    bald_input_cache_io::touch_modified(request.output)
        .map_err(|_| "the output cannot be touched")?;
    bald_fast_relink_commit::commit_foreign(request.cache, changes);

    // The state and snapshot the next patch reads, written after the link.
    let new_uuid: [u8; 16] = OutputImage::read_at(&file, image.uuid_field as u64, 16)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or("the new UUID cannot be read")?;
    update_snapshot(&mut snapshot, changes, &archives, &renamed);
    // The next state is built after the link: it copies every name.
    let (retained_output, retained_cache) = (request.output.to_owned(), cache_path.to_owned());
    request.context.defer(move |_| {
        // The copy the next link restores if the output is deleted.
        bald_output_retain::retain(&retained_output, &retained_cache);
        let next = StateView::parse(&state_map).map(|state| {
            next_state(
                &state,
                &mini,
                &changed,
                &renamed,
                &slots,
                new_uuid,
                tail.strings_used,
            )
        });
        if next.and_then(|next| next.save(&state_path)).is_none() {
            let _ = std::fs::remove_file(&state_path);
        }
        if snapshot.save(&snapshot_path).is_none() {
            let _ = std::fs::remove_file(&snapshot_path);
        }
    });
    Ok(())
}

/// The state after the patch: the changed objects' atoms and names, their
/// definitions, and the sections' new cursors.
fn next_state(
    state: &StateView<'_>,
    mini: &Mini,
    changed: &[bald_macho_incr_changed::Changed],
    renamed: &[(String, String)],
    slots: &[bald_macho_incr_slots::NewSlots],
    uuid: [u8; 16],
    strings_used: u64,
) -> IncrState {
    let changed_index: rustc_hash::FxHashMap<usize, usize> = changed
        .iter()
        .enumerate()
        .map(|(mini, object)| (object.index, mini))
        .collect();
    let renames: rustc_hash::FxHashMap<&str, &str> = renamed
        .iter()
        .map(|(old, new)| (old.as_str(), new.as_str()))
        .collect();
    let mut placed: Vec<Vec<AtomState>> = vec![Vec::new(); mini.objects.len()];
    for &(object, _, atom) in &mini.placed {
        placed[object].push(atom);
    }
    // The recorded objects, then those the patch adds; one an archive lost
    // keeps its place, holding nothing.
    let gone: rustc_hash::FxHashSet<usize> = mini.removed.iter().copied().collect();
    let added = (changed.iter())
        .filter(|object| object.index >= state.object_count())
        .count();
    let objects = (0..state.object_count() + added)
        .map(|index| match changed_index.get(&index) {
            Some(&mini_index) => ObjectState {
                name: changed[mini_index].name.clone(),
                atoms: std::mem::take(&mut placed[mini_index]),
                refs: mini_refs(mini, mini_index),
            },
            None if gone.contains(&index) => ObjectState {
                name: state.object_name(index).to_owned(),
                atoms: Vec::new(),
                refs: Vec::new(),
            },
            None => {
                let name = state.object_name(index);
                ObjectState {
                    name: renames.get(name).map_or(name, |new| new).to_owned(),
                    atoms: state.atoms(index).collect(),
                    refs: state
                        .refs(index)
                        .map(|global| state.global_at(global).name.to_owned())
                        .collect(),
                }
            }
        })
        .collect();
    let old_definers: rustc_hash::FxHashSet<u32> = (changed.iter().map(|object| object.index))
        .chain(mini.removed.iter().copied())
        .map(|index| index as u32)
        .collect();
    // A name a changed object now defines, whatever defined it before: a
    // weak one's dropped copy elsewhere loses its record.
    let redefined: rustc_hash::FxHashSet<&[u8]> = (mini.globals.iter())
        .filter(|(_, def)| matches!(def, bald_macho_core::Def::Section { .. }))
        .map(|(&name, _)| mini.names.get(name))
        .collect();
    let mut globals: Vec<GlobalState> = (0..state.global_count())
        .map(|index| state.global_at(index))
        .filter(|global| {
            !old_definers.contains(&global.definer) && !redefined.contains(global.name.as_bytes())
        })
        .map(|global| GlobalState {
            name: global.name.to_owned(),
            addr: global.addr,
            definer: global.definer,
            flags: global.flags,
        })
        .collect();
    // The absolute names the changed objects define, which the globals
    // above do not hold apart from the names they refer to.
    for (object_index, object) in mini.objects.iter().enumerate() {
        for (symbol_index, symbol) in object.symbols.iter().enumerate() {
            if symbol.is_stab() || !symbol.is_ext() || !symbol.is_absolute() {
                continue;
            }
            let name =
                mini.object_names
                    .get(bald_macho_ids::InputSymbolId::from_indices_unchecked(
                        object_index,
                        symbol_index,
                    ));
            let spelled = String::from_utf8_lossy(mini.names.get(name)).into_owned();
            let flags = state
                .global(&spelled)
                .map_or(GlobalState::SEEN_OUTSIDE, |global| global.flags);
            globals.push(GlobalState {
                name: spelled,
                addr: symbol.n_value,
                definer: changed[object_index].index as u32,
                flags: flags | GlobalState::ABSOLUTE,
            });
        }
    }
    for (&name, &def) in &mini.globals {
        let bald_macho_core::Def::Section { obj, .. } = def else {
            continue;
        };
        let spelled = String::from_utf8_lossy(mini.names.get(name)).into_owned();
        let mut flags = state
            .global(&spelled)
            .map_or(GlobalState::SEEN_OUTSIDE, |global| global.flags);
        if mini.weak_defs.contains(&name) {
            flags |= GlobalState::WEAK;
        }
        // A thunked function keeps its address, which the thunk holds.
        let thunk = mini.thunks.iter().find(|thunk| thunk.name == name);
        if thunk.is_some() {
            flags |= GlobalState::THUNK;
        }
        globals.push(GlobalState {
            addr: thunk.map_or_else(
                || {
                    bald_macho_reloc_target::final_addr(
                        &mini.out_secs,
                        &mini.placements,
                        &mini.objects,
                        def,
                    )
                },
                |thunk| thunk.at,
            ),
            definer: changed[obj.index()].index as u32,
            name: spelled,
            flags,
        });
    }
    IncrState {
        uuid,
        strings_used,
        object_bytes: state.object_bytes,
        sections: (0..state.section_count())
            .map(|index| SectionState {
                cursor: mini.cursors[index],
                ..state.section(index)
            })
            .collect(),
        globals,
        imports: imports_after(state, slots),
        local_got: (state.local_got())
            .map(|(name, slot)| (name.to_owned(), slot))
            .chain(
                (slots.iter())
                    .filter(|slot| slot.local.is_some())
                    .map(|slot| (String::from_utf8_lossy(&slot.name).into_owned(), slot.got)),
            )
            .collect(),
        objects,
    }
}

/// The image's imports after the patch: its old ones, with any entries
/// they gained, then the new ones.
fn imports_after(
    state: &StateView<'_>,
    slots: &[bald_macho_incr_slots::NewSlots],
) -> Vec<bald_macho_incr_state::ImportState> {
    let gained: rustc_hash::FxHashMap<&[u8], &bald_macho_incr_slots::NewSlots> = slots
        .iter()
        .map(|slot| (slot.name.as_slice(), slot))
        .collect();
    let mut imports: Vec<bald_macho_incr_state::ImportState> = (state.imports())
        .map(|import| {
            let slot = gained.get(import.name.as_bytes());
            bald_macho_incr_state::ImportState {
                name: import.name.to_owned(),
                ordinal: import.ordinal,
                weak: import.weak,
                stub: slot.and_then(|slot| slot.stub).unwrap_or(import.stub),
                got: slot.map_or(import.got, |slot| slot.got),
                tlv: import.tlv,
                objc_stub: import.objc_stub,
            }
        })
        .collect();
    imports.extend(
        (slots.iter())
            .filter(|slot| !slot.known && slot.local.is_none())
            .map(|slot| bald_macho_incr_state::ImportState {
                name: String::from_utf8_lossy(&slot.name).into_owned(),
                ordinal: slot.ordinal,
                weak: slot.weak,
                stub: slot.stub.unwrap_or(0),
                got: slot.got,
                tlv: 0,
                objc_stub: 0,
            }),
    );
    imports
}

/// The names a changed object refers to without defining them.
fn mini_refs(mini: &Mini, object: usize) -> Vec<String> {
    let symbols = &mini.objects[object].symbols;
    let mut names: Vec<String> = (symbols.iter().enumerate())
        .filter(|(_, symbol)| !symbol.is_stab() && symbol.is_ext() && !symbol.is_defined_sect())
        .map(|(index, _)| {
            let name =
                mini.object_names
                    .get(bald_macho_ids::InputSymbolId::from_indices_unchecked(
                        object, index,
                    ));
            String::from_utf8_lossy(mini.names.get(name)).into_owned()
        })
        .collect();
    names.sort_unstable();
    names.dedup();
    names
}

/// The same-size snapshot's file paths and member hashes, which find the
/// next patch's changed members, follow the inputs.
fn update_snapshot(
    snapshot: &mut Snapshot,
    changes: &ForeignChanges,
    archives: &[(String, Vec<bald_macho_incr_changed::ArchiveMember>)],
    renamed: &[(String, String)],
) {
    for changed in &changes.files {
        let Some(file) = snapshot
            .files
            .iter_mut()
            .find(|file| file.path == changed.cache_path)
        else {
            continue;
        };
        file.path.clone_from(&changed.path);
        if let Some((_, members)) = archives
            .iter()
            .find(|(path, _)| *path == changed.cache_path)
        {
            // Members now, each keeping what was recorded of the member it
            // was; a new one is linked, and no same-size patch's to take.
            let mut was: Vec<Option<MemberRecord>> = std::mem::take(&mut file.members)
                .into_iter()
                .map(Some)
                .collect();
            file.members = (members.iter())
                .map(|member| {
                    let kind = member
                        .recorded
                        .and_then(|index| was.get_mut(index)?.take())
                        .map_or_else(
                            || match member.unlinked {
                                Some(symbols) => MemberKind::Unlinked { symbols },
                                None => MemberKind::Linked(ObjectRecord {
                                    structure: 0,
                                    sections: Vec::new(),
                                }),
                            },
                            |member| member.kind,
                        );
                    MemberRecord {
                        name: member.name.clone(),
                        content: member.content,
                        kind,
                    }
                })
                .collect();
        } else if let Some(member) = file.members.first_mut() {
            member.content = changed.content_hash;
        }
    }
    for (old, new) in renamed {
        if let Some(file) = snapshot.files.iter_mut().find(|file| file.path == *old) {
            file.path.clone_from(new);
        }
    }
}
