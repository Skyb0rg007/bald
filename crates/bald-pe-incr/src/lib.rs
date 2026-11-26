//! The re-placing PE incremental patch: changed objects are laid out again
//! within the image, in their old slots or its reserves, and the image's
//! base relocations and exception table are rebuilt around them.
pub mod replay;
use bald_pe_incr_emit as emit;
use bald_pe_incr_weak_state::native as weak;
mod policy;
use bald_pe_incr_cold as cold;
use bald_pe_incr_directories::{guid, imports};
use bald_pe_incr_expand as expand;
use bald_pe_incr_guard as guard;
use bald_pe_incr_image::image;
use bald_pe_incr_model::{ObjectState, Resolved};
use bald_pe_incr_place::place;
use bald_pe_incr_pull as pull;
use bald_pe_incr_state::state::{State, name_key};
use bald_pe_incr_tables::headers::Headers;
use std::collections::BTreeMap;
/// Why a patch cannot apply, and the changed objects the next full link
/// should record in detail.
pub struct Miss {
    pub kind: bald_relink_reason::Kind,
    pub reason: String,
    pub cold: Vec<String>,
    replay: Option<Vec<bald_pe_incr_live_users::source::Input>>,
}
impl From<String> for Miss {
    fn from(reason: String) -> Self {
        Miss { kind: bald_relink_reason::Kind::Proof, reason, cold: Vec::new(), replay: None }
    }
}
impl From<expand::Refusal> for Miss {
    fn from(refusal: expand::Refusal) -> Self {
        Miss { kind: bald_relink_reason::Kind::Proof, reason: refusal.reason, cold: refusal.cold, replay: None }
    }
}

impl From<&str> for Miss {
    fn from(reason: &str) -> Self {
        reason.to_owned().into()
    }
}

pub struct Patched {
    pub extra_inputs: Vec<bald_input_cache_manifest::Note>,
    pub absolute: Option<bald_pe_incr_source_state::Pending>,
    pub revision: [u8; 16],
    /// The image's changed ranges, and its new length.
    pub writes: Vec<(usize, Vec<u8>)>,
    pub len: usize,
    /// The PDB's writes and new length, when the link has one.
    pub pdb: Option<bald_pe_incr_pdb::PdbWrites>,
    /// The state's new tail and where it starts (`State::tail`).
    pub state: (usize, Vec<u8>),
}

fn once<D: AsRef<[u8]>>(
    encoded: &[u8],
    changed: &BTreeMap<String, D>,
    forced: &std::collections::BTreeSet<String>,
    removed: &[String],
    source: &replay::Output<'_, '_>,
    pdb: Option<bald_pe_incr_pdb::PdbInput<'_>>,
    phase: &mut dyn FnMut(&str),
) -> Result<Patched, Miss> {
    let output = source.bytes;
    // Archives a patch reads to pull in new members, mapped once when it
    // needs them; they outlive the objects that borrow them.
    let mut maps: Vec<Option<memmap2::Mmap>> = Vec::new();
    let inputs = pull::source::Inputs::default();
    let mut state = State::decode(encoded).ok_or("the re-placing state is unreadable")?;
    let known = state.objects.len();
    // The relink cache proves the output is the last link's; the state may
    // be older, if a link failed to replace it.
    let chunks = source.chunks.get_or_init(|| image::chunk_hashes(output));
    if image::digest_of(output.len(), chunks) != state.image_hash {
        return Err("the re-placing state does not describe the output".into());
    }
    let mut image = image::Image::new(output);
    let headers = Headers::parse(output).ok_or("the output's headers are unreadable")?;
    if !matches!(
        state.machine,
        bald_coff_types::IMAGE_FILE_MACHINE_AMD64
            | bald_coff_types::IMAGE_FILE_MACHINE_ARM64
            | bald_coff_types::IMAGE_FILE_MACHINE_I386
    ) {
        return Err(bald_relink_reason::Decline::new(
            bald_relink_reason::Kind::Capability,
            "re-placing patches support i386, x64 and ARM64 images",
        )
        .into());
    }
    phase("pe-replace-state");
    let empty = expand::empty_object(state.machine);
    // rustc's new codegen-unit objects: objects the patch adds.
    for name in changed.keys() {
        if name.ends_with(".rcgu.o")
            && source.added_units.as_ref().is_none_or(|units| units.contains(name))
            && !state.objects.iter().any(|o| &o.name == name)
            && !state.archives.iter().any(|(path, _)| path == name)
        {
            state.objects.push(pull::fresh_owner(name.clone(), ObjectState::UNRECORDED));
        }
    }
    let needs_guid_order = pdb.is_none() && state.guid_imports.is_some();
    bald_pe_incr_selection_order::begin(&mut state, source.cache, source.selected.as_ref(), needs_guid_order)?;
    let (mut found, archives, gone, selection_proven) =
        expand::changed_objects(&state, changed, source.selected.as_ref())?;
    inputs.complete(&state, &mut found, removed, &source.removed_paths)?;
    weak::selection(state.binding_root, selection_proven, !archives.is_empty(), source.selected.as_ref())?;
    if selection_proven {
        source.selected.as_ref().unwrap().refresh_guid(&mut state);
    }
    for name in forced {
        let oi = state
            .objects
            .iter()
            .position(|o| &o.name == name)
            .ok_or("an affected replay user has no recorded owner")?;
        if found.iter().any(|&(index, _)| index == oi) {
            continue;
        }
        let bytes = changed.get(name).ok_or("an affected replay user is missing")?.as_ref();
        if bald_pe_write_plan::coff_bytes_digest(bytes) != Some(state.objects[oi].digest) {
            return Err("an affected replay user's contents changed".into());
        }
        found.push((oi, bytes));
    }
    phase("pe-replace-expand");
    for (at, digest, selection) in archives {
        state.archives[at].1 = digest;
        if let Some((rest, index)) = selection {
            let path = &state.archives[at].0;
            if let Some(at) = state.indexes.iter().position(|entry| &entry.0 == path) {
                state.update_index(at, rest, index);
            }
        }
    }
    if found.is_empty() && removed.is_empty() && gone.is_empty() {
        // Rebuilt inputs whose objects are all unchanged: nothing to write.
        state.revision = bald_cache_generation::fresh();
        return Ok(Patched {
            extra_inputs: Vec::new(),
            absolute: None,
            revision: state.revision,
            writes: Vec::new(),
            len: output.len(),
            pdb: None,
            state: state.tail(),
        });
    }
    let mut objects: Vec<_> = found
        .iter()
        .map(|&(index, data)| {
            bald_coff::CoffObject::parse(state.objects[index].name.clone(), data)
                .map(|object| (index, object))
                .map_err(|_| Miss::from("a changed object no longer parses"))
        })
        .collect::<Result<_, _>>()?;
    // Removed codegen units and archive members: objects that now define
    // nothing.
    let removed: Vec<usize> =
        removed.iter().filter_map(|name| state.objects.iter().position(|o| &o.name == name)).chain(gone).collect();
    for index in removed {
        let object = bald_coff::CoffObject::parse(state.objects[index].name.clone(), &empty)
            .map_err(|_| Miss::from("cannot make an empty object"))?;
        objects.push((index, object));
        state.objects[index].remove();
    }
    state.in_patch = objects.iter().map(|(index, _)| *index).collect();
    // Say so before pulling members for a selection the patch must work out again.
    if bald_pe_incr_selection_order::stale(&state, &objects, source.cache, selection_proven) {
        return Err("archive selection dependencies changed".into());
    }
    let ordered_users = bald_pe_incr_ordered::affected(&mut state, &objects)?;
    if !ordered_users.is_empty() {
        let mut miss = Miss::from("ordered contributors need their current sources");
        miss.replay = Some(
            ordered_users
                .into_iter()
                .map(|oi| {
                    bald_pe_incr_live_users::source::Input::recorded(&state, oi)
                        .ok_or("ordered contributor has no recorded source")
                })
                .collect::<Result<_, _>>()?,
        );
        return Err(miss);
    }
    let cold: Vec<String> = objects
        .iter()
        .filter(|(index, _)| state.objects[*index].detail.is_none())
        .map(|(index, _)| state.objects[*index].name.clone())
        .collect();
    weak::seed_cold(&mut state, &objects, source.cache)?;
    bald_pe_incr_root_patch::private::prepare(&mut state, &objects)?;
    let mut cold_given_up = Vec::new();
    let mut retired = rustc_hash::FxHashSet::default();
    for (index, object) in &objects {
        if state.objects[*index].detail.is_none() {
            let rebuilt = cold::detail(&state, *index, object).map_err(|reason| Miss {
                kind: bald_relink_reason::Kind::Proof,
                reason,
                cold: cold.clone(),
                replay: None,
            })?;
            for key in rebuilt.gone {
                state.add(key, Resolved::Gone);
                retired.insert(key);
            }
            cold_given_up.extend(rebuilt.given_up);
            state.objects[*index].detail = Some(rebuilt.detail);
            state.objects[*index].ranges.clear();
        }
    }
    // Members a full link would add now: the changed objects' new needs, and
    // names they gave up that something else still uses.
    let (mut given_up, comdats) = pull::given_up(&state, &objects);
    if pdb.is_some() && (!comdats.is_empty() || !state.stand_ins.is_empty()) {
        return Err("a shared COMDAT changed debug ownership; rebuild its PDB in full".into());
    }
    if let Err(reason) = pull::provide::stand_ins(&mut state, &objects, &comdats) {
        return Err(Miss { kind: bald_relink_reason::Kind::Proof, reason, cold, replay: None });
    }
    given_up.extend(cold_given_up.into_iter().map(|pin| (pin.key, pin)));
    let new_references = pull::new_references(&state, &objects);
    if pull::needed(&state, &objects, &given_up) || !new_references.is_empty() {
        maps.extend(state.archives.iter().map(|(path, _)| {
            if changed.contains_key(path) {
                return None;
            }
            let file = std::fs::File::open(path).ok()?;
            // SAFETY: a read-only map of an input the relink cache proved
            // unchanged; the patch only reads it.
            unsafe { memmap2::Mmap::map(&file) }.ok()
        }));
        let archives: Vec<(&str, bald_coff_archive::Archive<'_>)> = state
            .archives
            .iter()
            .zip(&maps)
            .filter_map(|((path, _), map)| {
                let data: &[u8] = match changed.get(path) {
                    Some(data) => data.as_ref(),
                    None => map.as_deref()?,
                };
                Some((path.as_str(), bald_coff_archive::Archive::parse(data).ok()?))
            })
            .collect();
        if let Some(reason) = pull::shadowed(&state, &archives, &new_references) {
            return Err(Miss { kind: bald_relink_reason::Kind::Proof, reason, cold, replay: None });
        }
        loop {
            let pulls = pull::next(&state, &archives, &objects, &given_up, &inputs)?;
            if pulls.is_empty() {
                break;
            }
            for (name, body) in pulls {
                pull::append(&mut state.objects, &mut objects, name, body)?;
            }
        }
        // A name nothing defines fails a full link even when no relocation
        // uses it (`_fltused`): leave its diagnostic to one.
        if pull::needed(&state, &objects, &given_up) {
            let reason = "a changed object needs a name nothing defines".into();
            return Err(Miss { kind: bald_relink_reason::Kind::Proof, reason, cold, replay: None });
        }
        phase("pe-replace-pull");
    }
    if let Some(reason) =
        pull::drop::dropped(&state, &objects, |key| bald_pe_incr_pseudo_live::lifecycle::managed(&state, key))
    {
        return Err(Miss { kind: bald_relink_reason::Kind::Proof, reason, cold, replay: None });
    }
    state.vacated = pull::vacated(&state, &objects, &given_up);
    for (key, pin) in given_up {
        let owner = objects.iter().find(|(_, object)| {
            object.symbols.iter().any(|s| {
                s.storage_class == bald_coff_types::IMAGE_SYM_CLASS_EXTERNAL
                    && s.section_number > 0
                    && name_key(object.symbol_name(s)) == key
            })
        });
        let Some(&(index, _)) = owner else {
            // Native archive extraction ran first. Generated aliases whose
            // real provider disappeared now require their exact ledger replay.
            if bald_pe_incr_pseudo_live::lifecycle::managed(&state, key) {
                continue;
            }
            return Err(Miss {
                kind: bald_relink_reason::Kind::Proof,
                reason: format!(
                    "a changed object no longer defines the name it had at {:#x}, which something else uses",
                    pin.rva
                ),
                cold,
                replay: None,
            });
        };
        if let Some(detail) = &mut state.objects[index].detail
            && !detail.pinned.iter().any(|p| p.key == key)
        {
            detail.pinned.push(pin.clone());
            state.moved.insert(key, pin);
        }
    }
    if needs_guid_order && state.objects.len() > known {
        return Err(Miss {
            kind: bald_relink_reason::Kind::Proof,
            reason: "a new object changes the build ID a full link hashes".into(),
            cold,
            replay: None,
        });
    }
    let mut binding_plan =
        bald_pe_incr_absolute::plan::build(&mut state, &objects, source.cache, &mut image, &headers)?;
    bald_pe_incr_selection_order::prepare(
        &mut state,
        &objects,
        source.cache,
        selection_proven,
        needs_guid_order,
        &mut binding_plan.bindings.pending,
    )?;
    let weak = weak::prepare(
        &mut state,
        &objects,
        source.cache,
        &mut binding_plan.bindings.pending,
        source.weak_duplicate_diagnostics,
    )?;
    let headers = binding_plan.headers.as_ref().unwrap_or(&headers);
    let new_headers = bald_pe_incr_sections::prepare(&mut state, &objects, &mut image, headers)?;
    let headers = new_headers.as_ref().unwrap_or(headers);
    let ordered_headers = bald_pe_incr_ordered::project(&mut state, &objects, headers, &mut image)?;
    let headers = ordered_headers.as_ref().unwrap_or(headers);
    let tls_headers = if state.ordered.as_ref().is_some_and(|g| g.active & 1 != 0) {
        None
    } else {
        bald_pe_incr_metadata::template::prepare(&mut state, headers, &objects, &mut image)?
    };
    let headers = tls_headers.as_ref().unwrap_or(headers);
    bald_pe_incr_symtab::refresh_bounds(&mut state);
    let tables = Tables {
        cache: source.cache,
        weak,
        invariants: binding_plan.invariants,
        selection_proven,
        absolute: binding_plan.bindings,
        headers,
        chunks,
        retired,
    };
    finish(state, objects, tables, image, source.append_import_dlls, pdb, phase)
        .map(|mut patched| {
            patched.extra_inputs = inputs.take_notes();
            patched
        })
        .map_err(|mut miss| {
            if miss.cold.is_empty() {
                miss.cold = cold;
            }
            miss
        })
}
/// What `finish` needs besides the state and objects: the image's headers,
/// its chunk hashes (`image::chunk_hashes`), and the names the patch
/// retires.
struct Tables<'a, 'cache> {
    cache: bald_input_cache_state::CacheRead<'cache>,
    weak: Option<Box<weak::Prepared>>,
    invariants: Vec<u64>,
    selection_proven: bool,
    absolute: bald_pe_incr_absolute::Prepared,
    headers: &'a Headers,
    chunks: &'a [u128],
    retired: rustc_hash::FxHashSet<u128>,
}
/// Lay the changed objects out, emit them, and rebuild the image's tables
/// and the PDB.
fn finish(
    mut state: State,
    objects: Vec<(usize, bald_coff::CoffObject<'_>)>,
    mut tables: Tables<'_, '_>,
    mut image: image::Image<'_>,
    append_import_dlls: bool,
    pdb: Option<bald_pe_incr_pdb::PdbInput<'_>>,
    phase: &mut dyn FnMut(&str),
) -> Result<Patched, Miss> {
    // What the changed objects refer to is used from now on, by them. A
    // definition only objects of this patch refer to may move freely.
    let auto_scope_changes = bald_pe_incr_pseudo_live::scope::refer(&mut state, &objects)?;
    let auto_definitions = bald_pe_incr_pseudo_live::definitions::prepare(
        &mut state,
        &objects,
        &tables.absolute.prior,
        &tables.absolute.values,
    )?;
    replay::bindings(&state, &auto_definitions.keys())?;
    replay::bindings(&state, &tables.absolute.replay)?;
    for &(key, value) in &tables.absolute.values {
        if state.resolve_key(key) != Some(value) {
            state.add(key, value);
        }
    }
    let prior_auto_bindings: Vec<_> = auto_scope_changes
        .iter()
        .copied()
        .filter(|&key| state.resolve_key(key).is_some() && !tables.absolute.value_is_unchanged(key))
        .collect();
    replay::bindings(&state, &prior_auto_bindings)?;
    // Lay every changed object out first, so each may refer to the others'
    // new definitions.
    let mut private = bald_pe_incr_root_patch::private::prepare(&mut state, &objects)?;
    let mut layouts = Vec::with_capacity(objects.len());
    let mut root_values = tables.absolute.replay.clone();
    tables.retired.extend(tables.absolute.values.iter().map(|&(key, _)| key));
    for (position, (index, object)) in objects.iter().enumerate() {
        let invariants = tables.invariants.get(position).copied();
        let layout = place::place(&mut state, *index, object, invariants).map_err(|refusal| {
            let mut miss = Miss::from(refusal.reason);
            // Every moving binding's users, or none if any is unprovable.
            miss.replay = (!refusal.bindings.is_empty())
                .then(|| {
                    let mut inputs = Vec::new();
                    for &key in &refusal.bindings {
                        inputs.extend(bald_pe_incr_live_users::source::request(&state, key)?);
                    }
                    Some(inputs)
                })
                .flatten();
            miss
        })?;
        state.note_placed(*index, &layout.detail);
        for &key in &layout.gone_names {
            bald_pe_incr_root_patch::define(&mut state, key, Resolved::Gone, &mut root_values);
            tables.retired.insert(key);
        }
        for (name, rva, out, _) in &layout.new_names {
            bald_pe_incr_root_patch::define(
                &mut state,
                name_key(name),
                Resolved::Defined { rva: *rva, out: *out },
                &mut root_values,
            );
        }
        layouts.push(layout);
    }
    let mut auto_changed = auto_definitions.apply(&mut state, false)?;
    auto_changed.extend(bald_pe_incr_pseudo_live::definitions::propagate(
        &mut state,
        layouts
            .iter()
            .flat_map(|layout| layout.new_names.iter().map(|(name, _, _, _)| name_key(name)))
            .chain(tables.absolute.values.iter().filter_map(|&(key, value)| (value != Resolved::Gone).then_some(key))),
    )?);
    root_values.extend(auto_changed.iter().copied());
    private.extend(bald_pe_incr_root_patch::private::bindings(&mut state, &objects, &layouts)?);
    root_values.extend(private.iter().copied());
    let mut aliases = auto_changed;
    aliases.extend(bald_pe_incr_root_patch::aliases::update(
        &mut state,
        private.into_iter().chain(tables.absolute.values.iter().map(|&(key, _)| key)).chain(layouts.iter().flat_map(
            |layout| {
                layout.gone_names.iter().copied().chain(layout.new_names.iter().map(|(name, _, _, _)| name_key(name)))
            },
        )),
    )?);
    bald_pe_incr_root_patch::private::sync(&mut state, &objects, &mut layouts)?;
    policy::check(&mut state, &objects, &layouts, tables.headers, &mut image)?;
    bald_pe_incr_ordered::content::aggregate(&state, tables.headers, &mut image)?;
    bald_pe_incr_ordered::clear(&state, tables.headers, &mut image)?;
    let synthetic_outputs = bald_pe_incr_pseudo_live::definitions::live_outputs(&state);
    bald_pe_incr_symtab::retire_bounds(&mut state, &objects, &layouts, &synthetic_outputs)?;
    let removed = image::merged(
        layouts
            .iter()
            .flat_map(|layout| {
                layout.old_ranges.iter().copied().chain(layout.placed.iter().map(|p| {
                    let start = state.outputs[p.out as usize].rva + p.off;
                    (start, start + p.capacity)
                }))
            })
            .collect(),
    );
    let at = tables.headers.directory_at(1);
    let directory = |image: &image::Image<'_>| image.read(at, 8).map(|d| d.into_owned());
    let before = directory(&image);
    let mut bases = Vec::new();
    let auto_lifecycle = bald_pe_incr_pseudo_live::lifecycle::prepare(
        &mut state,
        auto_scope_changes.into_iter().chain(auto_definitions.keys()),
        tables.cache,
        &mut tables.absolute.pending,
    )?;
    bald_pe_incr_directories::retire::imports(&mut state, tables.headers, &mut image, &auto_lifecycle.retired_slots)?;
    tables.retired.extend(auto_lifecycle.retired_slots.iter().map(|&(key, _)| key));
    tables.retired.extend(auto_lifecycle.changed.iter().copied());
    aliases.extend(auto_lifecycle.changed);
    let mut auto_requests = auto_lifecycle.requests;
    let imports::Bound { imports: imported, headers: import_headers } = imports::bind(
        &mut state,
        tables.headers,
        &objects,
        &layouts,
        &mut image,
        &mut bases,
        &mut auto_requests,
        append_import_dlls,
    )?;
    let headers = import_headers.as_ref().unwrap_or(tables.headers);
    let iat_bounds = if !auto_lifecycle.retired_slots.is_empty() || !imported.is_empty() {
        bald_pe_incr_symtab::refresh_iat(&mut state, headers, &image)?
    } else {
        Vec::new()
    };
    replay::bindings(&state, &iat_bounds)?;
    aliases.extend(iat_bounds);
    aliases.extend(auto_definitions.apply(&mut state, true)?);
    if pdb.is_none()
        && state.guid_imports.is_some()
        && !tables.selection_proven
        && (directory(&image) != before || !auto_lifecycle.retired_slots.is_empty())
    {
        return Err("a new import changes the build ID a full link hashes".into());
    }
    if !imported.is_empty()
        && let Some(guard) = &mut state.guard
    {
        for (name, rva, _) in &imported {
            if state
                .importable
                .names
                .binary_search_by_key(&name_key(name), |entry| entry.0)
                .is_ok_and(|at| state.importable.names[at].1 & 1 == 0)
            {
                let start = u32::try_from(*rva).map_err(|_| "import slot RVA exceeds u32")?;
                let width = if state.machine == bald_coff_types::IMAGE_FILE_MACHINE_I386 { 4 } else { 8 };
                guard.slots.push((start, start.checked_add(width).ok_or("import slot extent exceeds u32")?));
            }
        }
        guard.merge_slots();
    }
    aliases.extend(bald_pe_incr_pseudo_live::imports::activate(&mut state, &auto_requests)?);
    aliases.extend(bald_pe_incr_root_patch::aliases::update(
        &mut state,
        imported.iter().map(|(name, _, _)| name_key(name)),
    )?);
    weak::finish(tables.weak.take(), &mut state, &layouts, &objects, &mut aliases, &mut root_values)?;
    let mut changed = guard::prepare(&mut state, &objects, &layouts, headers, &mut image)?;
    if let Some(guard) = state.guard.as_ref().filter(|g| !g.pending.is_empty()) {
        let bindings = imported
            .iter()
            .map(|(name, _, _)| name_key(name))
            .chain(layouts.iter().flat_map(|l| l.new_names.iter().map(|(name, _, _, _)| name_key(name))));
        changed.extend(bindings.filter(|key| guard.pending.contains_key(key)));
    }
    aliases.extend(bald_pe_incr_root_patch::aliases::update(&mut state, changed.iter().copied())?);
    let pseudo = bald_pe_incr_pseudo_live::prepare(&mut state, &objects, &layouts)?;
    if let Some(plan) = &pseudo {
        for ((key, old), (_, new)) in plan.bindings(true).into_iter().zip(plan.bindings(false)) {
            if old != new {
                changed.push(key);
            }
        }
    }
    changed.extend(aliases);
    replay::bindings(&state, &changed)?;
    if !root_values.is_empty() || !imported.is_empty() || !changed.is_empty() {
        bald_pe_incr_root_patch::apply(
            &state,
            headers,
            &mut image,
            root_values
                .into_iter()
                .chain(imported.iter().map(|(name, _, _)| name_key(name)))
                .chain(changed.iter().copied()),
        )?;
    }
    let overlay =
        bald_pe_incr_symtab::prepare(&state, headers, &objects, &layouts, image.base(), state.guard.is_some())?;
    let numbers = bald_pe_incr_pdb::section_numbers(&state, headers);
    phase("pe-replace-place");
    let mut code = bald_pe_incr_refs::CodeReferences::default();
    let mut pdata = Vec::new();
    // Clear all freed slots before writing: other objects may claim them.
    for layout in &layouts {
        emit::clear(&state, layout, headers, &mut image)?;
    }
    for ((index, object), layout) in objects.iter().zip(&layouts) {
        let emitted = emit::emit(&state, (&numbers, headers), object, layout, &layouts, &mut image)?;
        // Refresh only changed flags; unchanged data dependencies must not
        // force another sort of the image's code-address proofs.
        match state.code.data_objects.binary_search(&(*index as u64)) {
            Ok(at) if !emitted.private_data => {
                state.code.data_objects.remove(at);
            }
            Err(at) if emitted.private_data => {
                state.code.data_objects.insert(at, *index as u64);
            }
            _ => {}
        }
        bases.extend(emitted.bases);
        code.append(emitted.code);
        pdata.extend(emitted.pdata);
    }
    if !code.entry.is_empty() || !code.retained.is_empty() {
        state.code.append(code);
        state.code.normalize();
    }
    for layout in &layouts {
        emit::jumps(&state, layout, &mut image)?;
    }
    if let Some(plan) = pseudo {
        bald_pe_incr_pseudo_live::write(&mut state, plan, &mut image)?;
    }
    phase("pe-replace-emit");
    bald_pe_incr_metadata::rewrite(&mut state, headers, &objects, &layouts, &mut image)?;
    bald_pe_incr_metadata::guard::rewrite(&state, headers, &mut image)?;
    bald_pe_incr_directories::pdata::rewrite(&mut state, headers, &mut image, &removed, &pdata)?;
    bald_pe_incr_directories::relocs::rewrite(headers, &mut image, &removed, &bases)?;
    let mut debug_bindings = tables.absolute.debug_bindings(&imported);
    if pdb.is_some() && state.pseudo.is_some() {
        let publics = bald_pe_incr_pseudo_live::definitions::publics(&state, &objects);
        debug_bindings.to_mut().extend(publics.values);
        tables.retired.extend(publics.retired);
    }
    if pdb.is_some() && state.symtab_policy.first().copied().unwrap_or(0) & 8 != 0 {
        debug_bindings.to_mut().extend(bald_pe_incr_symtab::public_bounds(&state));
        tables.retired.extend(bald_pe_incr_symtab::public_names().into_iter().map(name_key));
    }
    use bald_pe_incr_symtab::Plan;
    match &overlay {
        Plan::Fixed { .. } if debug_bindings.is_empty() => phase("pe-symbols-fixed"),
        Plan::Absent => (),
        Plan::Fixed { .. } | Plan::Rebuild(_) => phase("pe-symbols-refresh"),
    }
    bald_pe_incr_symtab::apply(overlay, &state, headers, &objects, &layouts, &debug_bindings, &mut image)?;
    phase("pe-replace-tables");
    if state.symtab_policy.first().is_some_and(|flags| flags & 1 != 0) {
        state.symbol_shapes.resize(state.objects.len(), [0; 16]);
    }
    for (index, object) in &objects {
        state.objects[*index].digest = bald_pe_write_plan::coff_content_digest(object);
        if state.symtab_policy.first().is_some_and(|flags| flags & 1 != 0) {
            state.symbol_shapes[*index] = bald_pe_incr_symbol_policy::symbol_shape(object);
        }
    }
    let sections = bald_pe_incr_directories::relocs::changed_sections(headers, &image);
    let pdb = pdb
        .map(|pdb| {
            bald_pe_incr_pdb::update(
                &state,
                headers,
                &objects,
                &layouts,
                &mut image,
                &pdb,
                sections.as_deref(),
                &tables.retired,
                bald_pe_incr_pdb::Bindings { publics: &debug_bindings, common: &tables.absolute.common_changes },
                phase,
            )
        })
        .transpose()?;
    let mut next_states: rustc_hash::FxHashMap<usize, Vec<u8>> =
        pdb.as_ref().map(|p| p.states.iter().cloned().collect()).unwrap_or_default();
    for ((index, _), mut layout) in objects.into_iter().zip(layouts) {
        if let Some(next) = next_states.remove(&index) {
            layout.detail.pdb_state = next;
        }
        state.objects[index].detail = Some(layout.detail);
    }
    // Without a PDB, a hashed CodeView GUID is the one a full link of these
    // objects hashes.
    if pdb.is_none()
        && let Some(guid) = guid::hashed(&state)
        && let Some(at) = guid::offset(image.base(), headers)
    {
        image.write(at, &guid)?;
    }
    image.discard_unchanged_pages();
    let _ = image.refresh_pe_checksum()?;
    state.image_hash = image.digest(tables.chunks);
    let (writes, len) = image.into_writes();
    state.revision = bald_cache_generation::fresh();
    Ok(Patched {
        extra_inputs: Vec::new(),
        absolute: tables.absolute.pending,
        revision: state.revision,
        writes,
        len,
        pdb,
        state: state.tail(),
    })
}
impl From<bald_relink_reason::Decline> for Miss {
    fn from(reason: bald_relink_reason::Decline) -> Self {
        Self { kind: reason.kind, reason: reason.detail, cold: Vec::new(), replay: None }
    }
}
