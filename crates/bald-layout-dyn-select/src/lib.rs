use anyhow::{Result, bail};
use bald_elf::*;
use bald_input_types::FileRef;
use bald_layout_dyn_common::mark_available_dsos;
use bald_layout_types::Options;
use bald_resolve::{Definition, Resolution};
use rustc_hash::{FxHashMap, FxHashSet};

#[derive(Default, Clone, Copy)]
pub struct RefFlags {
    pub direct: bool,
    pub got: bool,
    pub tls: bool,
    pub plt_call: bool,
    pub abs_ref: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct EffectiveDynamic {
    pub dso: u32,
    pub sym_type: u8,
    pub size: u64,
}

pub struct DynamicSelection {
    pub used_dsos: FxHashSet<u32>,
    pub dso_identities: Vec<u32>,
    pub participating_naked: Vec<u32>,
    pub effective_dynamic: FxHashMap<u32, EffectiveDynamic>,
}

pub fn select_dynamic_inputs(
    files: &[FileRef],
    dsos: &[bald_dynamic::SharedObject],
    resolution: &Resolution,
    opts: &Options<'_>,
    import_flags: &FxHashMap<u32, RefFlags>,
    import_order: &[u32],
    naked_dynamic_imports: &[u32],
) -> Result<DynamicSelection> {
    let shared = opts.shared;
    // DT_NEEDED is positional. Merge strong regular-object imports and
    // definitions into the DSO occurrence walk at their original input
    // positions (a weak reference alone does not retain a DSO). Once
    // retained, a DSO's own strong undefined names can retain a later
    // provider; a regular definition can satisfy that demand only after
    // the definition is encountered. This is deliberately separate from
    // global symbol binding: resolution still chooses the process-wide
    // definition, while this pass decides only which explicit libraries
    // the loader must map.
    #[derive(Default)]
    struct Demand {
        regular: bool,
        // A naked strong UND symbol retains a provider but, unlike a
        // relocation-backed import, GNU permits it to remain unresolved.
        regular_diagnostic: bool,
        dso: bool,
        // A tentative COMMON definition prefers a later real DSO
        // definition, but remains a valid fallback if none appears.
        // It therefore retains providers without producing an undefined
        // diagnostic at the end of the walk.
        common: bool,
    }
    let mut used_dsos: FxHashSet<u32> = FxHashSet::default();
    let mut available_dsos: FxHashSet<u32> = FxHashSet::default();
    // The same library may occur more than once on the command line,
    // possibly under different --as-needed modes. GNU treats occurrences
    // with the same SONAME as one dependency identity: a later occurrence
    // can retain or activate an earlier one, and DT_NEEDED is emitted at
    // most once. Keep positional indices for retention, but canonicalize
    // availability and output de-duplication by SONAME.
    let mut identity_by_soname: FxHashMap<&str, u32> = FxHashMap::default();
    let dso_identities: Vec<u32> = dsos
        .iter()
        .enumerate()
        .map(|(i, dso)| {
            *identity_by_soname
                .entry(dso.soname.as_str())
                .or_insert(i as u32)
        })
        .collect();
    #[derive(Clone, Copy)]
    enum RegularEvent {
        Demand(&'static [u8], bool),
        Definition(&'static [u8]),
        CommonDefinition(&'static [u8]),
    }
    let mut unresolved: FxHashMap<&'static [u8], Demand> = FxHashMap::default();
    let mut available_regular_defs: FxHashSet<&'static [u8]> = FxHashSet::default();
    let mut regular_events: Vec<(usize, RegularEvent)> = Vec::new();
    let mut scheduled_definitions: FxHashSet<u32> = FxHashSet::default();
    let mut definition_events: std::collections::BinaryHeap<std::cmp::Reverse<(usize, u32)>> =
        std::collections::BinaryHeap::new();
    for &gidx in import_order {
        let g = &resolution.globals[gidx as usize];
        if let Definition::Dynamic {
            dso, weak: false, ..
        } = g.def
            && dso != bald_resolve::NO_DSO
        {
            if opts.positional_input_order {
                let position = match g.strong_reference() {
                    Some(bald_resolve::StrongReference::File(file)) => opts
                        .file_input_indices
                        .get(file as usize)
                        .copied()
                        .unwrap_or(0),
                    // -u is global rather than tied to an input operand,
                    // including when the first operand itself is a DSO.
                    Some(bald_resolve::StrongReference::Forced) | None => {
                        let demand = unresolved.entry(g.name).or_default();
                        demand.regular = true;
                        demand.regular_diagnostic = true;
                        continue;
                    }
                };
                let flags = import_flags[&gidx];
                let diagnostic =
                    flags.direct || flags.got || flags.tls || flags.plt_call || flags.abs_ref;
                regular_events.push((position, RegularEvent::Demand(g.name, diagnostic)));
            } else {
                unresolved.entry(g.name).or_default().regular = true;
            }
        }
    }
    for &gidx in naked_dynamic_imports {
        let g = &resolution.globals[gidx as usize];
        let Definition::Dynamic { dso, .. } = g.def else {
            continue;
        };
        if dso == bald_resolve::NO_DSO {
            continue;
        }
        if opts.positional_input_order {
            let Some(bald_resolve::StrongReference::File(file)) = g.strong_reference() else {
                continue;
            };
            regular_events.push((
                opts.file_input_indices
                    .get(file as usize)
                    .copied()
                    .unwrap_or(0),
                RegularEvent::Demand(g.name, false),
            ));
        } else {
            unresolved.entry(g.name).or_default().regular = true;
        }
    }

    if opts.positional_input_order
        && (resolution.has_common || !resolution.positional_history.is_empty())
    {
        // Final global resolution deliberately forgets definitions and
        // references displaced by a later winner. --as-needed cannot: a
        // provider is judged between those input positions. Keep the
        // normal lazy Section path below, and prebuild events only for
        // the sparse names whose resolution history is non-trivial.
        let mut historical_globals: FxHashSet<u32> = FxHashSet::default();
        let mut prior_common_globals: FxHashSet<u32> = FxHashSet::default();
        let mut after_ref = Vec::new();
        for &history in &resolution.positional_history {
            match history {
                bald_resolve::PositionalHistory::Demand { global, file } => {
                    after_ref.push((global, file));
                }
                bald_resolve::PositionalHistory::WeakDefinition { global, .. } => {
                    historical_globals.insert(global);
                }
                bald_resolve::PositionalHistory::CommonDefinition { global } => {
                    historical_globals.insert(global);
                    prior_common_globals.insert(global);
                }
            }
        }
        let mut relevant_globals: FxHashSet<u32> = FxHashSet::default();
        let mut common_globals: FxHashSet<u32> = FxHashSet::default();

        // Earlier weak/COMMON definitions matter when the name is either
        // imported strongly by a DSO or offered by an explicit DSO.
        // Final COMMON has the same two relevance tests.
        if resolution.has_common || !historical_globals.is_empty() {
            let mut consider = |name| {
                let Some(gidx) = resolution.lookup_idx(name) else {
                    return;
                };
                let final_common = matches!(
                    resolution.globals[gidx as usize].def,
                    Definition::Common { .. }
                );
                if final_common || historical_globals.contains(&gidx) {
                    relevant_globals.insert(gidx);
                }
                if final_common || prior_common_globals.contains(&gidx) {
                    common_globals.insert(gidx);
                }
            };
            for dso in dsos {
                for reference in &dso.refs {
                    if reference.kind == bald_dynamic::DsoRefKind::Strong {
                        consider(reference.name);
                    }
                }
                for name in dso.defs.keys() {
                    consider(name);
                }
            }
        }

        // A strong object reference followed by a regular definition is
        // common enough that its sparse list can still be sizeable. Find
        // only the names also defined by a DSO, choosing the smaller side
        // of the intersection to avoid an unconditional all-DSO scan.
        let dso_definition_count: usize = dsos.iter().map(|dso| dso.defs.len()).sum();
        if after_ref.len().saturating_mul(dsos.len()) <= dso_definition_count {
            for &(gidx, _) in &after_ref {
                let name = resolution.globals[gidx as usize].name;
                if dsos.iter().any(|dso| dso.defs.contains_key(name)) {
                    relevant_globals.insert(gidx);
                }
            }
        } else if !after_ref.is_empty() {
            // Histories can contain hundreds of thousands of displaced
            // demands. Mark their already-dense global indices directly;
            // hashing every full symbol name here made large archive
            // links spend tens of milliseconds building a temporary map.
            let mut in_after_ref = vec![false; resolution.globals.len()];
            for &(gidx, _) in &after_ref {
                in_after_ref[gidx as usize] = true;
            }
            for dso in dsos {
                for &name in dso.defs.keys() {
                    if let Some(gidx) = resolution.lookup_idx(name)
                        && in_after_ref[gidx as usize]
                    {
                        relevant_globals.insert(gidx);
                    }
                }
            }
        }
        if !relevant_globals.is_empty() {
            for &(gidx, file) in &after_ref {
                if !relevant_globals.contains(&gidx) {
                    continue;
                }
                historical_globals.insert(gidx);
                let g = &resolution.globals[gidx as usize];
                regular_events.push((
                    opts.file_input_indices
                        .get(file as usize)
                        .copied()
                        .unwrap_or(0),
                    RegularEvent::Demand(g.name, false),
                ));
            }
        }
        if !relevant_globals.is_empty() {
            for &history in &resolution.positional_history {
                if let bald_resolve::PositionalHistory::WeakDefinition { global, file } = history
                    && relevant_globals.contains(&global)
                {
                    regular_events.push((
                        opts.file_input_indices
                            .get(file as usize)
                            .copied()
                            .unwrap_or(0),
                        RegularEvent::Definition(resolution.globals[global as usize].name),
                    ));
                }
            }
        }

        // COMMON does not retain a source SymRef. Recover the first
        // definition position only for relevant final or displaced
        // COMMON names, then represent it directly in the event stream.
        if !common_globals.is_empty() {
            let mut positioned_common: FxHashSet<u32> = FxHashSet::default();
            for (file, globals) in resolution.file_globals.iter().enumerate() {
                let obj = files[file];
                for (local, &gidx) in globals.iter().enumerate() {
                    if positioned_common.contains(&gidx)
                        || !common_globals.contains(&gidx)
                        || !obj.symbols[obj.first_global + local].is_common()
                    {
                        continue;
                    }
                    positioned_common.insert(gidx);
                    regular_events.push((
                        opts.file_input_indices.get(file).copied().unwrap_or(0),
                        RegularEvent::CommonDefinition(resolution.globals[gidx as usize].name),
                    ));
                }
            }
        }

        // A final Section definition must close any earlier regular or
        // COMMON demand at its own position. Prebuilding it also prevents
        // the lazy DSO-reference path from scheduling a duplicate.
        for gidx in historical_globals {
            if !relevant_globals.contains(&gidx) {
                continue;
            }
            let g = &resolution.globals[gidx as usize];
            if let Definition::Section(definition) = g.def {
                scheduled_definitions.insert(gidx);
                regular_events.push((
                    opts.file_input_indices
                        .get(definition.file as usize)
                        .copied()
                        .unwrap_or(0),
                    RegularEvent::Definition(g.name),
                ));
            }
        }
    } else if !opts.positional_input_order && resolution.has_common {
        // LTO plugin output cannot currently be placed at its original IR
        // operand position. Preserve the conservative global-order
        // fallback, including COMMON's preference for a DSO definition.
        for dso in dsos {
            for name in dso.defs.keys() {
                if resolution
                    .lookup(name)
                    .is_some_and(|g| matches!(g.def, Definition::Common { .. }))
                {
                    unresolved.entry(name).or_default().common = true;
                    available_regular_defs.insert(name);
                }
            }
        }
    }
    regular_events.sort_unstable_by_key(|event| event.0);
    let add_regular = |name,
                       diagnostic,
                       used: &FxHashSet<u32>,
                       demands: &mut FxHashMap<&'static [u8], Demand>| {
        let already_direct = used
            .iter()
            .any(|provider| dsos[*provider as usize].defs.contains_key(name));
        if !already_direct {
            let demand = demands.entry(name).or_default();
            demand.regular = true;
            demand.regular_diagnostic |= diagnostic;
        }
    };
    let apply_regular_event =
        |event,
         used: &FxHashSet<u32>,
         available_defs: &mut FxHashSet<&'static [u8]>,
         demands: &mut FxHashMap<&'static [u8], Demand>| {
            match event {
                RegularEvent::Demand(name, diagnostic) => {
                    add_regular(name, diagnostic, used, demands)
                }
                RegularEvent::Definition(name) => {
                    available_defs.insert(name);
                    if let Some(demand) = demands.get_mut(name) {
                        demand.regular = false;
                        demand.regular_diagnostic = false;
                        demand.dso = false;
                        demand.common = false;
                        if !demand.regular && !demand.dso && !demand.common {
                            demands.remove(name);
                        }
                    }
                }
                RegularEvent::CommonDefinition(name) => {
                    available_defs.insert(name);
                    let already_direct = used
                        .iter()
                        .any(|provider| dsos[*provider as usize].defs.contains_key(name));
                    let demand = demands.entry(name).or_default();
                    demand.regular = false;
                    demand.regular_diagnostic = false;
                    demand.dso = false;
                    demand.common = !already_direct;
                    if !demand.regular && !demand.dso && !demand.common {
                        demands.remove(name);
                    }
                }
            }
        };
    let apply_definitions_before =
        |before: usize,
         events: &mut std::collections::BinaryHeap<std::cmp::Reverse<(usize, u32)>>,
         used: &FxHashSet<u32>,
         available_defs: &mut FxHashSet<&'static [u8]>,
         demands: &mut FxHashMap<&'static [u8], Demand>| {
            while events
                .peek()
                .is_some_and(|std::cmp::Reverse((position, _))| *position < before)
            {
                let std::cmp::Reverse((_, gidx)) = events.pop().unwrap();
                let g = &resolution.globals[gidx as usize];
                let event = if matches!(g.def, Definition::Common { .. }) {
                    RegularEvent::CommonDefinition(g.name)
                } else {
                    RegularEvent::Definition(g.name)
                };
                apply_regular_event(event, used, available_defs, demands);
            }
        };
    let mut next_regular = 0usize;
    for (i, dso) in dsos.iter().enumerate() {
        let dso_position = opts.dso_input_indices.get(i).copied().unwrap_or(usize::MAX);
        if opts.positional_input_order {
            while next_regular < regular_events.len()
                && regular_events[next_regular].0 < dso_position
            {
                apply_regular_event(
                    regular_events[next_regular].1,
                    &used_dsos,
                    &mut available_regular_defs,
                    &mut unresolved,
                );
                next_regular += 1;
            }
            apply_definitions_before(
                dso_position,
                &mut definition_events,
                &used_dsos,
                &mut available_regular_defs,
                &mut unresolved,
            );
        }
        let already_available = available_dsos.contains(&dso_identities[i]);
        // Availability is applied when a direct DSO is retained or an
        // already-available explicit DSO is encountered. Both operations
        // clear every DSO-only demand they satisfy, so anything left in
        // this map really does require a direct provider. Regular demands
        // deliberately survive availability until their provider becomes
        // direct.
        let demanded_directly = unresolved.keys().any(|name| dso.defs.contains_key(*name));
        let keep = !dso.as_needed || demanded_directly;
        if !keep {
            // An explicitly repeated DSO that is already an immediate
            // dependency stays indirect, but encountering it activates
            // its own immediate dependencies for later positional
            // decisions. Inputs that appeared before becoming available
            // are not revisited, matching GNU ld.
            if already_available {
                let added = mark_available_dsos(dsos, &dso_identities, i, &mut available_dsos);
                // A newly reachable dependency can satisfy demands from
                // retained DSOs, including demands recorded before the
                // dependency path itself became reachable. Keep regular
                // object demands: those intentionally promote an
                // indirect dependency to a direct DT_NEEDED entry.
                unresolved.retain(|name, demand| {
                    if added
                        .iter()
                        .any(|provider| dsos[*provider as usize].defs.contains_key(*name))
                    {
                        demand.dso = false;
                    }
                    demand.regular || demand.dso || demand.common
                });
            }
            continue;
        }
        used_dsos.insert(i as u32);
        let added = mark_available_dsos(dsos, &dso_identities, i, &mut available_dsos);
        unresolved.retain(|name, demand| {
            // The direct DSO satisfies both regular and DSO demands. Its
            // newly reachable dependencies satisfy only DSO demands;
            // regular demands must still produce a direct dependency.
            if dso.defs.contains_key(*name) {
                return false;
            }
            if added
                .iter()
                .any(|provider| dsos[*provider as usize].defs.contains_key(*name))
            {
                demand.dso = false;
            }
            demand.regular || demand.dso || demand.common
        });

        // A dependency not supplied explicitly on this command line may
        // satisfy strong imports at runtime. Bald deliberately does not
        // chase the loader's search path and parse that transitive DSO,
        // so absence from `available_dsos` is not evidence of an error in
        // this case. Explicit dependencies are modelled exactly by the
        // positional availability set above.
        let has_unseen_dependency = dso.refs.iter().any(|candidate| {
            candidate.kind == bald_dynamic::DsoRefKind::Needed
                && !dsos
                    .iter()
                    .any(|provider| provider.soname.as_bytes() == candidate.name)
        });
        for reference in &dso.refs {
            if reference.kind != bald_dynamic::DsoRefKind::Strong {
                continue;
            }
            // A definition in the output itself, or in an already-kept
            // DSO, satisfies this import without retaining another DSO.
            let regular = if opts.positional_input_order {
                if let Some(gidx) = resolution.lookup_idx(reference.name) {
                    let g = &resolution.globals[gidx as usize];
                    match g.def {
                        Definition::Section(r) => {
                            if available_regular_defs.contains(reference.name) {
                                true
                            } else {
                                let position = opts
                                    .file_input_indices
                                    .get(r.file as usize)
                                    .copied()
                                    .unwrap_or(0);
                                if position < dso_position {
                                    available_regular_defs.insert(g.name);
                                    true
                                } else {
                                    if scheduled_definitions.insert(gidx) {
                                        definition_events.push(std::cmp::Reverse((position, gidx)));
                                    }
                                    false
                                }
                            }
                        }
                        // Its prebuilt event supplies both availability
                        // and the optional preference for a real provider.
                        Definition::Common { .. } => {
                            available_regular_defs.contains(reference.name)
                        }
                        Definition::LinkerDefined | Definition::Absolute(_) => true,
                        _ => false,
                    }
                } else {
                    false
                }
            } else {
                resolution.lookup(reference.name).is_some_and(|g| {
                    matches!(
                        g.def,
                        Definition::Section(_)
                            | Definition::Common { .. }
                            | Definition::LinkerDefined
                            | Definition::Absolute(_)
                    )
                })
            };
            let available_dso = available_dsos
                .iter()
                .any(|provider| dsos[*provider as usize].defs.contains_key(reference.name));
            if !regular && !available_dso && !has_unseen_dependency {
                unresolved.entry(reference.name).or_default().dso = true;
            }
        }
    }
    while next_regular < regular_events.len() {
        apply_regular_event(
            regular_events[next_regular].1,
            &used_dsos,
            &mut available_regular_defs,
            &mut unresolved,
        );
        next_regular += 1;
    }
    apply_definitions_before(
        usize::MAX,
        &mut definition_events,
        &used_dsos,
        &mut available_regular_defs,
        &mut unresolved,
    );
    // A naked strong UND in the executable is enough for GNU ld to stop
    // diagnosing the same strong UND from a retained DSO, even under
    // -z defs / --unresolved-symbols=report-all. Keep the DSO demand live
    // throughout the positional walk so it can still retain a provider
    // encountered before the naked declaration; only forgive a demand
    // which remains at the end. Relocation-backed regular imports are not
    // in `naked_dynamic_imports` and retain their normal diagnostics.
    for &gidx in naked_dynamic_imports {
        let name = resolution.globals[gidx as usize].name;
        if let Some(demand) = unresolved.get_mut(name) {
            demand.dso = false;
        }
    }
    let report_regular = opts.no_undefined
        || match opts.unresolved {
            bald_args_types::Unresolved::Default => !shared,
            bald_args_types::Unresolved::IgnoreAll
            | bald_args_types::Unresolved::IgnoreInObjectFiles => false,
            bald_args_types::Unresolved::ReportAll
            | bald_args_types::Unresolved::IgnoreInSharedLibs => true,
        };
    let report_dso = !opts.allow_shlib_undefined
        && match opts.unresolved {
            bald_args_types::Unresolved::Default => !shared,
            bald_args_types::Unresolved::IgnoreAll
            | bald_args_types::Unresolved::IgnoreInSharedLibs => false,
            bald_args_types::Unresolved::ReportAll
            | bald_args_types::Unresolved::IgnoreInObjectFiles => true,
        };
    let mut missing: Vec<_> = unresolved
        .iter()
        .filter_map(|(name, demand)| {
            let regular_bound_indirectly = demand.regular
                && !demand.regular_diagnostic
                && available_dsos
                    .iter()
                    .any(|provider| dsos[*provider as usize].defs.contains_key(*name));
            let common_bound_indirectly = demand.common
                && available_dsos
                    .iter()
                    .any(|provider| dsos[*provider as usize].defs.contains_key(*name));
            ((demand.regular && demand.regular_diagnostic && report_regular)
                || (demand.dso && report_dso)
                || (regular_bound_indirectly && report_dso)
                || (common_bound_indirectly && report_dso))
                .then_some(*name)
        })
        .collect();
    if !missing.is_empty() {
        missing.sort_unstable();
        bail!(
            "undefined reference to `{}'",
            String::from_utf8_lossy(missing[0])
        );
    }

    // A shared library publishes all of its strong undefined entries: its
    // loader is supplied only later, by whatever maps it. An executable's
    // naked strong UND becomes a real dynamic import only if a DSO in its
    // runtime closure defines OR references the name. The latter matters
    // for a retained weak-UND observer after the resolver's first defining
    // DSO was dropped: GNU still publishes the executable's GLOBAL/UND so
    // the loader can place it in the process-wide lookup scope. Follow
    // explicit DT_NEEDED edges recursively here; positional availability
    // above is deliberately only one hop and answers a different question.
    // Build the loader's breadth-first lookup scope in DT_NEEDED order for
    // naked-name participation. Keep the direct prefix separately below:
    // GNU takes output symbol metadata only from direct dependencies, not
    // from their transitive closure.
    let mut loaded_identities: FxHashSet<u32> = FxHashSet::default();
    let mut retained_dsos = Vec::new();
    let mut loaded_dsos = Vec::new();
    let mut pending_dsos = std::collections::VecDeque::new();
    for i in 0..dsos.len() {
        let identity = dso_identities[i];
        if used_dsos.contains(&(i as u32))
            && !retained_dsos
                .iter()
                .any(|&retained| dso_identities[retained as usize] == identity)
        {
            retained_dsos.push(i as u32);
            pending_dsos.push_back(i as u32);
        }
    }
    while let Some(index) = pending_dsos.pop_front() {
        let identity = dso_identities[index as usize];
        if !loaded_identities.insert(identity) {
            continue;
        }
        loaded_dsos.push(index);
        for reference in &dsos[index as usize].refs {
            if reference.kind != bald_dynamic::DsoRefKind::Needed {
                continue;
            }
            if let Some(provider) = dsos
                .iter()
                .position(|dso| dso.soname.as_bytes() == reference.name)
            {
                pending_dsos.push_back(provider as u32);
            }
        }
    }
    let participating_naked: Vec<u32> = if shared {
        naked_dynamic_imports.to_vec()
    } else if naked_dynamic_imports.is_empty() {
        Vec::new()
    } else {
        naked_dynamic_imports
            .iter()
            .copied()
            .filter(|&gidx| {
                let name = resolution.globals[gidx as usize].name;
                loaded_dsos.iter().any(|loaded| {
                    let dso = &dsos[*loaded as usize];
                    dso.defs.contains_key(name)
                        || dso.refs.iter().any(|reference| {
                            reference.kind != bald_dynamic::DsoRefKind::Needed
                                && reference.name == name
                        })
                })
            })
            .collect()
    };
    // Global resolution sees every DSO before positional --as-needed
    // selection and therefore records the first definition on the link
    // line. Rebind sparse import metadata to the retained direct
    // dependencies before deciding PLT versus COPY. GNU takes type from
    // their first definition, then their first typed undefined
    // declaration, and finally from the regular object; transitive DSOs
    // make a naked name participate but do not contribute its metadata.
    let mut effective_dynamic: FxHashMap<u32, EffectiveDynamic> = FxHashMap::default();
    for &gidx in import_order.iter().chain(naked_dynamic_imports) {
        if effective_dynamic.contains_key(&gidx) {
            continue;
        }
        let g = &resolution.globals[gidx as usize];
        if !matches!(
            g.def,
            Definition::Dynamic { .. } | Definition::WeakUndef | Definition::DeferredUndef
        ) {
            continue;
        }
        let original = match g.def {
            Definition::Dynamic {
                dso,
                sym_type,
                size,
                ..
            } => EffectiveDynamic {
                dso,
                sym_type,
                size,
            },
            Definition::WeakUndef | Definition::DeferredUndef => EffectiveDynamic {
                dso: bald_resolve::NO_DSO,
                sym_type: g.unresolved_type(),
                size: 0,
            },
            _ => unreachable!(),
        };
        let definition = retained_dsos.iter().find_map(|&index| {
            dsos[index as usize]
                .defs
                .get(g.name)
                .map(|symbol| (index, *symbol))
        });
        let metadata = if let Some((dso, symbol)) = definition {
            EffectiveDynamic {
                dso,
                sym_type: symbol.import_type(),
                size: symbol.size,
            }
        } else {
            let sym_type = retained_dsos
                .iter()
                .find_map(|&index| {
                    dsos[index as usize].refs.iter().find_map(|reference| {
                        (reference.kind != bald_dynamic::DsoRefKind::Needed
                            && reference.name == g.name)
                            .then_some(reference.sym_type)
                            .filter(|sym_type| *sym_type != STT_NOTYPE)
                    })
                })
                .unwrap_or_else(|| g.unresolved_type());
            EffectiveDynamic {
                dso: bald_resolve::NO_DSO,
                sym_type,
                size: 0,
            }
        };
        if metadata != original {
            effective_dynamic.insert(gidx, metadata);
        }
    }
    Ok(DynamicSelection {
        used_dsos,
        dso_identities,
        participating_naked,
        effective_dynamic,
    })
}
