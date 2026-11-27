use crate::{SelectionOptions, UnresolvedPolicy};
use anyhow::Result;
use bald_args_elf::Unresolved;
use bald_dso_group_rescan::required;
use bald_dso_selection_policy::check_required;
use bald_dso_selection_policy::common_positions;
use bald_dso_selection_policy::order::InputOrder;
use bald_dynamic::{DsoRefKind, SharedObject};
use bald_input_types::{DsoId, FileId, FileRef, GlobalId};
use bald_layout_dyn_common::groups::{Event, InputBoundary};
use bald_layout_dyn_common::{NameFilter, mark_available_dsos};
use bald_layout_dyn_demand::{Demand, DemandState, RegularEvent, RegularSchedule};
use bald_layout_dyn_loader::defined_by;
use bald_resolve_types::{Definition, PositionalHistory, Resolution, StrongReference};
use rayon::prelude::*;
use rustc_hash::FxHashSet;
use std::cmp::Reverse;
pub fn select_needed<'link>(
    files: &[FileRef<'link>],
    dsos: &[SharedObject<'link>],
    resolution: &Resolution<'link>,
    options: SelectionOptions<'_>,
    import_flags: &crate::ImportFlags,
    import_order: &[GlobalId],
    naked_dynamic_imports: &[GlobalId],
) -> Result<crate::NeededSelection> {
    let naked_dynamic_imports = if options.gc_sections && !options.lld {
        resolution.strong_dynamic_references.as_slice()
    } else {
        naked_dynamic_imports
    };
    let identities = bald_layout_dyn_common::groups::identities(dsos);
    let mut state = DemandState {
        archive_order: dsos.iter().any(|dso| dso.archive_mode.is_some()).then(Vec::new),
        direct_identities: (!options.lld && identities.iter().enumerate().any(|(i, id)| id.index() != i))
            .then(FxHashSet::default),
        ..Default::default()
    };
    let mut schedule = RegularSchedule::default();
    if options.lld {
        bald_dso_selection_policy::validate_undefined_globs(options.undefined_glob)?;
    }
    collect_initial_demands(
        (files, resolution),
        (options.order, options.lld),
        import_flags,
        import_order,
        naked_dynamic_imports,
        &mut state,
        &mut schedule,
    );
    if options.order.positional && (resolution.has_common || !resolution.positional_history.is_empty()) {
        collect_history_events(files, dsos, resolution, options.order, &mut schedule);
        if resolution.has_common {
            state.strong_regular_defs = Some(FxHashSet::default());
        }
    } else if !options.lld && !options.order.positional && resolution.has_common {
        bald_dso_selection_policy::collect_nonpositional_common(dsos, resolution, &mut state);
    }
    bald_dso_selection_policy::forced::archive_demands(dsos, resolution, options.order, &mut state);
    if !options.lld {
        schedule.events.extend(bald_dso_selection_policy::forced::script_events(
            resolution,
            options.order.file_positions,
            files,
        ));
    }
    if !options.lld {
        schedule.events.extend(
            options
                .script_facts
                .into_iter()
                .flatten()
                .filter(|fact| fact.kind == bald_script_early::FactKind::Assignment)
                .filter_map(|fact| {
                    let id = resolution.lookup_idx(&fact.name)?;
                    if resolution.defsym_aliases.binary_search(&id).is_ok()
                        && matches!(resolution.original_script_defs.get(&id), Some(Definition::Common { .. }))
                    {
                        return None;
                    }
                    let global = resolution.lookup(&fact.name)?;
                    Some((fact.boundary, RegularEvent::ScriptDefinition(global.name())))
                }),
        );
    }
    schedule.events.sort_unstable_by_key(|&(at, event)| (at, !matches!(event, RegularEvent::ScriptDefinition(_))));
    walk_occurrences((files, dsos), resolution, (options.order, options.lld), &identities, &mut state, &mut schedule);
    finish_regular_events(dsos, resolution, &mut state, &mut schedule);
    state.forgive_dso_demands(naked_dynamic_imports.iter().map(|id| resolution.globals[id.index()].name()));
    check_unresolved(dsos, options.unresolved, &state)?;
    check_required(dsos, resolution, options.require_defined, &state.used_dsos)?;
    Ok(crate::NeededSelection {
        used_dsos: state.used_dsos,
        dso_identities: identities,
        archive_order: state.archive_order,
    })
}
fn collect_initial_demands<'link>(
    (files, resolution): (&[FileRef<'link>], &Resolution<'link>),
    (order, lld): (InputOrder<'_>, bool),
    import_flags: &crate::ImportFlags,
    import_order: &[GlobalId],
    naked_dynamic_imports: &[GlobalId],
    state: &mut DemandState<'link>,
    schedule: &mut RegularSchedule<'link>,
) {
    let mut forced_files = None;
    for &global_index in import_order {
        let global = &resolution.globals[global_index.index()];
        collect_common_provider(global, state);
        if let Definition::Dynamic { source, weak, .. } = global.def
            && source.dso().is_some()
            && !weak
        {
            if order.positional {
                let position = match global.strong_reference() {
                    Some(StrongReference::File(file)) => order.file_positions.get(file.index()).copied().unwrap_or(0),
                    None if resolution.positional_history.iter().any(|event| {
                        matches!(
                        event, PositionalHistory::CommonDefinition { global, .. } if *global == global_index)
                    }) =>
                    {
                        continue;
                    }
                    Some(StrongReference::Forced) => {
                        let map = forced_files
                            .get_or_insert_with(|| bald_dso_selection_policy::forced::files(files, resolution));
                        match map.get(global.name()) {
                            Some(&file) => order.file_positions.get(file).copied().unwrap_or(0),
                            // `-u` needs no library, but makes the objects'
                            // weak references strong: GNU ld reports theirs
                            // once every input has had its turn to define it.
                            None => usize::MAX,
                        }
                    }
                    Some(StrongReference::Expression) | None => {
                        let demand = state.unresolved.entry(global.name()).or_default();
                        demand.regular = true;
                        demand.regular_diagnostic = true;
                        continue;
                    }
                };
                let flags = import_flags[&global_index];
                let diagnostic =
                    flags.direct() || flags.got() || flags.tls() || flags.plt_call() || flags.abs_ref() || flags.size();
                if position == usize::MAX && !diagnostic {
                    continue;
                }
                schedule.events.push((position, RegularEvent::Demand(global.name(), diagnostic)));
            } else if lld || bald_dso_selection_policy::regular_demand(global, files, resolution) {
                state.unresolved.entry(global.name()).or_default().regular = true;
            }
        }
    }
    for &global_index in naked_dynamic_imports {
        let global = &resolution.globals[global_index.index()];
        collect_common_provider(global, state);
        if lld && (global.strong_reference().is_none() || matches!(global.def, Definition::Dynamic { weak: true, .. }))
        {
            continue;
        }
        // Ignoring regular undefined references may have downgraded a
        // dropped DSO import to WeakUndef. Its original strong declaration
        // still diagnoses a provider available only through DT_NEEDED.
        let provider_import = matches!(global.def, Definition::Dynamic { source, .. } if source.dso().is_some())
            || (!lld && matches!(global.def, Definition::WeakUndef) && global.strong_reference().is_some());
        if !provider_import {
            continue;
        }
        if order.positional {
            let file = match global.strong_reference() {
                Some(StrongReference::File(file)) => file.index(),
                Some(StrongReference::Expression) => {
                    state.unresolved.entry(global.name()).or_default().regular = true;
                    continue;
                }
                Some(StrongReference::Forced) => {
                    let map =
                        forced_files.get_or_insert_with(|| bald_dso_selection_policy::forced::files(files, resolution));
                    let Some(&file) = map.get(global.name()) else {
                        continue;
                    };
                    file
                }
                None => continue,
            };
            schedule.events.push((
                order.file_positions.get(file).copied().unwrap_or(0),
                RegularEvent::Demand(global.name(), false),
            ));
        } else if lld || bald_dso_selection_policy::regular_demand(global, files, resolution) {
            state.unresolved.entry(global.name()).or_default().regular = true;
        }
    }
}
fn collect_common_provider<'link>(global: &bald_resolve_types::Global<'link>, state: &mut DemandState<'link>) {
    if global.undef_type & bald_resolve_types::IR_COMMON_PROVIDER != 0
        && let Definition::Dynamic { source, .. } = global.def
        && let Some(provider) = source.dso()
    {
        // Codegen may emit only undefined uses of a displaced IR COMMON.
        // Preserve its settled provider even without any native COMMON input.
        state.common_providers.insert(global.name(), provider);
    }
}
fn collect_history_events<'link>(
    files: &[FileRef<'link>],
    dsos: &[SharedObject<'link>],
    resolution: &Resolution<'link>,
    order: InputOrder<'_>,
    schedule: &mut RegularSchedule<'link>,
) {
    let mut historical_globals = FxHashSet::default();
    let mut prior_common_globals = FxHashSet::default();
    let mut after_reference = Vec::new();
    for &history in &resolution.positional_history {
        match history {
            PositionalHistory::Demand { global, file } => {
                after_reference.push((global, file));
            }
            PositionalHistory::WeakDefinition { global, .. } => {
                historical_globals.insert(global);
            }
            PositionalHistory::CommonDefinition { global, .. } => {
                historical_globals.insert(global);
                prior_common_globals.insert(global);
            }
        }
    }
    let mut relevant_globals = FxHashSet::default();
    let mut common_globals = FxHashSet::default();
    if resolution.has_common || !historical_globals.is_empty() {
        let mut filter = NameFilter::new(historical_globals.len() + prior_common_globals.len());
        for &index in &historical_globals {
            filter.insert(resolution.globals[index.index()].name());
        }
        if resolution.has_common {
            for global in &resolution.globals {
                if matches!(global.def, Definition::Common { .. }) {
                    filter.insert(global.name());
                }
            }
        }
        let consider = |name: &[u8]| {
            if !filter.may_contain(name) {
                return None;
            }
            let global_index = resolution.lookup_idx(name)?;
            let final_common = matches!(resolution.globals[global_index.index()].def, Definition::Common { .. });
            let relevant = final_common || historical_globals.contains(&global_index);
            let common = final_common || prior_common_globals.contains(&global_index);
            (relevant || common).then_some((global_index, relevant, common))
        };
        let found: Vec<(GlobalId, bool, bool)> = dsos
            .par_iter()
            .flat_map(|dso| {
                let refs = dso
                    .refs
                    .par_iter()
                    .filter(|reference| reference.kind == DsoRefKind::Strong)
                    .filter_map(|reference| consider(reference.name));
                let defs = dso.defs.par_iter().filter_map(|(name, _)| consider(name));
                refs.chain(defs)
            })
            .collect();
        for (global_index, relevant, common) in found {
            if relevant {
                relevant_globals.insert(global_index);
            }
            if common {
                common_globals.insert(global_index);
            }
        }
    }
    mark_referenced_dso_definitions(dsos, resolution, &after_reference, &mut relevant_globals);
    for (at, global) in
        bald_dso_selection_policy::local_positions(files, resolution, order.file_positions, &relevant_globals)
    {
        schedule.events.push((at, RegularEvent::Definition(resolution.globals[global.index()].name())));
    }
    for &(global_index, file) in &after_reference {
        if !relevant_globals.contains(&global_index) {
            continue;
        }
        historical_globals.insert(global_index);
        schedule.events.push((
            order.file_positions.get(file.index()).copied().unwrap_or(0),
            RegularEvent::Demand(resolution.globals[global_index.index()].name(), false),
        ));
    }
    for &history in &resolution.positional_history {
        if let PositionalHistory::WeakDefinition { global, file } = history
            && relevant_globals.contains(&global)
        {
            schedule.events.push((
                order.file_positions.get(file.index()).copied().unwrap_or(0),
                RegularEvent::WeakDefinition(resolution.globals[global.index()].name()),
            ));
        }
    }
    schedule.events.extend(common_positions(files, resolution, order.file_positions, &common_globals).into_iter().map(
        |(at, global, local)| {
            (
                at,
                if local {
                    RegularEvent::Definition(resolution.globals[global.index()].name())
                } else {
                    RegularEvent::CommonDefinition(resolution.globals[global.index()].name())
                },
            )
        },
    ));
    for global_index in historical_globals {
        if !relevant_globals.contains(&global_index) {
            continue;
        }
        let global = &resolution.globals[global_index.index()];
        if let Definition::Section(definition) = global.def {
            if resolution.defsym_aliases.binary_search(&global_index).is_ok()
                && matches!(resolution.original_script_defs.get(&global_index), Some(Definition::Common { .. }))
            {
                continue;
            }
            schedule.scheduled_definitions.insert(global_index);
            schedule.events.push((
                order.file_positions.get(definition.file.index()).copied().unwrap_or(0),
                RegularEvent::Definition(global.name()),
            ));
        }
    }
}
#[expect(clippy::wildcard_enum_match_arm)]
fn mark_referenced_dso_definitions(
    dsos: &[SharedObject],
    resolution: &Resolution,
    after_reference: &[(GlobalId, FileId)],
    relevant: &mut FxHashSet<GlobalId>,
) {
    let mut unproven = Vec::new();
    for &(global_index, file) in after_reference {
        match resolution.globals[global_index.index()].def {
            Definition::Dynamic { source, .. } if source.dso().is_some() => {
                relevant.insert(global_index);
            }
            _ => unproven.push((global_index, file)),
        }
    }
    let after_reference = unproven.as_slice();
    let definition_count: usize = dsos.iter().map(|dso| dso.defs.len()).sum();
    if after_reference.len().saturating_mul(dsos.len()) <= definition_count {
        let defined: Vec<GlobalId> = after_reference
            .par_iter()
            .filter_map(|&(global_index, _)| {
                let name = resolution.globals[global_index.index()].name();
                dsos.iter().any(|dso| dso.defs.contains_key(name)).then_some(global_index)
            })
            .collect();
        relevant.extend(defined);
    } else if !after_reference.is_empty() {
        let mut referenced = vec![false; resolution.globals.len()];
        let mut filter = NameFilter::new(after_reference.len());
        for &(global_index, _) in after_reference {
            referenced[global_index.index()] = true;
            filter.insert(resolution.globals[global_index.index()].name());
        }
        let defined: Vec<GlobalId> = dsos
            .par_iter()
            .flat_map(|dso| {
                dso.defs.par_iter().filter_map(|(&name, _)| {
                    if !filter.may_contain(name) {
                        return None;
                    }
                    let global_index = resolution.lookup_idx(name)?;
                    referenced[global_index.index()].then_some(global_index)
                })
            })
            .collect();
        relevant.extend(defined);
    }
}
fn walk_occurrences<'link>(
    (files, dsos): (&[FileRef<'link>], &[SharedObject<'link>]),
    resolution: &Resolution<'link>,
    (order, lld): (InputOrder<'_>, bool),
    identities: &[DsoId],
    state: &mut DemandState<'link>,
    schedule: &mut RegularSchedule<'link>,
) {
    let defaults: Vec<_> = files
        .iter()
        .filter(|file| file.versioned_globals)
        .flat_map(|file| {
            file.symbols[file.first_global..]
                .iter()
                .filter(|symbol| symbol.is_undef())
                .map(move |symbol| file.sym_name(symbol))
        })
        .filter(|name| name.windows(2).any(|pair| pair == b"@@"))
        .collect();
    bald_layout_dyn_common::groups::walk(
        files,
        dsos,
        (order.file_positions, order.dso_positions),
        order.positional,
        |rank| lld || !resolution.has_common || required(files, dsos, resolution, order, rank),
        |event| {
            let index = match event {
                Event::Begin => return (state.used_dsos.len(), state.dso_undefined_generation),
                Event::Advance(before) => {
                    apply_regular_before(before, dsos, state, schedule);
                    apply_definitions_before(before, dsos, resolution, state, schedule);
                    return (state.used_dsos.len(), state.dso_undefined_generation);
                }
                Event::Library(index) => index,
            };
            let dso = &dsos[index];
            let position = order.dso_positions.get(index).copied().map_or(InputBoundary::End, InputBoundary::At);
            if order.positional {
                apply_regular_before(position, dsos, state, schedule);
                apply_definitions_before(position, dsos, resolution, state, schedule);
            }
            let already_available = state.available_dsos.contains(&identities[index]);
            if state.direct_identities.as_ref().is_some_and(|seen| seen.contains(&identities[index])) {
                return (state.used_dsos.len(), state.dso_undefined_generation);
            }
            let answers = |d: &Demand, symbol: &bald_dso_definitions::DsoSym<'_>, provider: Option<&DsoId>| {
                d.regular && provider.is_none_or(|provider| provider.index() == index)
                    || d.dso && !already_available
                    || d.common && dso.displaces_common(symbol)
                    || d.archive && dso.archive_mode.is_some()
            };
            // Whether any name answers is a question about each name alone:
            // large walks ask in parallel.
            let large = dso.defs.len().min(state.unresolved.len()) >= 4096;
            let demanded_directly = if dso.defs.len() < state.unresolved.len() {
                let hit = |(name, symbol): (&&[u8], &&bald_dso_definitions::DsoSym<'_>)| {
                    state.unresolved.get(name).is_some_and(|d| answers(d, symbol, state.common_providers.get(name)))
                };
                if large { dso.defs.par_iter().any(hit) } else { dso.defs.iter().any(hit) }
            } else {
                let hit = |(name, demand): (&&[u8], &Demand)| {
                    dso.definition(name).is_some_and(|s| answers(demand, s, state.common_providers.get(name)))
                };
                if large { state.unresolved.par_iter().any(hit) } else { state.unresolved.iter().any(hit) }
            };
            let demanded_directly = demanded_directly
                || (!lld
                    && dso.as_needed
                    && bald_dso_selection_policy::forced::self_demand(dso, |name| {
                        regular_definition_available(name, position, resolution, order, state, schedule)
                            || defined_by(dsos, &state.used_dsos, name)
                    }))
                || defaults.iter().any(|name| {
                    state.unresolved.get(name).is_some_and(|demand| {
                        dso.definition(name)
                            .is_some_and(|symbol| answers(demand, symbol, state.common_providers.get(name)))
                    })
                });
            if dso.as_needed
                && !demanded_directly
                && !state.used_dsos.contains(&identities[index])
                && !(dso.indirect && already_available)
            {
                if already_available {
                    activate_indirect_dependencies(index, dsos, identities, state);
                }
                return (state.used_dsos.len(), state.dso_undefined_generation);
            }
            let retained = if lld { identities[index].index() } else { index };
            retain_direct_dso(retained, dsos, identities, state);
            if !lld {
                record_strong_references((index, position), dsos, resolution, order, state, schedule);
            }
            (state.used_dsos.len(), state.dso_undefined_generation)
        },
    );
}
fn apply_regular_before<'link>(
    before: InputBoundary,
    dsos: &[SharedObject],
    state: &mut DemandState<'link>,
    schedule: &mut RegularSchedule<'link>,
) {
    while schedule.next < schedule.events.len()
        && (InputBoundary::At(schedule.events[schedule.next].0) < before
            || InputBoundary::At(schedule.events[schedule.next].0) == before
                && matches!(schedule.events[schedule.next].1, RegularEvent::ScriptDefinition(_)))
    {
        apply_regular_event(schedule.events[schedule.next].1, dsos, state);
        schedule.next += 1;
    }
}
fn apply_regular_event<'link>(event: RegularEvent<'link>, dsos: &[SharedObject], state: &mut DemandState<'link>) {
    match event {
        RegularEvent::Demand(name, diagnostic) => {
            if !state.available_regular_defs.contains(name) && !defined_by(dsos, &state.used_dsos, name) {
                let demand = state.unresolved.entry(name).or_default();
                demand.regular = true;
                demand.regular_diagnostic |= diagnostic;
            }
        }
        RegularEvent::Definition(name) | RegularEvent::WeakDefinition(name) | RegularEvent::ScriptDefinition(name) => {
            state.define_regular(name, !matches!(event, RegularEvent::WeakDefinition(_)));
        }
        RegularEvent::CommonDefinition(name) => {
            if state.strong_regular_defs.as_ref().is_some_and(|definitions| definitions.contains(name)) {
                return;
            }
            state.available_regular_defs.insert(name);
            let already_direct = state.used_dsos.iter().any(|id| {
                let dso = &dsos[id.index()];
                dso.definition(name).is_some_and(|symbol| dso.displaces_common(symbol))
            });
            let demand = state.unresolved.entry(name).or_default();
            demand.regular = false;
            demand.regular_diagnostic = false;
            demand.dso = false;
            demand.common = !already_direct;
            if !demand.common {
                state.unresolved.remove(name);
            }
        }
    }
}
fn apply_definitions_before<'link>(
    before: InputBoundary,
    dsos: &[SharedObject],
    resolution: &Resolution<'link>,
    state: &mut DemandState<'link>,
    schedule: &mut RegularSchedule,
) {
    loop {
        let Some(first) = schedule.definitions.peek_mut() else {
            break;
        };
        if InputBoundary::At(first.0.0) >= before {
            break;
        }
        // The non-empty PeekMut guard makes pop valid.
        let Reverse((_, global_index)) = std::collections::binary_heap::PeekMut::pop(first);
        let global = &resolution.globals[global_index.index()];
        let event = if matches!(global.def, Definition::Common { .. }) {
            RegularEvent::CommonDefinition(global.name())
        } else {
            RegularEvent::Definition(global.name())
        };
        apply_regular_event(event, dsos, state);
    }
}
fn activate_indirect_dependencies(index: usize, dsos: &[SharedObject], identities: &[DsoId], state: &mut DemandState) {
    drop(mark_available_dsos(dsos, identities, index, &mut state.available_dsos));
}
fn retain_direct_dso(index: usize, dsos: &[SharedObject], identities: &[DsoId], state: &mut DemandState) {
    if state.used_dsos.insert(DsoId::from_usize_unchecked(index))
        && let Some(order) = &mut state.archive_order
    {
        order.push(DsoId::from_usize_unchecked(index));
    }
    if let Some(seen) = &mut state.direct_identities {
        seen.insert(identities[index]);
    }
    drop(mark_available_dsos(dsos, identities, index, &mut state.available_dsos));
    let keep = |name: &[u8], demand: &Demand| {
        dsos[index].definition(name).is_none_or(|symbol| demand.common && !dsos[index].displaces_common(symbol))
    };
    // Each kept library re-checks every unresolved name: find the answered
    // names in parallel, then drop them in the order `retain` would.
    if state.unresolved.len() >= 1024 {
        let answered: Vec<&[u8]> =
            state.unresolved.par_iter().filter(|&(name, demand)| !keep(name, demand)).map(|(&name, _)| name).collect();
        for name in answered {
            state.unresolved.remove(name);
        }
    } else {
        state.unresolved.retain(|name, demand| keep(name, demand));
    }
}
fn record_strong_references<'link>(
    (dso_index, dso_position): (usize, InputBoundary),
    dsos: &[SharedObject<'link>],
    resolution: &Resolution<'link>,
    order: InputOrder<'_>,
    state: &mut DemandState<'link>,
    schedule: &mut RegularSchedule<'link>,
) {
    // Kept libraries drive demand except for their available DT_NEEDED dependencies.
    for reference in &dsos[dso_index].refs {
        if reference.kind != DsoRefKind::Strong {
            continue;
        }
        let regular = regular_definition_available(reference.name, dso_position, resolution, order, state, schedule);
        let available_dso = defined_by(dsos, &state.used_dsos, reference.name);
        if !regular && !available_dso {
            state.dso_demand(reference.name);
        }
    }
}
#[expect(clippy::wildcard_enum_match_arm)]
fn regular_definition_available<'link>(
    name: &[u8],
    dso_position: InputBoundary,
    resolution: &Resolution<'link>,
    order: InputOrder<'_>,
    state: &mut DemandState<'link>,
    schedule: &mut RegularSchedule<'link>,
) -> bool {
    if !order.positional {
        return resolution.lookup(name).is_some_and(|global| {
            matches!(
                global.def,
                Definition::Section(_)
                    | Definition::Common { .. }
                    | Definition::LinkerDefined
                    | Definition::Absolute { .. }
            )
        });
    }
    let Some(global_index) = resolution.lookup_idx(name) else {
        return false;
    };
    let global = &resolution.globals[global_index.index()];
    let original = resolution.original_script_defs.get(&global_index);
    match original.copied().unwrap_or(global.def) {
        Definition::Section(definition) => {
            if state.available_regular_defs.contains(name) {
                return true;
            }
            let position = order.file_positions.get(definition.file.index()).copied().unwrap_or(0);
            if InputBoundary::At(position) < dso_position {
                state.available_regular_defs.insert(global.name());
                true
            } else {
                if schedule.scheduled_definitions.insert(global_index) {
                    schedule.definitions.push(Reverse((position, global_index)));
                }
                false
            }
        }
        Definition::Common { .. } => state.available_regular_defs.contains(name),
        Definition::LinkerDefined | Definition::Absolute { .. } => true,
        _ => false,
    }
}
fn finish_regular_events<'link>(
    dsos: &[SharedObject],
    resolution: &Resolution<'link>,
    state: &mut DemandState<'link>,
    schedule: &mut RegularSchedule<'link>,
) {
    apply_regular_before(InputBoundary::End, dsos, state, schedule);
    apply_definitions_before(InputBoundary::End, dsos, resolution, state, schedule);
}
fn check_unresolved(dsos: &[SharedObject], policy: UnresolvedPolicy, state: &DemandState) -> Result<()> {
    let report_regular = policy.no_undefined
        || match policy.unresolved {
            Unresolved::Default => !policy.shared,
            Unresolved::IgnoreAll | Unresolved::IgnoreInObjectFiles => false,
            Unresolved::ReportAll | Unresolved::IgnoreInSharedLibs => true,
        };
    let report_dso = !policy.allow_shlib_undefined
        && match policy.unresolved {
            Unresolved::Default => !policy.shared,
            Unresolved::IgnoreAll | Unresolved::IgnoreInSharedLibs => false,
            Unresolved::ReportAll | Unresolved::IgnoreInObjectFiles => true,
        };
    let bound_indirectly = |name| defined_by(dsos, &state.available_dsos, name);
    let mut missing: Vec<_> = state
        .unresolved
        .iter()
        .filter_map(|(name, demand)| {
            ((demand.regular && demand.regular_diagnostic && report_regular)
                || (demand.regular && bound_indirectly(name) && report_dso)
                || (demand.common
                    && state.available_dsos.iter().any(|id| {
                        let dso = &dsos[id.index()];
                        dso.definition(name).is_some_and(|symbol| dso.displaces_common(symbol))
                    })
                    && !defined_by(dsos, &state.used_dsos, name)
                    && report_dso))
                .then_some(*name)
        })
        .collect();
    if missing.is_empty() {
        return Ok(());
    }
    // GNU ld reports each missing symbol, not just the first.
    missing.sort_unstable();
    let messages = missing.iter().map(|name| format!("undefined reference to `{}'", String::from_utf8_lossy(name)));
    match policy.undef_action {
        bald_args_elf::UndefAction::Fail => {
            return Err(bald_error::resolution(messages.collect::<Vec<_>>().join("\n")));
        }
        bald_args_elf::UndefAction::Warn => messages.for_each(|message| eprintln!("bald: warning: {message}")),
        bald_args_elf::UndefAction::ReportOnly => messages
            .for_each(|message| eprintln!("bald: error: {message} (--noinhibit-exec: writing the output anyway)")),
    }
    Ok(())
}
