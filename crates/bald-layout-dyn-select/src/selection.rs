use rayon::prelude::*;
use std::cmp::Reverse;
use std::collections::{BinaryHeap, VecDeque};

use anyhow::{Result, bail};
use rustc_hash::{FxHashMap, FxHashSet};

use bald_args_elf::Unresolved;
use bald_dynamic::{DsoRefKind, SharedObject};
use bald_input_types::{DsoId, FileId, FileRef, GlobalId};
use bald_layout_dyn_common::{NameFilter, mark_available_dsos};
use bald_resolve_types::{Definition, PositionalHistory, Resolution, StrongReference};

use crate::{InputOrder, SelectionOptions, UnresolvedPolicy};

#[derive(Default)]
struct Demand {
    regular: bool,
    // A naked strong UND retains a provider but, unlike a
    // relocation-backed import, GNU permits it to remain unresolved.
    regular_diagnostic: bool,
    dso: bool,
    // A tentative COMMON definition prefers a later real DSO definition,
    // but remains a valid fallback if none appears.
    common: bool,
}

#[derive(Clone, Copy)]
enum RegularEvent<'link> {
    Demand(&'link [u8], bool),
    Definition(&'link [u8]),
    CommonDefinition(&'link [u8]),
}

/// A real command-line position or the boundary after every input. Keeping
/// `End` distinct matters because `usize::MAX` itself is a valid position.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum InputBoundary {
    At(usize),
    End,
}

#[derive(Default)]
struct DemandState<'link> {
    used_dsos: FxHashSet<DsoId>,
    available_dsos: FxHashSet<DsoId>,
    unresolved: FxHashMap<&'link [u8], Demand>,
    available_regular_defs: FxHashSet<&'link [u8]>,
}

#[derive(Default)]
struct RegularSchedule<'link> {
    events: Vec<(usize, RegularEvent<'link>)>,
    next: usize,
    scheduled_definitions: FxHashSet<GlobalId>,
    definitions: BinaryHeap<Reverse<(usize, GlobalId)>>,
}

pub(super) fn select_needed<'link>(
    files: &[FileRef<'link>],
    dsos: &[SharedObject<'link>],
    resolution: &Resolution<'link>,
    options: SelectionOptions<'_>,
    import_flags: &crate::ImportFlags,
    import_order: &[GlobalId],
    naked_dynamic_imports: &[GlobalId],
) -> Result<(FxHashSet<DsoId>, Vec<DsoId>)> {
    let identities = dso_identities(dsos);
    let mut state = DemandState::default();
    let mut schedule = RegularSchedule::default();
    collect_initial_demands(
        resolution,
        options.order,
        import_flags,
        import_order,
        naked_dynamic_imports,
        &mut state,
        &mut schedule,
    );
    if options.order.positional
        && (resolution.has_common || !resolution.positional_history.is_empty())
    {
        collect_history_events(files, dsos, resolution, options.order, &mut schedule);
    } else if !options.order.positional && resolution.has_common {
        collect_nonpositional_common(dsos, resolution, &mut state);
    }
    schedule.events.sort_unstable_by_key(|event| event.0);
    walk_occurrences(
        dsos,
        resolution,
        options.order,
        &identities,
        &mut state,
        &mut schedule,
    );
    finish_regular_events(dsos, resolution, &mut state, &mut schedule);
    forgive_naked_dso_demands(resolution, naked_dynamic_imports, &mut state);
    check_unresolved(dsos, options.unresolved, &state)?;
    Ok((state.used_dsos, identities))
}

fn dso_identities(dsos: &[SharedObject]) -> Vec<DsoId> {
    // Repeated occurrences with one SONAME are one dependency identity. A
    // later occurrence can activate an earlier one, but DT_NEEDED appears at
    // most once.
    let mut identity_by_soname = FxHashMap::default();
    dsos.iter()
        .enumerate()
        .map(|(index, dso)| {
            *identity_by_soname
                .entry(dso.soname.as_str())
                .or_insert(DsoId::from_usize_unchecked(index))
        })
        .collect()
}

fn collect_initial_demands<'link>(
    resolution: &Resolution<'link>,
    order: InputOrder<'_>,
    import_flags: &crate::ImportFlags,
    import_order: &[GlobalId],
    naked_dynamic_imports: &[GlobalId],
    state: &mut DemandState<'link>,
    schedule: &mut RegularSchedule<'link>,
) {
    for &global_index in import_order {
        let global = &resolution.globals[global_index.index()];
        if let Definition::Dynamic {
            source,
            weak: false,
            ..
        } = global.def
            && source.dso().is_some()
        {
            if order.positional {
                let position = match global.strong_reference() {
                    Some(StrongReference::File(file)) => {
                        order.file_positions.get(file.index()).copied().unwrap_or(0)
                    }
                    Some(StrongReference::Forced) | None => {
                        let demand = state.unresolved.entry(global.name).or_default();
                        demand.regular = true;
                        demand.regular_diagnostic = true;
                        continue;
                    }
                };
                let flags = import_flags[&global_index];
                let diagnostic = flags.direct()
                    || flags.got()
                    || flags.tls()
                    || flags.plt_call()
                    || flags.abs_ref();
                schedule
                    .events
                    .push((position, RegularEvent::Demand(global.name, diagnostic)));
            } else {
                state.unresolved.entry(global.name).or_default().regular = true;
            }
        }
    }
    for &global_index in naked_dynamic_imports {
        let global = &resolution.globals[global_index.index()];
        let Definition::Dynamic { source, .. } = global.def else {
            continue;
        };
        if source.dso().is_none() {
            continue;
        }
        if order.positional {
            let Some(StrongReference::File(file)) = global.strong_reference() else {
                continue;
            };
            schedule.events.push((
                order.file_positions.get(file.index()).copied().unwrap_or(0),
                RegularEvent::Demand(global.name, false),
            ));
        } else {
            state.unresolved.entry(global.name).or_default().regular = true;
        }
    }
}

fn collect_history_events<'link>(
    files: &[FileRef<'link>],
    dsos: &[SharedObject<'link>],
    resolution: &Resolution<'link>,
    order: InputOrder<'_>,
    schedule: &mut RegularSchedule<'link>,
) {
    // Final resolution forgets definitions and references displaced by a
    // later winner. --as-needed still needs their original input positions.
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
            PositionalHistory::CommonDefinition { global } => {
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
            filter.insert(resolution.globals[index.index()].name);
        }
        if resolution.has_common {
            for global in &resolution.globals {
                if matches!(global.def, Definition::Common { .. }) {
                    filter.insert(global.name);
                }
            }
        }
        // Chrome's DSOs hold hundreds of thousands of cold names: filter and
        // look them up in parallel. Both sets only answer membership, so the
        // order they fill in does not matter.
        let consider = |name: &[u8]| {
            if !filter.may_contain(name) {
                return None;
            }
            let global_index = resolution.lookup_idx(name)?;
            let final_common = matches!(
                resolution.globals[global_index.index()].def,
                Definition::Common { .. }
            );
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
    for &(global_index, file) in &after_reference {
        if !relevant_globals.contains(&global_index) {
            continue;
        }
        historical_globals.insert(global_index);
        schedule.events.push((
            order.file_positions.get(file.index()).copied().unwrap_or(0),
            RegularEvent::Demand(resolution.globals[global_index.index()].name, false),
        ));
    }
    for &history in &resolution.positional_history {
        if let PositionalHistory::WeakDefinition { global, file } = history
            && relevant_globals.contains(&global)
        {
            schedule.events.push((
                order.file_positions.get(file.index()).copied().unwrap_or(0),
                RegularEvent::Definition(resolution.globals[global.index()].name),
            ));
        }
    }
    collect_common_positions(
        files,
        resolution,
        order,
        &common_globals,
        &mut schedule.events,
    );
    for global_index in historical_globals {
        if !relevant_globals.contains(&global_index) {
            continue;
        }
        let global = &resolution.globals[global_index.index()];
        if let Definition::Section(definition) = global.def {
            schedule.scheduled_definitions.insert(global_index);
            schedule.events.push((
                order
                    .file_positions
                    .get(definition.file.index())
                    .copied()
                    .unwrap_or(0),
                RegularEvent::Definition(global.name),
            ));
        }
    }
}

fn mark_referenced_dso_definitions(
    dsos: &[SharedObject],
    resolution: &Resolution,
    after_reference: &[(GlobalId, FileId)],
    relevant: &mut FxHashSet<GlobalId>,
) {
    // Resolution found a DSO-resolved global in that DSO's definitions, so
    // only references that resolved elsewhere need the probes below.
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
        // Independent probes of cold names and tables; this runs while the
        // rest of the pool is idle, and the set does not depend on order.
        let defined: Vec<GlobalId> = after_reference
            .par_iter()
            .filter_map(|&(global_index, _)| {
                let name = resolution.globals[global_index.index()].name;
                dsos.iter()
                    .any(|dso| dso.defs.contains_key(name))
                    .then_some(global_index)
            })
            .collect();
        relevant.extend(defined);
    } else if !after_reference.is_empty() {
        let mut referenced = vec![false; resolution.globals.len()];
        let mut filter = NameFilter::new(after_reference.len());
        for &(global_index, _) in after_reference {
            referenced[global_index.index()] = true;
            filter.insert(resolution.globals[global_index.index()].name);
        }
        // Every DSO definition is a cold probe: check them in parallel; the
        // set does not depend on order.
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

fn collect_common_positions<'link>(
    files: &[FileRef<'link>],
    resolution: &Resolution<'link>,
    order: InputOrder<'_>,
    common_globals: &FxHashSet<GlobalId>,
    events: &mut Vec<(usize, RegularEvent<'link>)>,
) {
    if common_globals.is_empty() {
        return;
    }
    let mut positioned = FxHashSet::default();
    for (file, globals) in resolution.file_globals.iter().enumerate() {
        let object = files[file];
        for (local, &global_index) in globals.iter().enumerate() {
            if positioned.contains(&global_index)
                || !common_globals.contains(&global_index)
                || !object.symbols[object.first_global + local].is_common()
            {
                continue;
            }
            positioned.insert(global_index);
            events.push((
                order.file_positions.get(file).copied().unwrap_or(0),
                RegularEvent::CommonDefinition(resolution.globals[global_index.index()].name),
            ));
        }
    }
}

fn collect_nonpositional_common<'link>(
    dsos: &[SharedObject<'link>],
    resolution: &Resolution,
    state: &mut DemandState<'link>,
) {
    for dso in dsos {
        for name in dso.defs.keys() {
            if resolution
                .lookup(name)
                .is_some_and(|global| matches!(global.def, Definition::Common { .. }))
            {
                state.unresolved.entry(name).or_default().common = true;
                state.available_regular_defs.insert(name);
            }
        }
    }
}

fn walk_occurrences<'link>(
    dsos: &[SharedObject<'link>],
    resolution: &Resolution<'link>,
    order: InputOrder<'_>,
    identities: &[DsoId],
    state: &mut DemandState<'link>,
    schedule: &mut RegularSchedule<'link>,
) {
    // Each DSO's DT_NEEDED entries are checked against every soname on the
    // command line: once, here, rather than by a scan per entry (TensorFlow
    // links 1,166 DSOs).
    let sonames: FxHashSet<&[u8]> = dsos.iter().map(|dso| dso.soname.as_bytes()).collect();
    for (index, dso) in dsos.iter().enumerate() {
        let position = order
            .dso_positions
            .get(index)
            .copied()
            .map_or(InputBoundary::End, InputBoundary::At);
        if order.positional {
            apply_regular_before(position, dsos, state, schedule);
            apply_definitions_before(position, dsos, resolution, state, schedule);
        }
        let already_available = state.available_dsos.contains(&identities[index]);
        // Whether any unresolved name is defined here: probe from the smaller
        // side. TensorFlow walks 1,166 DSOs with 10k unresolved names, most
        // DSOs defining far fewer.
        let demanded_directly = if dso.defs.len() < state.unresolved.len() {
            dso.defs
                .keys()
                .any(|name| state.unresolved.contains_key(name))
        } else {
            state
                .unresolved
                .keys()
                .any(|name| dso.defs.contains_key(*name))
        };
        if dso.as_needed && !demanded_directly {
            if already_available {
                activate_indirect_dependencies(index, dsos, identities, state);
            }
            continue;
        }
        retain_direct_dso(index, dsos, identities, state);
        record_strong_references(
            (index, position),
            dsos,
            &sonames,
            resolution,
            order,
            state,
            schedule,
        );
    }
}

fn apply_regular_before<'link>(
    before: InputBoundary,
    dsos: &[SharedObject],
    state: &mut DemandState<'link>,
    schedule: &mut RegularSchedule<'link>,
) {
    while schedule.next < schedule.events.len()
        && InputBoundary::At(schedule.events[schedule.next].0) < before
    {
        apply_regular_event(schedule.events[schedule.next].1, dsos, state);
        schedule.next += 1;
    }
}

fn apply_regular_event<'link>(
    event: RegularEvent<'link>,
    dsos: &[SharedObject],
    state: &mut DemandState<'link>,
) {
    match event {
        RegularEvent::Demand(name, diagnostic) => {
            if !defined_by(dsos, &state.used_dsos, name) {
                let demand = state.unresolved.entry(name).or_default();
                demand.regular = true;
                demand.regular_diagnostic |= diagnostic;
            }
        }
        RegularEvent::Definition(name) => {
            state.available_regular_defs.insert(name);
            state.unresolved.remove(name);
        }
        RegularEvent::CommonDefinition(name) => {
            state.available_regular_defs.insert(name);
            let already_direct = defined_by(dsos, &state.used_dsos, name);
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
        // The non-empty `PeekMut` guard is the capability required by `pop`.
        let Reverse((_, global_index)) = std::collections::binary_heap::PeekMut::pop(first);
        let global = &resolution.globals[global_index.index()];
        let event = if matches!(global.def, Definition::Common { .. }) {
            RegularEvent::CommonDefinition(global.name)
        } else {
            RegularEvent::Definition(global.name)
        };
        apply_regular_event(event, dsos, state);
    }
}

fn activate_indirect_dependencies(
    index: usize,
    dsos: &[SharedObject],
    identities: &[DsoId],
    state: &mut DemandState,
) {
    let added = mark_available_dsos(dsos, identities, index, &mut state.available_dsos);
    state.unresolved.retain(|name, demand| {
        if defined_by(dsos, &added, name) {
            demand.dso = false;
        }
        demand.regular || demand.dso || demand.common
    });
}

fn retain_direct_dso(
    index: usize,
    dsos: &[SharedObject],
    identities: &[DsoId],
    state: &mut DemandState,
) {
    state.used_dsos.insert(DsoId::from_usize_unchecked(index));
    let added = mark_available_dsos(dsos, identities, index, &mut state.available_dsos);
    state.unresolved.retain(|name, demand| {
        if dsos[index].defs.contains_key(*name) {
            return false;
        }
        if defined_by(dsos, &added, name) {
            demand.dso = false;
        }
        demand.regular || demand.dso || demand.common
    });
}

fn record_strong_references<'link>(
    (dso_index, dso_position): (usize, InputBoundary),
    dsos: &[SharedObject<'link>],
    sonames: &FxHashSet<&[u8]>,
    resolution: &Resolution<'link>,
    order: InputOrder<'_>,
    state: &mut DemandState<'link>,
    schedule: &mut RegularSchedule<'link>,
) {
    let dso = &dsos[dso_index];
    let has_unseen_dependency = dso
        .refs
        .iter()
        .any(|candidate| candidate.kind == DsoRefKind::Needed && !sonames.contains(candidate.name));
    for reference in &dso.refs {
        if reference.kind != DsoRefKind::Strong {
            continue;
        }
        let regular = regular_definition_available(
            reference.name,
            dso_position,
            resolution,
            order,
            state,
            schedule,
        );
        let available_dso = defined_by(dsos, &state.available_dsos, reference.name);
        if !regular && !available_dso && !has_unseen_dependency {
            state.unresolved.entry(reference.name).or_default().dso = true;
        }
    }
}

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
                    | Definition::Absolute(_)
            )
        });
    }
    let Some(global_index) = resolution.lookup_idx(name) else {
        return false;
    };
    let global = &resolution.globals[global_index.index()];
    match global.def {
        Definition::Section(definition) => {
            if state.available_regular_defs.contains(name) {
                return true;
            }
            let position = order
                .file_positions
                .get(definition.file.index())
                .copied()
                .unwrap_or(0);
            if InputBoundary::At(position) < dso_position {
                state.available_regular_defs.insert(global.name);
                true
            } else {
                if schedule.scheduled_definitions.insert(global_index) {
                    schedule.definitions.push(Reverse((position, global_index)));
                }
                false
            }
        }
        Definition::Common { .. } => state.available_regular_defs.contains(name),
        Definition::LinkerDefined | Definition::Absolute(_) => true,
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

fn forgive_naked_dso_demands(
    resolution: &Resolution,
    naked_dynamic_imports: &[GlobalId],
    state: &mut DemandState,
) {
    for &global_index in naked_dynamic_imports {
        let name = resolution.globals[global_index.index()].name;
        if let Some(demand) = state.unresolved.get_mut(name) {
            demand.dso = false;
        }
    }
}

fn check_unresolved(
    dsos: &[SharedObject],
    policy: UnresolvedPolicy,
    state: &DemandState,
) -> Result<()> {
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
            // DSO-only imports are audited after dependency traversal, where
            // unavailable transitive providers can be distinguished from errors.
            ((demand.regular && demand.regular_diagnostic && report_regular)
                || (demand.regular
                    && !demand.regular_diagnostic
                    && bound_indirectly(name)
                    && report_dso)
                || (demand.common && bound_indirectly(name) && report_dso))
                .then_some(*name)
        })
        .collect();
    if missing.is_empty() {
        return Ok(());
    }
    missing.sort_unstable();
    bail!(
        "undefined reference to `{}'",
        String::from_utf8_lossy(missing[0])
    )
}

/// Some DSO in `providers` defines `name`.
fn defined_by<'a>(
    dsos: &[SharedObject],
    providers: impl IntoIterator<Item = &'a DsoId>,
    name: &[u8],
) -> bool {
    providers
        .into_iter()
        .any(|provider| dsos[provider.index()].defs.contains_key(name))
}

pub(super) fn retained_direct(
    dsos: &[SharedObject],
    used_dsos: &FxHashSet<DsoId>,
    identities: &[DsoId],
) -> Vec<DsoId> {
    let mut retained: Vec<DsoId> = Vec::new();
    for index in 0..dsos.len() {
        let identity = identities[index];
        let dso = DsoId::from_usize_unchecked(index);
        if used_dsos.contains(&dso)
            && !retained
                .iter()
                .any(|prior| identities[prior.index()] == identity)
        {
            retained.push(dso);
        }
    }
    retained
}

pub(super) fn loaded_closure(
    dsos: &[SharedObject],
    retained: &[DsoId],
    identities: &[DsoId],
) -> Vec<DsoId> {
    let mut loaded_identities = FxHashSet::default();
    let mut loaded = Vec::new();
    let mut pending = VecDeque::from(retained.to_vec());
    while let Some(index) = pending.pop_front() {
        let identity = identities[index.index()];
        if !loaded_identities.insert(identity) {
            continue;
        }
        loaded.push(index);
        for reference in &dsos[index.index()].refs {
            if reference.kind != DsoRefKind::Needed {
                continue;
            }
            if let Some(provider) = dsos
                .iter()
                .position(|dso| dso.soname.as_bytes() == reference.name)
            {
                pending.push_back(DsoId::from_usize_unchecked(provider));
            }
        }
    }
    loaded
}
