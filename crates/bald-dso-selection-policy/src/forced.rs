use bald_input_types::FileRef;
use bald_resolve_types::{Resolution, StrongReference};
pub fn files<'a>(files: &[FileRef<'a>], resolution: &Resolution<'a>) -> rustc_hash::FxHashMap<&'a [u8], usize> {
    let mut map = rustc_hash::FxHashMap::default();
    for (index, o) in files.iter().enumerate() {
        for (si, s) in o.symbols[o.first_global..].iter().enumerate() {
            if s.is_undef() && s.binding() != bald_elf_types::STB_WEAK {
                let name = resolution.globals[resolution.file_globals[index][si].index()].name();
                if resolution.lookup(name).is_some_and(|g| g.strong_reference() == Some(StrongReference::Forced)) {
                    map.entry(name).or_insert(index);
                }
            }
        }
    }
    map
}

/// Script assignments settle after positional DSO selection in GNU mode.
pub(crate) fn script_demands<'a, 'link>(
    resolution: &'a Resolution<'link>,
    positions: &'a [usize],
    objects: &'a [FileRef<'link>],
) -> impl Iterator<Item = (usize, &'link [u8])> + 'a {
    let forced = resolution
        .original_script_defs
        .keys()
        .any(|id| resolution.globals[id.index()].strong_reference() == Some(StrongReference::Forced))
        .then(|| files(objects, resolution));
    resolution.original_script_defs.keys().filter_map(move |id| {
        let global = &resolution.globals[id.index()];
        let file = match global.strong_reference() {
            Some(StrongReference::File(file)) => file.index(),
            Some(StrongReference::Forced) => *forced.as_ref()?.get(global.name())?,
            _ => return None,
        };
        Some((positions.get(file).copied().unwrap_or(0), global.name()))
    })
}

pub fn archive_demands<'link>(
    dsos: &[bald_dynamic::SharedObject<'link>],
    resolution: &Resolution<'link>,
    order: crate::order::InputOrder<'_>,
    state: &mut bald_layout_dyn_demand::DemandState<'link>,
) {
    for (index, dso) in dsos.iter().enumerate().filter(|(_, dso)| dso.archive_mode.is_some()) {
        for &name in dso.defs.keys() {
            if resolution.lookup(name).is_some_and(|global| crate::forced_archive_root(global, order, index)) {
                state.unresolved.entry(name).or_default().archive = true;
            }
        }
    }
}

/// Original object definitions participate before late script assignments.
pub(crate) fn script_definitions<'a, 'link>(
    resolution: &'a Resolution<'link>,
    positions: &'a [usize],
) -> impl Iterator<Item = (usize, &'link [u8])> + 'a {
    resolution.original_script_defs.iter().filter_map(|(&id, definition)| {
        let bald_resolve_types::Definition::Section(definition) = definition else {
            return None;
        };
        Some((positions.get(definition.file.index()).copied().unwrap_or(0), resolution.globals[id.index()].name()))
    })
}

/// GNU wrapping can redirect an undefined reference onto a DSO's own export.
pub fn self_demand(dso: &bald_dynamic::SharedObject<'_>, mut defined_before: impl FnMut(&[u8]) -> bool) -> bool {
    dso.refs.iter().any(|reference| {
        reference.kind == bald_dynamic::DsoRefKind::Strong
            && dso.definition(reference.name).is_some()
            && !defined_before(reference.name)
    })
}

pub fn script_events<'a, 'link>(
    resolution: &'a Resolution<'link>,
    positions: &'a [usize],
    objects: &'a [FileRef<'link>],
) -> impl Iterator<Item = (usize, bald_layout_dyn_demand::RegularEvent<'link>)> + 'a {
    use bald_layout_dyn_demand::RegularEvent;
    script_definitions(resolution, positions)
        .map(|(at, name)| (at, RegularEvent::Definition(name)))
        .chain(script_demands(resolution, positions, objects).map(|(at, name)| (at, RegularEvent::Demand(name, false))))
        .chain(script_commons(resolution, positions, objects))
}

fn script_commons<'link>(
    resolution: &Resolution<'link>,
    positions: &[usize],
    objects: &[FileRef<'link>],
) -> Vec<(usize, bald_layout_dyn_demand::RegularEvent<'link>)> {
    let common: rustc_hash::FxHashSet<_> = resolution
        .original_script_defs
        .iter()
        .filter_map(|(&id, definition)| {
            matches!(definition, bald_resolve_types::Definition::Common { .. }).then_some(id)
        })
        .collect();
    let mut events = Vec::new();
    if !common.is_empty() {
        for (file, globals) in resolution.file_globals.iter().enumerate() {
            for (local, &id) in globals.iter().enumerate() {
                if common.contains(&id) && objects[file].symbols[objects[file].first_global + local].is_common() {
                    events.push((
                        positions.get(file).copied().unwrap_or(0),
                        bald_layout_dyn_demand::RegularEvent::CommonDefinition(resolution.globals[id.index()].name()),
                    ));
                }
            }
        }
    }
    events
}
