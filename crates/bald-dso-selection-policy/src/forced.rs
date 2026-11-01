use bald_input_types::FileRef;
use bald_resolve_types::{Resolution, StrongReference};
pub fn files<'a>(
    files: &[FileRef<'a>],
    resolution: &Resolution<'a>,
) -> rustc_hash::FxHashMap<&'a [u8], usize> {
    let mut map = rustc_hash::FxHashMap::default();
    for (index, o) in files.iter().enumerate() {
        for (si, s) in o.symbols[o.first_global..].iter().enumerate() {
            if s.is_undef() && s.binding() != bald_elf_types::STB_WEAK {
                let name = resolution.globals[resolution.file_globals[index][si].index()].name;
                if resolution
                    .lookup(name)
                    .is_some_and(|g| g.strong_reference() == Some(StrongReference::Forced))
                {
                    map.entry(name).or_insert(index);
                }
            }
        }
    }
    map
}

/// Script assignments settle after positional DSO selection in GNU mode.
pub fn script_demands<'a, 'link>(
    resolution: &'a Resolution<'link>,
    positions: &'a [usize],
) -> impl Iterator<Item = (usize, &'link [u8])> + 'a {
    resolution
        .original_script_defs
        .keys()
        .filter_map(move |id| {
            let global = &resolution.globals[id.index()];
            let Some(StrongReference::File(file)) = global.strong_reference() else {
                return None;
            };
            Some((
                positions.get(file.index()).copied().unwrap_or(0),
                global.name,
            ))
        })
}

pub fn archive_demands<'link>(
    dsos: &[bald_dynamic::SharedObject<'link>],
    resolution: &Resolution<'link>,
    order: crate::order::InputOrder<'_>,
    state: &mut bald_layout_dyn_demand::DemandState<'link>,
) {
    for (index, dso) in dsos
        .iter()
        .enumerate()
        .filter(|(_, dso)| dso.archive_mode.is_some())
    {
        for &name in dso.defs.keys() {
            if resolution
                .lookup(name)
                .is_some_and(|global| crate::forced_archive_root(global, order, index))
            {
                state.unresolved.entry(name).or_default().archive = true;
            }
        }
    }
}

/// Original object definitions participate before late script assignments.
pub fn script_definitions<'a, 'link>(
    resolution: &'a Resolution<'link>,
    positions: &'a [usize],
) -> impl Iterator<Item = (usize, &'link [u8])> + 'a {
    resolution
        .original_script_defs
        .iter()
        .filter_map(|(&id, definition)| {
            let bald_resolve_types::Definition::Section(definition) = definition else {
                return None;
            };
            Some((
                positions.get(definition.file.index()).copied().unwrap_or(0),
                resolution.globals[id.index()].name,
            ))
        })
}

/// GNU wrapping can redirect an undefined reference onto a DSO's own export.
pub fn self_demand(dso: &bald_dynamic::SharedObject<'_>) -> bool {
    dso.refs.iter().any(|reference| {
        reference.kind == bald_dynamic::DsoRefKind::Strong
            && dso.definition(reference.name).is_some()
    })
}

pub fn script_events<'a, 'link>(
    resolution: &'a Resolution<'link>,
    positions: &'a [usize],
) -> impl Iterator<Item = (usize, bald_layout_dyn_demand::RegularEvent<'link>)> + 'a {
    use bald_layout_dyn_demand::RegularEvent;
    script_definitions(resolution, positions)
        .map(|(at, name)| (at, RegularEvent::Definition(name)))
        .chain(
            script_demands(resolution, positions)
                .map(|(at, name)| (at, RegularEvent::Demand(name, false))),
        )
}
