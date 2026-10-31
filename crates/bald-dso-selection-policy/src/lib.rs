//! Loader-scope policy for exceptional command-line requests and weak bindings.
pub mod forced;
pub mod order;
use bald_dynamic::{DsoRefKind, SharedObject};
use bald_elf_types::STT_NOTYPE;
use bald_input_types::{DsoId, FileRef, GlobalId};
use bald_resolve_types::{Definition, DynamicSource, Global, Resolution};
use rustc_hash::FxHashSet;

/// A command-line root can retain an archive DSO before a later regular
/// definition replaces it; an earlier definition already settled the root.
pub fn forced_archive_root(global: &Global<'_>, order: order::InputOrder<'_>, dso: usize) -> bool {
    if !matches!(
        global.strong_reference(),
        Some(bald_resolve_types::StrongReference::Forced)
    ) {
        return false;
    }
    match global.def {
        Definition::Dynamic { .. } => true,
        Definition::Section(origin) => {
            let definition = order
                .file_positions
                .get(origin.file.index())
                .copied()
                .unwrap_or(origin.file.index());
            let library = order.dso_positions.get(dso).copied().unwrap_or(dso);
            definition > library
        }
        Definition::WeakUndef
        | Definition::DeferredUndef
        | Definition::Common { .. }
        | Definition::LinkerDefined
        | Definition::Absolute { .. }
        | Definition::DiscardedCommon { .. } => false,
    }
}

pub fn selected_metadata(
    dsos: &[SharedObject<'_>],
    global: &Global<'_>,
    retained: &[DsoId],
    lld: bool,
) -> (DynamicSource, u8, u64) {
    if let Definition::Dynamic {
        source,
        sym_type,
        size,
        ..
    } = global.def
    {
        if !lld && source.dso().is_some_and(|id| retained.contains(&id)) {
            return (source, sym_type, size);
        }
        // LLD binds a weak reference once. Dropping that provider demotes the
        // reference; it must not search the remaining scope for a replacement.
        if lld
            && global.strong_reference().is_none()
            && source.dso().is_some_and(|id| !retained.contains(&id))
        {
            return (DynamicSource::UNRESOLVED, global.unresolved_type(), 0);
        }
    }
    if let Some((dso, symbol)) = retained.iter().find_map(|&index| {
        dsos[index.index()]
            .definition(global.name)
            .map(|symbol| (index, *symbol))
    }) {
        return (
            DynamicSource::provider(dso),
            symbol.import_type(),
            symbol.size,
        );
    }
    let sym_type = retained
        .iter()
        .filter(|_| !lld)
        .find_map(|&index| {
            dsos[index.index()].refs.iter().find_map(|reference| {
                (reference.kind != DsoRefKind::Needed && reference.name == global.name)
                    .then_some(reference.sym_type)
                    .filter(|ty| *ty != STT_NOTYPE)
            })
        })
        .unwrap_or_else(|| global.unresolved_type());
    (DynamicSource::UNRESOLVED, sym_type, 0)
}

pub fn force_glob_providers(
    dsos: &[SharedObject<'_>],
    resolution: &Resolution<'_>,
    globs: &[String],
    identities: &[DsoId],
    used: &mut FxHashSet<DsoId>,
) -> anyhow::Result<()> {
    if globs.is_empty() {
        return Ok(());
    }
    let patterns = globs
        .iter()
        .map(|glob| bald_symbol_pattern::Pattern::parse_lld(glob).map_err(anyhow::Error::msg))
        .collect::<anyhow::Result<Vec<_>>>()?;
    let mut bound = FxHashSet::default();
    for (index, dso) in dsos.iter().enumerate() {
        for &name in dso.defs.keys() {
            if patterns.iter().any(|pattern| pattern.matches(name))
                && bound.insert(name)
                && resolution.lookup(name).is_none_or(|id| {
                    matches!(
                        id.def,
                        Definition::Dynamic { .. }
                            | Definition::WeakUndef
                            | Definition::DeferredUndef
                    )
                })
            {
                used.insert(identities[index]);
            }
        }
    }
    Ok(())
}

pub fn check_required(
    dsos: &[SharedObject<'_>],
    resolution: &Resolution<'_>,
    required: &[String],
    used: &FxHashSet<DsoId>,
) -> anyhow::Result<()> {
    for name in required {
        let satisfied = resolution
            .lookup(name.as_bytes())
            .is_some_and(|id| match id.def {
                Definition::Dynamic { .. } => used
                    .iter()
                    .any(|id| dsos[id.index()].defs.contains_key(name.as_bytes())),
                Definition::WeakUndef | Definition::DeferredUndef => false,
                Definition::Section(_)
                | Definition::Common { .. }
                | Definition::LinkerDefined
                | Definition::Absolute { .. }
                | Definition::DiscardedCommon { .. } => true,
            });
        anyhow::ensure!(satisfied, "required symbol `{name}' not defined");
    }
    Ok(())
}

/// Retain each COMMON arrival: a later declaration can replace a regular weak
/// definition after an earlier declaration was displaced by a DSO provider.
pub fn common_positions(
    files: &[FileRef<'_>],
    resolution: &Resolution<'_>,
    positions: &[usize],
    relevant: &FxHashSet<GlobalId>,
) -> Vec<(usize, GlobalId, bool)> {
    let mut events = Vec::new();
    if !relevant.is_empty() {
        for (file, globals) in resolution.file_globals.iter().enumerate() {
            for (local, &global) in globals.iter().enumerate() {
                if relevant.contains(&global)
                    && files[file].symbols[files[file].first_global + local].is_common()
                {
                    events.push((
                        positions.get(file).copied().unwrap_or(0),
                        global,
                        files[file].symbols[files[file].first_global + local].st_other & 3 != 0,
                    ));
                }
            }
        }
    }
    events
}

/// Forced roots alone do not make an as-needed DSO useful. A regular
/// reference remains a use even when a forced root owns its provenance.
#[inline]
pub fn regular_demand(
    global: &Global<'_>,
    files: &[FileRef<'_>],
    resolution: &bald_resolve_types::Resolution<'_>,
) -> bool {
    global.strong_reference() != Some(bald_resolve_types::StrongReference::Forced)
        || files.iter().enumerate().any(|(fi, o)| {
            o.symbols[o.first_global..]
                .iter()
                .enumerate()
                .any(|(si, s)| {
                    s.is_undef()
                        && s.binding() != bald_elf_types::STB_WEAK
                        && resolution.globals[resolution.file_globals[fi][si].index()].name
                            == global.name
                })
        })
}

/// Visibility is merged when an input arrives, not retroactively at a DSO.
/// The usual all-default case needs no additional object-symbol scan.
pub fn local_positions(
    files: &[FileRef<'_>],
    resolution: &Resolution<'_>,
    positions: &[usize],
    relevant: &FxHashSet<GlobalId>,
) -> Vec<(usize, GlobalId)> {
    let local: FxHashSet<_> = relevant
        .iter()
        .copied()
        .filter(|id| resolution.globals[id.index()].visibility() != 0)
        .collect();
    let mut events = Vec::new();
    if !local.is_empty() {
        for (file, globals) in resolution.file_globals.iter().enumerate() {
            for (index, &global) in globals.iter().enumerate() {
                if local.contains(&global)
                    && files[file].symbols[files[file].first_global + index].st_other & 3 != 0
                {
                    events.push((positions.get(file).copied().unwrap_or(0), global));
                }
            }
        }
    }
    events
}

pub fn collect_nonpositional_common<'link>(
    dsos: &[SharedObject<'link>],
    resolution: &Resolution,
    state: &mut bald_layout_dyn_demand::DemandState<'link>,
) {
    for dso in dsos {
        for (name, symbol) in &dso.defs {
            if dso.displaces_common(symbol)
                && resolution
                    .lookup(name)
                    .is_some_and(|global| matches!(global.def, Definition::Common { .. }))
            {
                state.unresolved.entry(name).or_default().common = true;
                state.available_regular_defs.insert(name);
            }
        }
    }
}

/// Undefined TLS definitions must never satisfy a loader hash lookup.
pub fn unhashed_tls(global: &bald_resolve_types::Global<'_>) -> bool {
    global.is_undefined_weak() && global.tls & bald_resolve_types::TLS_REFERENCE != 0
}

/// Check the representable dynamic-symbol count before allocating the tables.
pub fn symbol_count(counts: &[usize]) -> anyhow::Result<()> {
    let count = counts
        .iter()
        .try_fold(1usize, |sum, count| sum.checked_add(*count))
        .ok_or_else(|| anyhow::anyhow!("dynamic-symbol count overflows usize"))?;
    u32::try_from(count).map_err(|_| anyhow::anyhow!("dynamic-symbol count exceeds u32"))?;
    Ok(())
}
