//! Reconcile GNU DSO-only default demand after conditional libraries settle.
use bald_dynamic::SharedObject;
use bald_input_types::{DsoId, GlobalId};
use bald_resolve_types::{ProvideActivation, Resolution, StrongReference};
use bald_script_sections::Sections;
use rustc_hash::{FxHashMap, FxHashSet};

#[derive(Clone, Copy)]
pub struct Decision {
    pub global: GlobalId,
    pub active: bool,
    pub conditional: bool,
}

pub fn inactive(resolution: &Resolution<'_>) -> Option<Box<FxHashSet<GlobalId>>> {
    let ProvideActivation::Overrides(overrides) = &resolution.active_script_provides else {
        return None;
    };
    let names: FxHashSet<_> = overrides
        .iter()
        .filter(|(_, active)| !**active)
        .filter_map(|(name, _)| {
            resolution
                .lookup_idx(name)
                .filter(|id| matches!(resolution.globals[id.index()].def, bald_resolve_types::Definition::WeakUndef))
        })
        .collect();
    (!names.is_empty()).then(|| Box::new(names))
}

pub fn retained(
    resolution: &Resolution<'_>,
    script: Option<&Sections>,
    dsos: &[SharedObject<'_>],
    retained: &[DsoId],
    dependencies: &[SharedObject<'_>],
    facts: Option<&[bald_script_early::Defined]>,
) -> Vec<Decision> {
    let ProvideActivation::Overrides(overrides) = &resolution.active_script_provides else {
        return Vec::new();
    };
    let Some(script) = script.filter(|script| !script.lld) else {
        return Vec::new();
    };
    let reads = bald_script_gc_roots::script_reads(script);
    let plain: FxHashSet<_> = script.symbol_assignments().filter(|a| !a.provide).map(|a| a.name.as_bytes()).collect();
    let mut edges: FxHashMap<_, Vec<_>> = FxHashMap::default();
    for (name, operands) in reads.provides {
        edges.entry(name).or_default().extend(operands);
    }
    let mut work = reads.always;
    work.extend(facts.into_iter().flatten().filter_map(|fact| {
        (fact.kind == bald_script_early::FactKind::Reference && fact.boundary != usize::MAX)
            .then_some(fact.name.as_slice())
    }));
    work.extend(edges.keys().copied().filter(|name| {
        resolution
            .lookup(name)
            .is_some_and(|global| matches!(global.strong_ref, Some(StrongReference::File(_) | StrongReference::Forced)))
    }));
    for dso in retained.iter().map(|id| &dsos[id.index()]).chain(dependencies) {
        work.extend(edges.keys().copied().filter(|name| dso.defs.contains_key(*name)));
        work.extend(dso.refs.iter().filter_map(|reference| {
            (reference.kind != bald_dynamic::DsoRefKind::Needed
                && !reference.versioned
                && edges.contains_key(reference.name))
            .then_some(reference.name)
        }));
    }
    let mut demanded = FxHashSet::default();
    while let Some(name) = work.pop() {
        if demanded.insert(name)
            && let Some(operands) = edges.get(name)
        {
            work.extend(operands);
        }
    }
    overrides
        .keys()
        .filter_map(|name| {
            resolution.lookup_idx(name).map(|global| Decision {
                global,
                active: demanded.contains(name)
                    && !matches!(
                        resolution.original_script_defs.get(&global),
                        Some(
                            bald_resolve_types::Definition::Section(_)
                                | bald_resolve_types::Definition::Common { .. }
                                | bald_resolve_types::Definition::Absolute { .. }
                        )
                    ),
                conditional: !plain.contains(name),
            })
        })
        .collect()
}
