//! First-read facts distinguish plugin references from native ELF references.

#[derive(Clone, Copy)]
pub enum Kind {
    Reference,
    PluginReference,
    WeakReference,
    PluginWeakReference,
    WeakDefinition,
    StrongDefinition,
    PluginDefinition,
    Common,
}
const _: [(); 16] = [(); std::mem::size_of::<(usize, Kind)>()];

/// Summaries distinguish native weak referrers from plugin-only weak hints.
#[inline(always)]
pub fn summary_kind<const PLUGIN: bool>(
    symbol: &bald_input_types::LazySym<'_>,
    flags: u32,
    mixed: bool,
    weak: bool,
) -> Option<Kind> {
    use bald_input_types::{GsymMeta, LazySym};
    Some(match symbol {
        LazySym::StrongUndef(_) | LazySym::WeakUndef(_) if flags & GsymMeta::LOCAL_REFERENCE != 0 => {
            Kind::StrongDefinition
        }
        LazySym::StrongUndef(_) if PLUGIN && (!mixed || flags & GsymMeta::PLUGIN_IR_SOURCE != 0) => {
            Kind::PluginReference
        }
        LazySym::StrongUndef(_) => Kind::Reference,
        LazySym::WeakUndef(_) if weak && (!PLUGIN || mixed && flags & GsymMeta::PLUGIN_IR_SOURCE == 0) => {
            Kind::WeakReference
        }
        LazySym::WeakUndef(_) => return None,
        LazySym::Common(_) if flags & GsymMeta::LOCAL_REFERENCE != 0 => Kind::StrongDefinition,
        LazySym::Common(_) => Kind::Common,
        LazySym::Def(_) => Kind::WeakDefinition,
        LazySym::StrongDef(_) if PLUGIN && (!mixed || flags & GsymMeta::PLUGIN_IR_SOURCE != 0) => {
            Kind::PluginDefinition
        }
        LazySym::StrongDef(_) => Kind::StrongDefinition,
    })
}

pub fn plugin_references(hits: &mut [(usize, Kind)]) {
    for (_, kind) in hits {
        match kind {
            Kind::Reference => *kind = Kind::PluginReference,
            Kind::WeakReference => *kind = Kind::PluginWeakReference,
            Kind::PluginReference
            | Kind::PluginWeakReference
            | Kind::WeakDefinition
            | Kind::StrongDefinition
            | Kind::PluginDefinition
            | Kind::Common => {}
        }
    }
}

/// A grouped DSO is reconsidered after every input sharing its scan rank.
pub fn group_limit<'link, T: crate::ExtractionInput<'link>>(files: &[T], library: usize) -> usize {
    if !matches!(files[library].extraction_view(), crate::ExtractionView::Dso(dso) if dso.grouped) {
        return library;
    }
    let rank = files[library].rank();
    let mut end = library + 1;
    while end < files.len() && files[end].rank() == rank {
        end += 1;
    }
    end
}

/// Whether extending a conditional DSO read to its group end can add facts.
/// Definitions-only DSOs and inactive archive members add no demand candidates.
pub fn distinct_group_reads<'link, T: crate::ExtractionInput<'link>>(files: &[T], live: &[bool]) -> bool {
    let mut group = None;
    for (index, file) in files.iter().enumerate() {
        let rank = file.rank();
        if group != Some(rank) {
            group = None;
        }
        match file.extraction_view() {
            crate::ExtractionView::Dso(dso) => {
                if group.is_some()
                    && dso.refs.iter().any(|reference| reference.kind == bald_dynamic::DsoRefKind::Strong)
                {
                    return true;
                }
                if dso.as_needed && dso.grouped {
                    group = Some(rank);
                }
            }
            crate::ExtractionView::Object(_) | crate::ExtractionView::Summary { .. } => {
                if group.is_some() && live[index] {
                    return true;
                }
            }
        }
    }
    false
}

/// Include earlier conditional referrers of script-relevant libraries in the
/// fused name catalog. Only DSO metadata is inspected; native input facts are
/// still collected by the existing seed walk.
pub fn script_predecessors<'a, 'link>(
    mut candidates: Vec<(usize, &'a bald_dynamic::SharedObject<'link>, bool)>,
) -> (Vec<usize>, Vec<&'a bald_dynamic::SharedObject<'link>>) {
    if candidates.iter().any(|candidate| !candidate.2) {
        let mut definitions = rustc_hash::FxHashSet::default();
        for (_, dso, selected) in candidates.iter_mut().rev() {
            if !*selected {
                *selected = dso.refs.iter().any(|reference| {
                    reference.kind == bald_dynamic::DsoRefKind::Strong && definitions.contains(reference.name)
                }) || dso.defs.keys().any(|name| definitions.contains(name));
            }
            if *selected {
                definitions.extend(dso.defs.keys().copied());
            }
        }
    }
    let mut libraries = Vec::new();
    let mut dsos = Vec::new();
    for (library, dso, selected) in candidates {
        if selected {
            libraries.push(library);
            dsos.push(dso);
        }
    }
    (libraries, dsos)
}

/// Symbol names whose conditional script defaults can query a shared library.
pub fn script_names(values: &[crate::expressions::Provide]) -> rustc_hash::FxHashSet<&[u8]> {
    let mut names = rustc_hash::FxHashSet::default();
    for value in values {
        if value.unconditional {
            continue;
        }
        names.insert(value.name.as_bytes());
        for read in &value.reads {
            names.insert(read.name.as_bytes());
        }
    }
    names
}

/// Existing regular definitions visible at a GNU group boundary.
pub fn regular_definitions<'link, T: crate::ExtractionInput<'link>>(
    files: &[T],
    live: &[bool],
    boundary: usize,
) -> rustc_hash::FxHashSet<&'link [u8]> {
    let mut definitions = rustc_hash::FxHashSet::default();
    for (file, &live) in files[..boundary].iter().zip(live) {
        if !live {
            continue;
        }
        match file.extraction_view() {
            crate::ExtractionView::Object(object) => {
                for symbol in &object.symbols[object.first_global..] {
                    if !symbol.is_undef() && !symbol.is_common() {
                        definitions.insert(object.sym_name(symbol));
                    }
                }
            }
            crate::ExtractionView::Summary { syms, .. } => {
                for symbol in syms {
                    if let bald_input_types::LazySym::Def(name) | bald_input_types::LazySym::StrongDef(name) = symbol {
                        definitions.insert(*name);
                    }
                }
            }
            crate::ExtractionView::Dso(_) => {}
        }
    }
    definitions
}

/// Each strongly referenced name's id, and each id's shared referrers in
/// input order. Owned names let one index serve every --as-needed query.
pub type StrongReferrers = (rustc_hash::FxHashMap<Box<[u8]>, u32>, Vec<Vec<usize>>);

/// Index each strong shared referrer once in its original input order.
#[inline(always)]
pub fn strong_referrers<'link, T: crate::ExtractionInput<'link>>(files: &[T], shared: &[usize]) -> StrongReferrers {
    let (mut ids, mut lists) = StrongReferrers::default();
    for &file in shared {
        let crate::ExtractionView::Dso(dso) = files[file].unfiltered_view() else { continue };
        for reference in dso.refs.iter().filter(|reference| reference.kind == bald_dynamic::DsoRefKind::Strong) {
            let id = match ids.get(reference.name) {
                Some(&id) => id,
                None => {
                    lists.push(Vec::new());
                    *ids.entry(reference.name.into()).or_insert(lists.len() as u32 - 1)
                }
            };
            let libraries = &mut lists[id as usize];
            if libraries.last() != Some(&file) {
                libraries.push(file);
            }
        }
    }
    (ids, lists)
}

/// Collect DSO positions and possible plugin provenance in one metadata walk.
#[inline(always)]
pub fn shared_inputs<'link, T: crate::ExtractionInput<'link>>(files: &[T], mut ir: bool) -> (Vec<usize>, bool) {
    let mut shared = Vec::new();
    for (index, file) in files.iter().enumerate() {
        if !ir {
            ir = file.is_plugin_input();
        }
        if matches!(file.extraction_view(), crate::ExtractionView::Dso(_)) {
            shared.push(index);
        }
    }
    (shared, ir)
}

/// A provider retained before the plugin rescan already settled this DSO reference.
/// Dropped providers must not answer: querying them would move the first binding.
pub fn settled_shared<'link, T: crate::ExtractionInput<'link>>(
    files: &[T],
    shared: &[usize],
    kept: &[usize],
    name: &[u8],
) -> bool {
    kept.iter().any(|&index| {
        matches!(files[index].extraction_view(), crate::ExtractionView::Dso(dso) if dso.definition(name).is_some())
    }) || shared.iter().any(|&index| {
        matches!(files[index].extraction_view(), crate::ExtractionView::Dso(dso)
            if !dso.as_needed && dso.definition(name).is_some())
    })
}

/// Shared providers preceding this input's exact chronological group visit.
pub fn preceding_shared<'a, 'b, 'link: 'a, T: crate::ExtractionInput<'link>>(
    files: &'a [T],
    shared: &'b [usize],
    library: usize,
) -> impl Iterator<Item = (usize, &'a bald_dynamic::SharedObject<'link>)> + 'b
where
    'a: 'b,
{
    let pass = files[library].group_event_pass();
    let rank = files[library].rank();
    let end = if pass == 0 { shared.partition_point(|&index| index < library) } else { shared.len() };
    shared[..end]
        .iter()
        .filter(move |&&index| {
            index < library || pass != 0 && files[index].rank() == rank && files[index].group_event_pass() < pass
        })
        .filter_map(move |&index| match files[index].extraction_view() {
            crate::ExtractionView::Dso(dso) => Some((index, dso)),
            crate::ExtractionView::Object(_) | crate::ExtractionView::Summary { .. } => None,
        })
}
