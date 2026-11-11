//! A deliberately one-sided proof: every unknown source remains live.
use bald_gc_edges::{GcEdgeTarget, GcFileEdges};
use bald_input_cache_state::CacheRecorder;
use bald_input_storage::LinkStorage;
use bald_input_types::ObjectFile;
use bald_resolve_extract_types::Roots;
use rustc_hash::FxHashMap;

fn candidates(object: &ObjectFile<'_>, foreign: impl Fn(&[u8]) -> bool) -> Vec<bool> {
    let mut private = vec![false; object.sections.len()];
    for (index, symbol) in object.symbols.iter().enumerate() {
        if symbol.sym_type() == bald_elf_types::STT_FUNC
            && let Some(section) = object.sym_real_section(index)
        {
            let section = section.index();
            let header = &object.sections[section];
            private[section] |= header.sh_flags & (bald_elf_types::SHF_EXECINSTR | bald_elf_types::SHF_ALLOC)
                == (bald_elf_types::SHF_EXECINSTR | bald_elf_types::SHF_ALLOC)
                && object.section_name(header).starts_with(b".text.");
        }
    }
    for (index, symbol) in object.symbols.iter().enumerate().skip(object.first_global) {
        if let Some(section) = object.sym_real_section(index)
            && (symbol.sym_type() == bald_elf_types::STT_GNU_IFUNC || foreign(object.sym_name(symbol)))
        {
            private[section.index()] = false;
        }
    }
    for group in object.comdat_groups {
        for section in group.members {
            private[section.index()] = false;
        }
    }
    private
}

pub(super) fn dead_references<'link>(
    storage: &'link LinkStorage,
    cache: CacheRecorder<'link>,
    object: &'link ObjectFile<'link>,
    input: usize,
    external: &FxHashMap<&[u8], usize>,
    roots: &Roots<'_>,
) -> Option<(&'link ObjectFile<'link>, Vec<bool>)> {
    if object.versioned_globals
        || object.symbols.len() < object.first_global
        || object.sections.iter().any(|section| {
            section.sh_flags & bald_elf_types::SHF_LINK_ORDER != 0 || object.section_name(section) == b".sframe"
        })
    {
        return None;
    }
    let foreign = |name: &[u8]| {
        external.get(super::plain(name)).is_some_and(|&source| source != input)
            || roots.undefined.iter().chain(roots.forced).any(|root| super::plain(root.as_bytes()) == name)
            || name == b"_init"
            || name == b"_fini"
    };
    let private = candidates(object, foreign);
    if !private.iter().any(|&yes| yes) {
        return None;
    }
    let pre = bald_gc_pre::precompute(storage, cache, &[object]).ok()?;
    let graph = pre.per_file[0];
    let mut live: Vec<_> = private.iter().map(|&candidate| !candidate).collect();
    for section in &pre.pinned {
        live[section.section().index()] = true;
    }
    for &(_, symbol) in &pre.personalities {
        if let Some(section) = object.sym_real_section(symbol.index()) {
            live[section.index()] = true;
        }
    }
    let symbols: Vec<_> = pre.referenced[0]
        .iter()
        .enumerate()
        .flat_map(|(word, &bits)| (0..64).filter(move |bit| bits & (1 << bit) != 0).map(move |bit| word * 64 + bit))
        .collect();
    let targets: Vec<_> = symbols.iter().map(|&symbol| object.sym_real_section(symbol).map(|s| s.index())).collect();
    mark(graph, &targets, &mut live);
    let (seen, mut used) = references(graph, &symbols, &live, object.symbols.len());
    // Any conditional exception dependency remains a possible live use.
    for fdes in &pre.fdes {
        for &(_, dependencies) in fdes {
            for symbol in dependencies {
                used[symbol.index()] = true;
            }
        }
    }
    for &(_, symbol) in &pre.personalities {
        used[symbol.index()] = true;
    }
    let dead: Vec<_> = object
        .symbols
        .iter()
        .enumerate()
        .skip(object.first_global)
        .map(|(index, symbol)| {
            symbol.is_undef() && symbol.binding() != bald_elf_types::STB_WEAK && seen[index] && !used[index]
        })
        .collect();
    dead.iter().any(|&yes| yes).then_some((object, dead))
}

fn mark(graph: GcFileEdges<'_>, targets: &[Option<usize>], live: &mut [bool]) {
    let offsets = graph.offsets();
    let mut todo: Vec<_> = live.iter().enumerate().filter_map(|(section, &yes)| yes.then_some(section)).collect();
    while let Some(section) = todo.pop() {
        for edge in &graph.edges()[offsets[section] as usize..offsets[section + 1] as usize] {
            let target = match edge.target() {
                GcEdgeTarget::Local(section) => Some(section.index()),
                GcEdgeTarget::Global(dense) => targets.get(dense).copied().flatten(),
            };
            if let Some(target) = target
                && !live[target]
            {
                live[target] = true;
                todo.push(target);
            }
        }
    }
}

fn references(graph: GcFileEdges<'_>, symbols: &[usize], live: &[bool], count: usize) -> (Vec<bool>, Vec<bool>) {
    let mut seen = vec![false; count];
    let mut used = vec![false; count];
    for (section, bounds) in graph.offsets().windows(2).enumerate() {
        for edge in &graph.edges()[bounds[0] as usize..bounds[1] as usize] {
            if let GcEdgeTarget::Global(dense) = edge.target()
                && let Some(&symbol) = symbols.get(dense)
            {
                seen[symbol] = true;
                used[symbol] |= live[section];
            }
        }
    }
    (seen, used)
}

#[cfg(test)]
mod tests {
    use super::{mark, references};
    use bald_gc_edges::{GcEdge, GcFileEdges};
    use bald_input_types::SectionId;

    #[test]
    fn an_unreachable_function_does_not_supply_a_fallback_reference() {
        let edges = [GcEdge::global_dense(0)];
        let graph = GcFileEdges::validated(&edges, &[0, 0, 1, 1], 3).unwrap();
        let mut live = [true, false, true];
        mark(graph, &[None], &mut live);
        let (seen, used) = references(graph, &[2], &live, 3);
        assert!(seen[2]);
        assert!(!used[2]);
    }

    #[test]
    fn an_own_section_edge_or_retained_function_preserves_its_reference() {
        let edges = [GcEdge::local(SectionId::from_u32(1)), GcEdge::global_dense(0)];
        let graph = GcFileEdges::validated(&edges, &[0, 1, 2, 2], 3).unwrap();
        let mut live = [true, false, true];
        mark(graph, &[None], &mut live);
        assert!(references(graph, &[2], &live, 3).1[2]);
        let edges = [GcEdge::global_dense(0)];
        let graph = GcFileEdges::validated(&edges, &[0, 0, 1, 1], 3).unwrap();
        let mut live = [true, true, true];
        mark(graph, &[None], &mut live);
        assert!(references(graph, &[2], &live, 3).1[2]);
    }
}
