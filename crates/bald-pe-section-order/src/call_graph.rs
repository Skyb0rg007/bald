//! Adapt COFF symbol-index profiles to the same clustering used for ELF.
use super::{
    CoffObject, Context, Contribution, FxHashMap, IMAGE_SYM_CLASS_EXTERNAL, InputSectionRef,
    Placement, Result,
};
use anyhow::ensure;
use bald_call_graph_sort::{Edge, NodeId};
use bald_call_graph_types::NamedCallGraphEdge;
use bald_coff_types::{IMAGE_SCN_MEM_EXECUTE, Symbol};

pub(super) fn order(
    objects: &[CoffObject<'_>],
    placements: &[Vec<Placement>],
    folds: &FxHashMap<InputSectionRef, InputSectionRef>,
    contributions: &mut [Contribution],
    named: &[NamedCallGraphEdge],
) -> Result<()> {
    let profiles: Vec<_> = objects
        .iter()
        .enumerate()
        .flat_map(|(oi, o)| {
            o.sections.iter().enumerate().filter_map(move |(si, s)| {
                (o.section_name_at(si) == b".llvm.call-graph-profile")
                    .then_some((oi, o.section_data(s)))
            })
        })
        .collect();
    if profiles.is_empty() && named.is_empty() {
        return Ok(());
    }
    let mut nodes = FxHashMap::default();
    let mut sizes = Vec::new();
    for &(input, _, _) in contributions.iter() {
        let section = &objects[input.object().index()].sections[input.section().index()];
        if section.characteristics & IMAGE_SCN_MEM_EXECUTE == 0 {
            continue;
        }
        ensure!(
            sizes.len() < u32::MAX as usize,
            "PE call graph has too many nodes"
        );
        nodes.insert(input, NodeId::from_usize_unchecked(sizes.len()));
        sizes.push(u64::from(section.size_of_raw_data));
    }
    let section_node = |oi: usize, symbol: &Symbol| {
        let si = usize::try_from(symbol.section_number)
            .ok()?
            .checked_sub(1)?;
        if placements.get(oi)?.get(si)?.dropped {
            return None;
        }
        let input = InputSectionRef::from_indices_unchecked(oi, si);
        nodes.get(folds.get(&input).unwrap_or(&input)).copied()
    };
    let mut globals = FxHashMap::default();
    for (oi, o) in objects.iter().enumerate() {
        for symbol in &o.symbols {
            if symbol.storage_class == IMAGE_SYM_CLASS_EXTERNAL
                && let Some(node) = section_node(oi, symbol)
            {
                globals.entry(o.symbol_name(symbol)).or_insert(node);
            }
        }
    }
    let target = |oi: usize, index: u32| -> Result<Option<NodeId>> {
        let object = &objects[oi];
        let symbol = object
            .symbols
            .get(index as usize)
            .context("COFF call-graph symbol index is out of range")?;
        ensure!(
            symbol.storage_class != 0,
            "COFF call graph references an auxiliary symbol"
        );
        Ok(if symbol.storage_class == IMAGE_SYM_CLASS_EXTERNAL {
            globals.get(object.symbol_name(symbol)).copied()
        } else {
            section_node(oi, symbol)
        })
    };
    let mut weights: FxHashMap<(NodeId, NodeId), u64> = FxHashMap::default();
    let mut add = |from: Option<NodeId>, to: Option<NodeId>, weight: u64| {
        if let (Some(from), Some(to)) = (from, to) {
            let value = weights.entry((from, to)).or_default();
            *value = value.saturating_add(weight);
        }
    };
    for (oi, data) in profiles {
        ensure!(
            data.len().is_multiple_of(16),
            "{}: malformed COFF call-graph profile",
            objects[oi].name
        );
        for record in data.as_chunks::<16>().0 {
            add(
                target(oi, u32::from_le_bytes(record[..4].try_into().unwrap()))?,
                target(oi, u32::from_le_bytes(record[4..8].try_into().unwrap()))?,
                u64::from_le_bytes(record[8..].try_into().unwrap()),
            );
        }
    }
    for edge in named {
        add(
            globals.get(edge.caller.as_bytes()).copied(),
            globals.get(edge.callee.as_bytes()).copied(),
            edge.weight,
        );
    }
    let mut edges: Vec<_> = weights
        .into_iter()
        .map(|((from, to), weight)| Edge { from, to, weight })
        .collect();
    edges.sort_unstable_by_key(|e| (e.from, e.to));
    let mut ranks = vec![usize::MAX; sizes.len()];
    for (rank, node) in bald_call_graph_sort::sort(&sizes, &edges)
        .into_iter()
        .enumerate()
    {
        ranks[node.index()] = rank;
    }
    // Keep explicit `$` ordering and data contribution order intact. Within a
    // full section name, profile nodes lead and untouched nodes retain order.
    for group in contributions.chunk_by_mut(|a, b| {
        a.1 == b.1
            && objects[a.0.object().index()].section_name_at(a.0.section().index())
                == objects[b.0.object().index()].section_name_at(b.0.section().index())
    }) {
        group
            .sort_by_key(|(input, _, _)| nodes.get(input).map_or(usize::MAX, |n| ranks[n.index()]));
    }
    Ok(())
}
