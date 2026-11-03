//! Mach-O's symbol-index profile uses the same C3 clustering as ELF/COFF.
use anyhow::{Context, Result, ensure};
use bald_call_graph_sort::{Edge, NodeId};
use bald_macho_atoms::Folds;
use bald_macho_ids::AtomId;
use bald_macho_input::MachoObject;
use rustc_hash::FxHashMap;

pub fn present(objects: &[MachoObject]) -> bool {
    objects.iter().any(|o| o.sections.iter().any(|s| s.segname == "__LLVM" && s.sectname == "__cg_profile"))
}

pub fn order(
    objects: &[MachoObject],
    folds: &Folds,
    live: Option<&bald_macho_live_state::LiveSections>,
    visit: &mut [AtomId],
) -> Result<()> {
    let mut nodes = FxHashMap::default();
    let mut sizes = Vec::new();
    for &atom in visit.iter() {
        let section = &objects[atom.object().index()].sections[atom.section().index()];
        if section.is_code()
            && !folds.contains_key(&atom)
            && live.is_none_or(|sections| sections.get(atom) == Some(true))
        {
            ensure!(sizes.len() < u32::MAX as usize, "Mach-O call graph has too many nodes");
            nodes.insert(atom, NodeId::from_usize_unchecked(sizes.len()));
            sizes.push(section.size);
        }
    }
    let section_node = |oi, si| {
        let atom = AtomId::from_indices_unchecked(oi, si);
        nodes.get(folds.get(&atom).unwrap_or(&atom)).copied()
    };
    let mut globals = FxHashMap::default();
    for (oi, object) in objects.iter().enumerate() {
        for (index, symbol) in object.symbols.iter().enumerate() {
            if symbol.is_defined_sect()
                && symbol.is_ext()
                && let Some(node) = section_node(oi, object.sym_sect[index].index())
            {
                globals.entry(object.sym_name(symbol)).or_insert(node);
            }
        }
    }
    let mut weights = FxHashMap::<(NodeId, NodeId), u64>::default();
    for (oi, object) in objects.iter().enumerate() {
        let target = |index: u32| -> Result<Option<NodeId>> {
            let index = index as usize;
            let symbol = object.symbols.get(index).context("Mach-O call-graph symbol index out of range")?;
            Ok(if symbol.is_ext() {
                globals.get(object.sym_name(symbol)).copied()
            } else if symbol.is_defined_sect() {
                section_node(oi, object.sym_sect[index].index())
            } else {
                None
            })
        };
        for section in object.sections.iter().filter(|s| s.segname == "__LLVM" && s.sectname == "__cg_profile") {
            let data = object.section_bytes(section);
            ensure!(data.len().is_multiple_of(16), "{}: malformed Mach-O call-graph profile", object.name);
            for record in data.as_chunks::<16>().0 {
                let from = target(u32::from_le_bytes(record[..4].try_into().unwrap()))?;
                let to = target(u32::from_le_bytes(record[4..8].try_into().unwrap()))?;
                if let (Some(from), Some(to)) = (from, to) {
                    let weight = u64::from_le_bytes(record[8..].try_into().unwrap());
                    let value = weights.entry((from, to)).or_default();
                    *value = value.saturating_add(weight);
                }
            }
        }
    }
    let mut edges: Vec<_> = weights.into_iter().map(|((from, to), weight)| Edge { from, to, weight }).collect();
    edges.sort_unstable_by_key(|edge| (edge.from, edge.to));
    let mut ranks = vec![usize::MAX; sizes.len()];
    for (rank, node) in bald_call_graph_sort::sort(&sizes, &edges).into_iter().enumerate() {
        ranks[node.index()] = rank;
    }
    visit.sort_by_key(|atom| nodes.get(atom).map_or(usize::MAX, |node| ranks[node.index()]));
    Ok(())
}
