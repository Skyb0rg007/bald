//! Mach-O's symbol-index profile uses the same C3 clustering as ELF/COFF.
use anyhow::{Context, Result, ensure};
use bald_call_graph_sort::{Edge, NodeId};
use bald_macho_atoms::Folds;
use bald_macho_ids::AtomId;
use bald_macho_input::MachoObject;
use rustc_hash::FxHashMap;

pub fn order(
    objects: &[MachoObject],
    folds: &Folds,
    live: Option<&bald_macho_live_state::LiveSections>,
    visit: &mut [AtomId],
    prefix: usize,
) -> Result<()> {
    let max_cluster_size = objects
        .first()
        .and_then(|object| bald_macho_core::Arch::from_cputype(object.cputype))
        .map_or(4096, bald_macho_core::Arch::page);
    if objects.len() == 1
        && folds.is_empty()
        && live.is_none()
        && bald_macho_profile_chain::order(&objects[0], visit, prefix, max_cluster_size).is_some()
    {
        return Ok(());
    }
    let mut nodes: Vec<Vec<_>> = objects.iter().map(|object| vec![None; object.sections.len()]).collect();
    ensure!(visit.len() < u32::MAX as usize, "Mach-O call graph has too many nodes");
    let mut eligible: Vec<Vec<_>> = objects.iter().map(|object| vec![false; object.sections.len()]).collect();
    let mut sizes = Vec::with_capacity(visit.len());
    let mut atoms = Vec::with_capacity(visit.len());
    for (index, &atom) in visit.iter().enumerate() {
        let section = &objects[atom.object().index()].sections[atom.section().index()];
        if index >= prefix
            && section.is_code()
            && !folds.contains_key(&atom)
            && live.is_none_or(|sections| sections.get(atom) == Some(true))
        {
            eligible[atom.object().index()][atom.section().index()] = true;
        }
    }
    let section_atom = |oi, si| {
        let atom = AtomId::from_indices_unchecked(oi, si);
        let atom = folds.get(&atom).unwrap_or(&atom);
        eligible[atom.object().index()][atom.section().index()].then_some(*atom)
    };
    let globals = std::cell::OnceCell::new();
    let global_node = |name: &[u8]| {
        globals
            .get_or_init(|| {
                let mut globals = FxHashMap::default();
                for (oi, object) in objects.iter().enumerate() {
                    for (index, symbol) in object.symbols.iter().enumerate() {
                        if symbol.is_defined_sect()
                            && symbol.is_ext()
                            && let Some(atom) = section_atom(oi, object.sym_sect[index].index())
                        {
                            globals.entry(object.sym_name(symbol)).or_insert(atom);
                        }
                    }
                }
                globals
            })
            .get(name)
            .copied()
    };
    let mut edges = Vec::with_capacity(visit.len());
    for (oi, object) in objects.iter().enumerate() {
        let target = |index: u32| -> Result<Option<AtomId>> {
            let index = index as usize;
            let symbol = object.symbols.get(index).context("Mach-O call-graph symbol index out of range")?;
            Ok(if symbol.is_ext() && (!symbol.is_defined_sect() || symbol.is_weak_def()) {
                global_node(object.sym_name(symbol))
            } else if symbol.is_defined_sect() {
                section_atom(oi, object.sym_sect[index].index())
            } else {
                None
            })
        };
        for section in object.sections.iter().filter(|s| {
            s.in_segment(bald_macho_types::Segment::Llvm) && s.is_section(bald_macho_types::SectionKind::CgProfile)
        }) {
            let data = object.section_bytes(section);
            ensure!(data.len().is_multiple_of(16), "{}: malformed Mach-O call-graph profile", object.name);
            ensure!(sizes.len() + data.len() / 8 <= u32::MAX as usize, "Mach-O call graph has too many nodes");
            for record in data.as_chunks::<16>().0 {
                let from = target(u32::from_le_bytes(record[..4].try_into().unwrap()))?;
                let to = target(u32::from_le_bytes(record[4..8].try_into().unwrap()))?;
                if let (Some(from), Some(to)) = (from, to) {
                    let mut node = |atom: AtomId| {
                        *nodes[atom.object().index()][atom.section().index()].get_or_insert_with(|| {
                            let id = NodeId::new(sizes.len() as u32);
                            sizes.push(objects[atom.object().index()].sections[atom.section().index()].size);
                            atoms.push(atom);
                            id
                        })
                    };
                    edges.push(Edge::new(node(from), node(to), u64::from_le_bytes(record[8..].try_into().unwrap())));
                }
            }
        }
    }
    let order = bald_call_graph_chain::order_with_size(&sizes, &edges, max_cluster_size).unwrap_or_else(|| {
        // Profile encounter order determines C3's node and predecessor ties.
        let mut slots = FxHashMap::default();
        let mut combined: Vec<Edge> = Vec::with_capacity(edges.len());
        for edge in edges {
            let at = *slots.entry((edge.from, edge.to)).or_insert_with(|| {
                let mut combined_edge = edge;
                combined_edge.weight = 0;
                combined.push(combined_edge);
                combined.len() - 1
            });
            combined[at].weight = combined[at].weight.saturating_add(edge.weight);
        }
        bald_call_graph_sort::c3::sort_with_max_cluster_size(&sizes, &combined, max_cluster_size)
    });
    let mut ranked = vec![false; if order.len() == visit.len() - prefix { 0 } else { sizes.len() }];
    let fallback = if ranked.is_empty() {
        Vec::new()
    } else {
        for node in &order {
            ranked[node.index()] = true;
        }
        visit[prefix..]
            .iter()
            .copied()
            .filter(|atom| {
                nodes[atom.object().index()][atom.section().index()].is_none_or(|node| !ranked[node.index()])
            })
            .collect()
    };
    let mut at = prefix;
    for node in order {
        visit[at] = atoms[node.index()];
        at += 1;
    }
    for atom in fallback {
        visit[at] = atom;
        at += 1;
    }
    Ok(())
}
