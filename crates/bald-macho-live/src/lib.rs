//! Dead-strip reachability for Mach-O atoms.

mod graph;
mod roots;
mod unwind;

use bald_macho_ids::AtomId;
use bald_macho_input::MachoObject;
use bald_ragged_table::RaggedTable;

pub struct LiveSections {
    sections: RaggedTable<bool>,
}

impl LiveSections {
    #[inline]
    pub fn get(&self, atom: AtomId) -> Option<bool> {
        self.sections
            .get(atom.object().index())
            .and_then(|sections| sections.get(atom.section().index()))
            .copied()
    }

    #[inline]
    fn mark(&mut self, atom: AtomId) -> bool {
        let live = &mut self.sections[atom.object().index()][atom.section().index()];
        let newly_live = !*live;
        *live = true;
        newly_live
    }
}

pub fn compute(
    objects: &[MachoObject],
    root_candidates: &[&[u8]],
    keep_all_globals: bool,
) -> LiveSections {
    let mut definitions = graph::definitions(objects);
    let roots = roots::collect(objects, root_candidates, keep_all_globals, &definitions);
    let mut edges = graph::unwind_edges(objects);
    reachable(objects, &mut definitions, &mut edges, roots)
}

fn reachable(
    objects: &[MachoObject],
    definitions: &mut graph::Definitions<'_>,
    edges: &mut RaggedTable<Vec<AtomId>>,
    roots: Vec<AtomId>,
) -> LiveSections {
    let mut live = LiveSections {
        sections: RaggedTable::from_fn(edges.iter().map(|sections| sections.len()), |_, _| false),
    };
    let mut work = Vec::new();
    for root in roots {
        mark(&mut live, &mut work, root);
    }
    while let Some(atom) = work.pop() {
        let dependencies = &mut edges[atom.object().index()][atom.section().index()];
        graph::add_dependencies(objects, atom, definitions, dependencies);
        for dependency in dependencies.drain(..) {
            mark(&mut live, &mut work, dependency);
        }
    }
    live
}

fn mark(live: &mut LiveSections, work: &mut Vec<AtomId>, atom: AtomId) {
    if live.mark(atom) {
        work.push(atom);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bald_macho::{
        CPU_TYPE_ARM64, MH_MAGIC_64, MH_OBJECT, N_EXT, N_SECT, Nlist64, RelocationInfo,
    };
    use bald_macho_ids::InputSectionId;
    use bald_macho_input::{MachoSection, parse_bytes};

    #[test]
    fn reached_names_expand_once_without_consuming_unreached_names() {
        let mut data = [0u8; 64];
        data[..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
        data[4..8].copy_from_slice(&CPU_TYPE_ARM64.to_le_bytes());
        data[12..16].copy_from_slice(&MH_OBJECT.to_le_bytes());
        let strings = b"\0shared\0unused\0entry\0";
        data[32..32 + strings.len()].copy_from_slice(strings);
        let mut object = parse_bytes("shared-definitions.o".into(), &data).unwrap();
        object.strtab_off = 32;
        object.strtab_len = strings.len();
        object.sections = (0..6)
            .map(|_| MachoSection {
                segname: "__TEXT".into(),
                sectname: "__text".into(),
                addr: 0,
                size: 4,
                offset: 0,
                align_pow2: 2,
                flags: 0,
                relocs: vec![],
                rewritten: None,
            })
            .collect();
        object.symbols = [(1, 0), (1, 3), (1, 4), (15, 2), (8, 6)]
            .into_iter()
            .map(|(n_strx, n_sect)| Nlist64 {
                n_strx,
                n_type: N_EXT | if n_sect == 0 { 0 } else { N_SECT },
                n_sect,
                n_desc: 0,
                n_value: 0,
            })
            .collect();
        object.sym_sect = [0, 2, 3, 1, 5]
            .map(InputSectionId::from_usize_unchecked)
            .to_vec();
        let named = |symbol: u32| RelocationInfo {
            r_address: 0,
            r_info: (1 << 27) | symbol,
        };
        let local = |ordinal| RelocationInfo {
            r_address: 0,
            r_info: ordinal,
        };
        // The first section is dead. Its references must neither keep their
        // targets alive nor consume the shared name before a live reference.
        object.sections[0].relocs = vec![named(0), named(4)];
        object.sections[1].relocs = vec![named(0), named(0), local(5)];
        object.sections[3].relocs = vec![local(2)]; // cycle back to the entry
        object.sections[4].relocs = vec![named(0)]; // same name, another source
        let objects = [object];
        for root in [b"entry".as_slice(), b"shared".as_slice()] {
            let mut definitions = graph::definitions(&objects);
            let roots = roots::collect(&objects, &[root], false, &definitions);
            let mut edges = graph::unwind_edges(&objects);
            let live = reachable(&objects, &mut definitions, &mut edges, roots);
            for (section, expected) in [false, true, true, true, true, false]
                .into_iter()
                .enumerate()
            {
                assert_eq!(
                    live.get(AtomId::from_indices_unchecked(0, section)),
                    Some(expected)
                );
            }
            assert!(definitions[b"shared".as_slice()].is_empty());
            assert_eq!(definitions[b"unused".as_slice()].len(), 1);
        }
        let live = compute(&objects, &[], false);
        assert!(live.sections[0].iter().all(|&value| !value));
    }
}
