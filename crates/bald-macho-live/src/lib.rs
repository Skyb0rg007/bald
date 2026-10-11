//! Dead-strip reachability for Mach-O atoms.

mod graph;
mod roots;
mod unwind;

use bald_macho_ids::AtomId;
use bald_macho_input::MachoObject;
use bald_macho_names::{NameTable, ObjectNames};
use bald_ragged_table::RaggedTable;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

pub struct LiveSections {
    sections: RaggedTable<bool>,
    /// By name index: whether a live atom or a root names it. `None` when
    /// every global is kept.
    names: Option<Vec<bool>>,
    /// For `-why_live`: each live atom's first referrer; roots have none.
    parents: Option<RaggedTable<Option<AtomId>>>,
}

impl LiveSections {
    /// Per object, per atom; every name counts as referenced.
    pub fn from_rows(rows: &[Vec<bool>]) -> Self {
        Self {
            sections: RaggedTable::from_fn(rows.iter().map(Vec::len), |object, section| {
                rows[object][section]
            }),
            names: None,
            parents: None,
        }
    }

    /// The atom that first reached `atom`, when parents were recorded.
    pub fn parent(&self, atom: AtomId) -> Option<AtomId> {
        let parents = self.parents.as_ref()?;
        *parents
            .get(atom.object().index())?
            .get(atom.section().index())?
    }

    /// Whether anything live refers to this name. A common (tentative)
    /// definition no live code names is stripped, as ld64 strips it.
    #[inline]
    pub fn name_is_referenced(&self, name: usize) -> bool {
        self.names
            .as_ref()
            .is_none_or(|names| names.get(name).copied().unwrap_or(true))
    }

    #[inline]
    pub fn get(&self, atom: AtomId) -> Option<bool> {
        self.sections
            .get(atom.object().index())
            .and_then(|sections| sections.get(atom.section().index()))
            .copied()
    }
}

pub fn compute(
    objects: &[MachoObject],
    root_candidates: &[&[u8]],
    keep_all_globals: bool,
) -> LiveSections {
    let (names, object_names) = index_names(objects);
    compute_with_names(
        objects,
        root_candidates,
        keep_all_globals,
        &names,
        &object_names,
    )
}

/// Use the link's existing name index. Atom splitting may change section
/// identities, but the index must still describe these objects' symbol lists.
fn compute_with_names(
    objects: &[MachoObject],
    root_candidates: &[&[u8]],
    keep_all_globals: bool,
    names: &NameTable,
    object_names: &ObjectNames,
) -> LiveSections {
    compute_with_edges(
        objects,
        root_candidates,
        keep_all_globals,
        (names, object_names),
        unwind_edges(objects),
        false,
    )
}

/// The unwind-table edges liveness adds to relocations: each function keeps
/// its LSDA. They need no names, so a caller may build them early.
pub struct UnwindEdges(RaggedTable<Vec<AtomId>>);

/// Build `UnwindEdges` for the objects' current (split) atoms.
pub fn unwind_edges(objects: &[MachoObject]) -> UnwindEdges {
    UnwindEdges(graph::unwind_edges(objects))
}

/// `compute_with_names`, with `edges` from `unwind_edges` of these objects.
pub fn compute_with_edges(
    objects: &[MachoObject],
    root_candidates: &[&[u8]],
    keep_all_globals: bool,
    (names, object_names): (&NameTable, &ObjectNames),
    UnwindEdges(edges): UnwindEdges,
    record_parents: bool,
) -> LiveSections {
    let definitions = graph::definitions(objects, object_names, names.len());
    let roots = roots::collect(
        objects,
        root_candidates,
        keep_all_globals,
        &definitions,
        names,
    );
    let taken = not_taken(names.len());
    for candidate in root_candidates {
        if let Some(name) = names.find(candidate) {
            taken[name.index()].store(true, Ordering::Relaxed);
        }
    }
    let mut live = reachable(
        objects,
        object_names,
        &graph::Taken {
            definitions: &definitions,
            taken: &taken,
        },
        &edges,
        roots,
        record_parents,
    );
    live.names = (!keep_all_globals).then(|| {
        taken
            .iter()
            .map(|taken| taken.load(Ordering::Relaxed))
            .collect()
    });
    live
}

fn index_names(objects: &[MachoObject]) -> (NameTable<'static>, ObjectNames) {
    let mut names = NameTable::default();
    let mut object_names = ObjectNames::with_capacity(
        objects.len(),
        objects.iter().map(|object| object.symbols.len()).sum(),
    );
    for object in objects {
        object_names.start_object();
        for symbol in &object.symbols {
            object_names.push(names.intern_unchecked(object.sym_name(symbol)));
        }
    }
    object_names.finish();
    (names, object_names)
}

fn not_taken(names: usize) -> Vec<AtomicBool> {
    (0..names).map(|_| AtomicBool::new(false)).collect()
}

/// Everything reachable from `roots`, a level at a time. The set does not
/// depend on the order atoms are visited in, so each level's atoms find
/// their dependencies in parallel, claiming atoms and names atomically.
fn reachable(
    objects: &[MachoObject],
    object_names: &ObjectNames,
    definitions: &graph::Taken<'_>,
    edges: &RaggedTable<Vec<AtomId>>,
    roots: Vec<AtomId>,
    record_parents: bool,
) -> LiveSections {
    use rayon::prelude::*;
    let mut starts = Vec::with_capacity(edges.row_count() + 1);
    let mut atoms = 0;
    for row in edges.iter() {
        starts.push(atoms);
        atoms += row.len();
    }
    let marks: Vec<AtomicBool> = (0..atoms).map(|_| AtomicBool::new(false)).collect();
    let parents: Vec<AtomicU64> = (0..if record_parents { atoms } else { 0 })
        .map(|_| AtomicU64::new(u64::MAX))
        .collect();
    // Most references are to atoms already claimed; reading first leaves
    // their cache lines shared instead of pulling them to every core.
    let claim = |atom: &AtomId| {
        let mark = &marks[starts[atom.object().index()] + atom.section().index()];
        !mark.load(Ordering::Relaxed) && !mark.swap(true, Ordering::Relaxed)
    };
    let expand = |atom: &AtomId| {
        let mut dependencies = edges[atom.object().index()][atom.section().index()].clone();
        graph::add_dependencies(objects, *atom, definitions, object_names, &mut dependencies);
        dependencies.retain(|dependency| claim(dependency));
        for dependency in dependencies.iter().filter(|_| record_parents) {
            let at = starts[dependency.object().index()] + dependency.section().index();
            let packed = (atom.object().index() as u64) << 32 | atom.section().index() as u64;
            parents[at].store(packed, Ordering::Relaxed);
        }
        dependencies
    };
    let mut frontier: Vec<AtomId> = roots.into_iter().filter(|root| claim(root)).collect();
    while !frontier.is_empty() {
        frontier = if frontier.len() < 64 {
            frontier.iter().flat_map(expand).collect()
        } else {
            frontier.par_iter().flat_map_iter(expand).collect()
        };
    }
    LiveSections {
        sections: RaggedTable::from_fn(edges.iter().map(|row| row.len()), |object, section| {
            marks[starts[object] + section].load(Ordering::Relaxed)
        }),
        names: None,
        parents: record_parents.then(|| {
            RaggedTable::from_fn(edges.iter().map(|row| row.len()), |object, section| {
                let packed = parents[starts[object] + section].load(Ordering::Relaxed);
                (packed != u64::MAX).then(|| {
                    AtomId::from_indices_unchecked((packed >> 32) as usize, packed as u32 as usize)
                })
            })
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bald_macho_ids::InputSectionId;
    use bald_macho_input::{MachoSection, parse_bytes};
    use bald_macho_types::{
        CPU_TYPE_ARM64, MH_MAGIC_64, MH_OBJECT, N_EXT, N_SECT, Nlist64, RelocationInfo,
    };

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
        object.sym_sect = [0, 3, 2, 1, 5]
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
        // Symbol indices are object-local: index zero names "shared" above
        // but "unused" here. Only the second section shares a live name.
        let mut other = parse_bytes("other-definitions.o".into(), &data).unwrap();
        other.strtab_off = 32;
        other.strtab_len = strings.len();
        other.sections = (0..2)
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
        other.symbols = vec![object.symbols[4], object.symbols[1]];
        other.symbols[0].n_sect = 1;
        other.symbols[1].n_sect = 2;
        other.sym_sect = [0, 1].map(InputSectionId::from_usize_unchecked).to_vec();
        let objects = [object, other];
        let (mut names, object_names) = index_names(&objects);
        // The shared index also contains names with no object definition,
        // such as dylib exports. They must not introduce any roots.
        names.intern_unchecked(b"imported_only");
        for root in [b"entry".as_slice(), b"shared".as_slice()] {
            let definitions = graph::definitions(&objects, &object_names, names.len());
            let roots = roots::collect(&objects, &[root], false, &definitions, &names);
            let edges = graph::unwind_edges(&objects);
            let taken = not_taken(names.len());
            let taker = graph::Taken {
                definitions: &definitions,
                taken: &taken,
            };
            let live = reachable(&objects, &object_names, &taker, &edges, roots, false);
            // "shared" is defined in sections 3 and 2 here and once in the
            // other object; only the definition resolution chooses, the
            // first (section 3), is reached through the name.
            for (section, expected) in [false, true, false, true, true, false]
                .into_iter()
                .enumerate()
            {
                assert_eq!(
                    live.get(AtomId::from_indices_unchecked(0, section)),
                    Some(expected)
                );
            }
            let taken_name =
                |name: &[u8]| taken[names.find(name).unwrap().index()].load(Ordering::Relaxed);
            assert!(taken_name(b"shared"));
            assert!(!taken_name(b"unused"));
            assert_eq!(live.sections[1], [false, false]);
        }
        let live = compute(&objects, &[], false);
        assert!(live.sections.iter().flatten().all(|&value| !value));
        let live = compute_with_names(&objects, &[b"imported_only"], false, &names, &object_names);
        assert!(live.sections.iter().flatten().all(|&value| !value));
    }
}
