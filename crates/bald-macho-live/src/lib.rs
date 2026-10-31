//! Dead-strip reachability for Mach-O atoms.
mod graph;
pub mod roots;
use bald_macho_ids::AtomId;
use bald_macho_input::MachoObject;
use bald_macho_live_state::LiveSections;
use bald_macho_live_state::index::names as index_names;
use bald_macho_names::{NameTable, ObjectNames};
use bald_macho_unwind_graph as unwind;
use bald_ragged_table::RaggedTable;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
pub fn compute(
    objects: &[MachoObject],
    root_candidates: &[&[u8]],
    keep_all_globals: bool,
) -> LiveSections {
    let (names, object_names) = index_names(objects);
    compute_with_edges(
        objects,
        root_candidates,
        keep_all_globals,
        (&names, &object_names),
        unwind_edges(objects),
        false,
    )
}

/// The unwind-table edges liveness adds to relocations: each function keeps
/// its LSDA. They need no names, so a caller may build them early.
pub struct UnwindEdges {
    local: RaggedTable<Vec<AtomId>>,
    named: unwind::NamedEdges,
}
impl UnwindEdges {
    /// A reference to a coalesced local label retains the selected weak body.
    pub fn add_representatives(&mut self, representatives: &[(AtomId, AtomId)]) {
        for &(atom, target) in representatives {
            if let Some(row) = self.local.get_mut(atom.object().index())
                && let Some(edges) = row.get_mut(atom.section().index())
            {
                edges.push(target);
            }
        }
    }
}
/// Build `UnwindEdges` for the objects' current (split) atoms.
pub fn unwind_edges(objects: &[MachoObject]) -> UnwindEdges {
    graph::unwind_edges(objects)
}
/// `compute_with_names`, with `edges` from `unwind_edges` of these objects.
pub fn compute_with_edges(
    objects: &[MachoObject],
    root_candidates: &[&[u8]],
    keep_all_globals: bool,
    (names, object_names): (&NameTable, &ObjectNames),
    edges: UnwindEdges,
    record_parents: bool,
) -> LiveSections {
    compute_rooted(
        objects,
        root_candidates,
        roots::Globals {
            all: keep_all_globals,
            exported: None,
        },
        (names, object_names),
        edges,
        record_parents,
        &[],
    )
}
pub fn compute_rooted(
    objects: &[MachoObject],
    root_candidates: &[&[u8]],
    globals: roots::Globals<'_>,
    (names, object_names): (&NameTable, &ObjectNames),
    edges: UnwindEdges,
    record_parents: bool,
    aliases: &[(String, String)],
) -> LiveSections {
    let candidates;
    let root_candidates = if aliases.is_empty() {
        root_candidates
    } else {
        candidates = root_candidates
            .iter()
            .copied()
            .chain(aliases.iter().map(|(_, alias)| alias.as_bytes()))
            .collect::<Vec<_>>();
        candidates.as_slice()
    };
    let mut definitions = graph::definitions(objects, object_names, names);
    definitions.add_aliases(aliases, names);
    graph::add_objc_dispatcher(&mut definitions, objects, object_names, names);
    let (roots, commons, private_common) = roots::collect(
        objects,
        root_candidates,
        globals,
        &definitions,
        names,
        object_names,
    );
    let taken = not_taken(names.len());
    for name in commons {
        taken[name.index()].store(true, Ordering::Relaxed);
    }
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
            taken: Some(&taken),
        },
        &edges,
        roots,
        record_parents,
    );
    live.names = (!globals.all || private_common).then(|| {
        let mut referenced: Vec<bool> = taken
            .iter()
            .map(|taken| taken.load(Ordering::Relaxed))
            .collect();
        // A synthesized selector call demands the dispatcher alias as well as
        // its atom. Otherwise export filtering drops the alias after GC.
        if aliases.iter().any(|(_, alias)| alias == "_objc_msgSend")
            && let Some(dispatcher) = names.find(b"_objc_msgSend")
            && objects.iter().enumerate().any(|(oi, object)| {
                object.symbols.iter().enumerate().any(|(si, symbol)| {
                    if !symbol.is_undef()
                        || symbol.is_stab()
                        || !object.sym_name(symbol).starts_with(b"_objc_msgSend$")
                    {
                        return false;
                    }
                    let name = object_names.get(
                        bald_macho_ids::InputSymbolId::from_indices_unchecked(oi, si),
                    );
                    referenced[name.index()]
                        && definitions.get(name.index()) == definitions.get(dispatcher.index())
                })
            })
        {
            referenced[dispatcher.index()] = true;
        }
        // Commons have no atom. Preserve their canonical names, and every
        // intermediate alias, when anything live refers to an alias chain.
        loop {
            let mut changed = false;
            for (real, alias) in aliases {
                if let (Some(real), Some(alias)) =
                    (names.find(real.as_bytes()), names.find(alias.as_bytes()))
                    && referenced[alias.index()]
                    && !referenced[real.index()]
                {
                    referenced[real.index()] = true;
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        referenced
    });
    live
}
fn not_taken(names: usize) -> Vec<AtomicBool> {
    (0..names).map(|_| AtomicBool::new(false)).collect()
}

/// Reachability for a localized patch: use the current root and edge rules,
/// with resolution's selected definitions and the image's retained roots.
pub fn compute_selected(
    objects: &[MachoObject],
    names: &NameTable,
    object_names: &ObjectNames,
    selected: Vec<Option<(AtomId, bool)>>,
    retained_roots: Vec<AtomId>,
    keep_all_globals: bool,
    external_live: impl Fn(bald_macho_names::NameId) -> bool,
) -> LiveSections {
    // The patch already resolved original object order and weak winners.
    // Take its table directly instead of scanning and allocating it again.
    let definitions = graph::Definitions::from_selected(selected);
    let (mut roots, _, _) = roots::collect(
        objects,
        &[],
        roots::Globals {
            all: keep_all_globals,
            exported: None,
        },
        &definitions,
        names,
        object_names,
    );
    roots.extend(retained_roots);
    // A localized link has no atom for an unchanged external definition.
    // Such an edge still activates a live_support contribution.
    for atom in roots::live_support(objects) {
        if objects[atom.object().index()].sections[atom.section().index()]
            .relocs
            .iter()
            .any(|r| {
                r.is_extern()
                    && objects[atom.object().index()]
                        .symbols
                        .get(r.symbolnum() as usize)
                        .is_some()
                    && external_live(object_names.get(
                        bald_macho_ids::InputSymbolId::from_indices_unchecked(
                            atom.object().index(),
                            r.symbolnum() as usize,
                        ),
                    ))
            })
        {
            roots.push(atom);
        }
    }
    let taken = not_taken(names.len());
    reachable(
        objects,
        object_names,
        &graph::Taken {
            definitions: &definitions,
            taken: Some(&taken),
        },
        &graph::unwind_edges(objects),
        roots,
        false,
    )
}
/// Everything reachable from `roots`, a level at a time. The set does not
/// depend on the order atoms are visited in, so each level's atoms find
/// their dependencies in parallel, claiming atoms and names atomically.
fn reachable(
    objects: &[MachoObject],
    object_names: &ObjectNames,
    definitions: &graph::Taken<'_>,
    edges: &UnwindEdges,
    roots: Vec<AtomId>,
    record_parents: bool,
) -> LiveSections {
    use rayon::prelude::*;
    let named = &edges.named;
    let edges = &edges.local;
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
        named.visit(*atom, |reloc| {
            graph::add_named_target(
                &objects[atom.object().index()],
                atom.object(),
                definitions,
                object_names,
                reloc,
                &mut dependencies,
            );
        });
        dependencies.retain(|dependency| claim(dependency));
        for dependency in dependencies.iter().filter(|_| record_parents) {
            let at = starts[dependency.object().index()] + dependency.section().index();
            let packed = (atom.object().index() as u64) << 32 | atom.section().index() as u64;
            parents[at].store(packed, Ordering::Relaxed);
        }
        dependencies
    };
    let mut frontier: Vec<AtomId> = roots.into_iter().filter(|root| claim(root)).collect();
    // A live_support atom lives only once it refers to something live, as
    // ld64 decides: retry the unreached ones until none joins.
    let mut support = roots::live_support(objects);
    let probe = graph::Taken {
        definitions: definitions.definitions,
        taken: None,
    };
    let is_marked = |atom: &AtomId| {
        marks[starts[atom.object().index()] + atom.section().index()].load(Ordering::Relaxed)
    };
    loop {
        while !frontier.is_empty() {
            frontier = if frontier.len() < 64 {
                frontier.iter().flat_map(expand).collect()
            } else {
                frontier.par_iter().flat_map_iter(expand).collect()
            };
        }
        support.retain(|atom| !is_marked(atom));
        frontier = (support.iter())
            .filter(|atom| {
                let mut references = edges[atom.object().index()][atom.section().index()].clone();
                graph::add_dependencies(objects, **atom, &probe, object_names, &mut references);
                references.iter().any(is_marked)
            })
            .copied()
            .collect();
        if frontier.is_empty() {
            break;
        }
        frontier.retain(|atom| claim(atom));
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
