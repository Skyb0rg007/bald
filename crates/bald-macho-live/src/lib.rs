//! Dead-strip reachability for Mach-O atoms.

mod graph;
mod roots;
mod unwind;

use bald_macho_atoms::AtomId;
use bald_macho_input::MachoObject;
use bald_ragged_table::RaggedTable;

pub type LiveSections = RaggedTable<bool>;

pub fn compute(
    objects: &[MachoObject],
    root_candidates: &[Vec<u8>],
    keep_all_globals: bool,
) -> LiveSections {
    let definitions = graph::definitions(objects);
    let edges = graph::build(objects, &definitions);
    let roots = roots::collect(objects, root_candidates, keep_all_globals, &definitions);
    reachable(&edges, roots)
}

fn reachable(edges: &RaggedTable<Vec<AtomId>>, roots: Vec<AtomId>) -> LiveSections {
    let mut live = RaggedTable::from_fn(edges.iter().map(|sections| sections.len()), |_, _| false);
    let mut work = Vec::new();
    for root in roots {
        mark(&mut live, &mut work, root);
    }
    while let Some(atom) = work.pop() {
        for &dependency in &edges[atom.object().index()][atom.section().index()] {
            mark(&mut live, &mut work, dependency);
        }
    }
    live
}

fn mark(live: &mut LiveSections, work: &mut Vec<AtomId>, atom: AtomId) {
    if !live[atom.object().index()][atom.section().index()] {
        live[atom.object().index()][atom.section().index()] = true;
        work.push(atom);
    }
}
