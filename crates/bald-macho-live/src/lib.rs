//! Dead-strip reachability for Mach-O atoms.

mod graph;
mod roots;
mod unwind;

use bald_macho_input::MachoObject;
use bald_macho_table::ObjectTable;

pub type Atom = (usize, usize);
pub type LiveSections = ObjectTable<bool>;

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

fn reachable(edges: &ObjectTable<Vec<Atom>>, roots: Vec<Atom>) -> LiveSections {
    let mut live = ObjectTable::from_fn(edges.iter().map(|sections| sections.len()), |_, _| false);
    let mut work = Vec::new();
    for root in roots {
        mark(&mut live, &mut work, root);
    }
    while let Some(atom) = work.pop() {
        for &dependency in &edges[atom.0][atom.1] {
            mark(&mut live, &mut work, dependency);
        }
    }
    live
}

fn mark(live: &mut LiveSections, work: &mut Vec<Atom>, atom: Atom) {
    if !live[atom.0][atom.1] {
        live[atom.0][atom.1] = true;
        work.push(atom);
    }
}
