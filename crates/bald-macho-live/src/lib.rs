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
    let definitions = graph::definitions(objects);
    let edges = graph::build(objects, &definitions);
    let roots = roots::collect(objects, root_candidates, keep_all_globals, &definitions);
    reachable(&edges, roots)
}

fn reachable(edges: &RaggedTable<Vec<AtomId>>, roots: Vec<AtomId>) -> LiveSections {
    let mut live = LiveSections {
        sections: RaggedTable::from_fn(edges.iter().map(|sections| sections.len()), |_, _| false),
    };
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
    if live.mark(atom) {
        work.push(atom);
    }
}
