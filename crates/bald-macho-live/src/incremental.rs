//! Reuse atom liveness outside the downstream cone of changed graph nodes.
use crate::{graph, roots};
use bald_macho_ids::AtomId;
use bald_macho_input::MachoObject;
use bald_macho_live_state::LiveSections;
use bald_macho_names::ObjectNames;
use bald_ragged_table::RaggedTable;
use bald_relink_reuse::Session;
use std::sync::atomic::AtomicBool;
#[expect(clippy::too_many_arguments)]
pub fn compute(
    objects: &[MachoObject],
    names: &ObjectNames,
    definitions: &graph::Definitions,
    unwind: &RaggedTable<Vec<AtomId>>,
    roots: &[AtomId],
    taken: &[AtomicBool],
    parents: bool,
    session: &Session,
) -> LiveSections {
    let mut ids = Vec::new();
    let mut starts = vec![0];
    for object in objects {
        ids.extend(
            (0..object.sections.len())
                .map(|s| bald_incremental_graph::identity(object.name.as_bytes(), s)),
        );
        starts.push(ids.len());
    }
    let index = |a: AtomId| starts[a.object().index()] + a.section().index();
    let probe = graph::Taken {
        definitions,
        taken: None,
    };
    let mut edges = vec![Vec::new(); ids.len()];
    for (o, object) in objects.iter().enumerate() {
        for s in 0..object.sections.len() {
            let atom = AtomId::from_indices_unchecked(o, s);
            let mut targets = unwind[o][s].clone();
            graph::add_dependencies(objects, atom, &probe, names, &mut targets);
            edges[index(atom)].extend(targets.into_iter().map(index));
        }
    }
    let mut support_edges = std::collections::BTreeSet::new();
    for atom in roots::live_support(objects) {
        for target in edges[index(atom)].clone() {
            support_edges.insert((target, index(atom)));
            edges[target].push(index(atom));
        }
    }
    let mut root_bits = vec![false; ids.len()];
    for &root in roots {
        root_bits[index(root)] = true;
    }
    let result =
        bald_incremental_graph::solve(Some(session), "macho-gc-nodes", &ids, &edges, &root_bits);
    // Name references and why-live parents belong to this invocation.
    let actual = graph::Taken {
        definitions,
        taken: Some(taken),
    };
    for (o, object) in objects.iter().enumerate() {
        for s in 0..object.sections.len() {
            if result.live[starts[o] + s] {
                graph::add_dependencies(
                    objects,
                    AtomId::from_indices_unchecked(o, s),
                    &actual,
                    names,
                    &mut Vec::new(),
                );
            }
        }
    }
    let mut previous = vec![None; ids.len()];
    let mut seen = root_bits;
    let mut queue: Vec<_> = roots.to_vec();
    if parents {
        while let Some(atom) = queue.pop() {
            for &target in &edges[index(atom)] {
                if !std::mem::replace(&mut seen[target], true) {
                    let o = starts.partition_point(|&start| start <= target) - 1;
                    // A live_support condition promotes an atom as a root;
                    // it is not a relocation from the referenced target.
                    previous[target] =
                        (!support_edges.contains(&(index(atom), target))).then_some(atom);
                    queue.push(AtomId::from_indices_unchecked(o, target - starts[o]));
                }
            }
        }
    }
    LiveSections {
        sections: RaggedTable::from_fn(objects.iter().map(|o| o.sections.len()), |o, s| {
            result.live[starts[o] + s]
        }),
        names: None,
        parents: parents.then(|| {
            RaggedTable::from_fn(objects.iter().map(|o| o.sections.len()), |o, s| {
                previous[starts[o] + s]
            })
        }),
    }
}
