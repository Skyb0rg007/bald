//! Exact bottom-up equivalence for acyclic graphs; cycles retain refinement.
use hashbrown::HashMap;

use bald_ctf_types::{Graph, Partition};

use crate::Incoming;

pub(crate) fn partition(graph: &Graph, incoming: &Incoming, shapes: &[usize]) -> Option<(Partition, usize)> {
    let n = graph.types.len();
    let mut colors = vec![0usize; n];
    let mut visits = 0;
    for predecessors in incoming {
        for &(source, _) in predecessors {
            colors[source] += 1;
            visits += 1;
        }
    }
    let mut order: Vec<_> = (0..n).filter(|&node| colors[node] == 0).collect();
    let mut cursor = 0;
    while cursor < order.len() {
        let node = order[cursor];
        cursor += 1;
        for &(source, _) in &incoming[node] {
            visits += 1;
            colors[source] -= 1;
            if colors[source] == 0 {
                order.push(source);
            }
        }
    }
    // A disconnected cycle also rejects this path. No partial result can
    // become a boundary assumption for the exact general-graph algorithm.
    if order.len() != n {
        return None;
    }
    // One arena owns the ordered target signatures. Split disjoint slices as
    // they become immutable map keys, avoiding an allocation for every node.
    let mut slots = 0;
    for ty in &graph.types {
        ty.kind.for_each_ref(|_| slots += 1);
    }
    let mut arena = vec![0usize; slots];
    let mut unfilled = arena.as_mut_slice();
    let mut frequencies = vec![0usize; n];
    for &shape in shapes {
        frequencies[shape] += 1;
    }
    let mut signatures = HashMap::with_capacity(n);
    let mut color_count = 0;
    for node in order {
        // A singleton local shape is already distinguishable from every other
        // node. Its references cannot affect equivalence, so need no hash key.
        if frequencies[shapes[node]] == 1 {
            colors[node] = color_count;
            color_count += 1;
            continue;
        }
        let mut width = 0;
        graph.types[node].kind.for_each_ref(|_| width += 1);
        let (targets, rest) = unfilled.split_at_mut(width);
        unfilled = rest;
        let mut slot = 0;
        graph.types[node].kind.for_each_ref(|id| {
            targets[slot] = if id.0 == 0 { usize::MAX } else { colors[id.0 as usize - 1] };
            slot += 1;
        });
        colors[node] = *signatures.entry((shapes[node], &*targets)).or_insert_with(|| {
            let next = color_count;
            color_count += 1;
            next
        });
    }
    frequencies.fill(0);
    for &color in &colors {
        frequencies[color] += 1;
    }
    let mut canonical = vec![usize::MAX; color_count];
    let mut classes: Vec<Vec<usize>> = Vec::with_capacity(color_count);
    for (node, color) in colors.iter_mut().enumerate() {
        if canonical[*color] == usize::MAX {
            canonical[*color] = classes.len();
            classes.push(Vec::with_capacity(frequencies[*color]));
        }
        *color = canonical[*color];
        classes[*color].push(node);
    }
    Some((Partition { class_of: colors, classes }, visits))
}
