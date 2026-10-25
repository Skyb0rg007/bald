// Frozen update algorithm from a092c322b.
use crate::{Id, Node};
use rustc_hash::{FxHashMap, FxHashSet};

pub(super) fn update_indexed(
    previous: &[Node],
    ids: &[Id],
    edges: &[Vec<usize>],
    roots: &[bool],
    indices: &FxHashSet<Id>,
) -> (Vec<Node>, usize) {
    let unique = indices.len() == ids.len();
    let old: FxHashMap<_, _> = previous.iter().map(|node| (node.id, node)).collect();
    let mut nodes: Vec<_> = ids
        .iter()
        .enumerate()
        .map(|(i, &id)| {
            let mut targets: Vec<_> = edges[i].iter().map(|&j| ids[j]).collect();
            targets.sort_unstable();
            targets.dedup();
            Node {
                id,
                edges: targets,
                root: roots[i],
                live: false,
            }
        })
        .collect();
    if previous.is_empty() {
        // Every node is dirty on a cold graph. Walk dense indices directly,
        // without allocating a union graph or hashing a dirty set.
        let mut queue: Vec<_> = roots
            .iter()
            .enumerate()
            .filter_map(|(i, &root)| root.then_some(i))
            .collect();
        while let Some(i) = queue.pop() {
            if !std::mem::replace(&mut nodes[i].live, true) {
                queue.extend(&edges[i]);
            }
        }
        return (nodes, 0);
    }
    let mut union = FxHashMap::<Id, Vec<Id>>::default();
    let mut changed = Vec::new();
    for node in previous {
        union.entry(node.id).or_default().extend(&node.edges);
        if !indices.contains(&node.id) {
            changed.push(node.id);
        }
    }
    for node in &nodes {
        union.entry(node.id).or_default().extend(&node.edges);
        if old
            .get(&node.id)
            .is_none_or(|old| old.root != node.root || old.edges != node.edges)
        {
            changed.push(node.id);
        }
    }
    let mut dirty = FxHashSet::default();
    while let Some(id) = changed.pop() {
        if dirty.insert(id) {
            changed.extend(union.get(&id).into_iter().flatten().copied());
        }
    }
    let mut queue = Vec::new();
    let mut reused = 0;
    for (i, node) in nodes.iter_mut().enumerate() {
        if unique
            && !dirty.contains(&node.id)
            && let Some(old) = old.get(&node.id)
        {
            node.live = old.live;
            reused += 1;
        }
        if node.root {
            node.live = true;
            queue.push(i);
        }
    }
    // Unchanged live nodes are the fixed boundary of the dirty subgraph.
    for (i, node) in nodes.iter().enumerate().filter(|(_, n)| n.live) {
        for &target in &edges[i] {
            if dirty.contains(&nodes[target].id) {
                queue.push(target);
            }
        }
        if dirty.contains(&node.id) {
            queue.push(i);
        }
    }
    let mut visited = vec![false; nodes.len()];
    while let Some(i) = queue.pop() {
        nodes[i].live = true;
        if !std::mem::replace(&mut visited[i], true) {
            queue.extend(
                edges[i]
                    .iter()
                    .copied()
                    .filter(|&j| dirty.contains(&nodes[j].id)),
            );
        }
    }
    (nodes, reused)
}
