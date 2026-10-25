//! Persistent monotone reachability, including deletion of edges and cycles.
//! Recompute the downstream cone in the union of the previous/current graph.
use bald_relink_reuse::{Key, Session};
use rustc_hash::{FxHashMap, FxHashSet};
use twox_hash::XxHash3_128;
mod codec;
pub type Id = [u8; 16];
#[cfg_attr(test, derive(serde::Serialize, serde::Deserialize))]
struct Node {
    id: Id,
    edges: Vec<Id>,
    root: bool,
    live: bool,
}
pub struct Result {
    pub live: Vec<bool>,
    pub reused: usize,
}
pub fn identity(origin: &[u8], index: usize) -> Id {
    // Preserve Key::bytes(origin) followed by Key::word(index), without growing
    // a heap buffer for this fixed-size persistent identity encoding.
    let mut key = [0; 32];
    key[..8].copy_from_slice(&(origin.len() as u64).to_le_bytes());
    key[8..24].copy_from_slice(&XxHash3_128::oneshot(origin).to_le_bytes());
    key[24..].copy_from_slice(&(index as u64).to_le_bytes());
    XxHash3_128::oneshot(&key).to_le_bytes()
}
/// Append consecutive node identities, hashing their shared origin once.
/// Preserve the single-node encoding and avoid batch setup for tiny rows.
pub fn append_identities(ids: &mut Vec<Id>, origin: &[u8], count: usize) {
    if count == 0 {
        return;
    }
    if count == 1 {
        ids.push(identity(origin, 0));
        return;
    }
    let mut key = [0; 32];
    key[..8].copy_from_slice(&(origin.len() as u64).to_le_bytes());
    key[8..24].copy_from_slice(&XxHash3_128::oneshot(origin).to_le_bytes());
    ids.extend((0..count).map(|index| {
        key[24..].copy_from_slice(&(index as u64).to_le_bytes());
        XxHash3_128::oneshot(&key).to_le_bytes()
    }));
}
/// Flatten object sections and return each object's starting node offset.
pub fn section_identities<'a>(
    objects: impl IntoIterator<Item = (&'a [u8], usize)>,
) -> (Vec<Id>, Vec<usize>) {
    let mut ids = Vec::new();
    let mut starts = vec![0];
    for (name, sections) in objects {
        append_identities(&mut ids, name, sections);
        starts.push(ids.len());
    }
    (ids, starts)
}
pub fn solve(
    session: Option<&Session>,
    phase: &'static str,
    ids: &[Id],
    edges: &[Vec<usize>],
    roots: &[bool],
) -> Result {
    assert_eq!(ids.len(), edges.len());
    assert_eq!(ids.len(), roots.len());
    let indices: FxHashSet<_> = ids.iter().copied().collect();
    // Duplicate identities must never inherit an unrelated node's state.
    let unique = indices.len() == ids.len();
    let mut key = Key::default();
    key.bytes(b"incremental-graph-v2");
    key.bytes(phase.as_bytes());
    let key = key.finish();
    let previous = session
        .filter(|_| unique)
        .and_then(|s| s.probe(key))
        .and_then(|b| codec::decode(&b))
        .unwrap_or_default();
    let (nodes, reused) = update_indexed(&previous, ids, edges, roots, &indices);
    let live = nodes.iter().map(|n| n.live).collect();
    if let Some(session) = session.filter(|_| unique)
        && let Some(bytes) = codec::encode(&nodes)
    {
        // Tiny headers need less space as a slice than as a Vec descriptor.
        // Larger snapshots keep the encoder's buffer instead of copying it.
        if bytes.len() <= std::mem::size_of::<Vec<u8>>() {
            session.record(key, &bytes);
        } else {
            session.record_owned(key, bytes);
        }
    }
    if let Some(session) = session {
        session.account_plans(phase, reused, nodes.len() - reused);
    }
    Result { live, reused }
}
#[cfg(test)]
mod tests;

#[cfg(test)]
fn update(
    previous: &[Node],
    ids: &[Id],
    edges: &[Vec<usize>],
    roots: &[bool],
) -> (Vec<Node>, usize) {
    let indices = ids.iter().copied().collect();
    update_indexed(previous, ids, edges, roots, &indices)
}

// These indexes are queried only by ID; no iteration order contributes to
// the result. Nodes and edges retain their explicit input/canonical order.
fn update_indexed(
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
    let mut changed = Vec::new();
    for node in previous {
        if !indices.contains(&node.id) {
            changed.push(node.id);
        }
    }
    for node in &nodes {
        if old
            .get(&node.id)
            .is_none_or(|old| old.root != node.root || old.edges != node.edges)
        {
            changed.push(node.id);
        }
    }
    let mut dirty = FxHashSet::default();
    if unique && old.len() == previous.len() {
        if changed.is_empty() {
            // Nothing can enter or leave the live closure. Preserve identity
            // state directly, including when nodes were reordered.
            for node in &mut nodes {
                node.live = old[&node.id].live || node.root;
            }
            return (nodes, ids.len());
        }
        // The union walk only needs both adjacency views. Borrow them instead
        // of copying every old and new edge into separately allocated rows.
        let current: FxHashMap<_, _> = nodes.iter().map(|node| (node.id, node)).collect();
        while let Some(id) = changed.pop() {
            if dirty.insert(id) {
                changed.extend(
                    old.get(&id)
                        .into_iter()
                        .flat_map(|node| node.edges.iter().copied()),
                );
                changed.extend(
                    current
                        .get(&id)
                        .into_iter()
                        .flat_map(|node| node.edges.iter().copied()),
                );
            }
        }
    } else {
        // Duplicate identities can have several adjacency rows. Preserve the
        // original union of all rows rather than letting a map discard any.
        let mut union = FxHashMap::<Id, Vec<Id>>::default();
        for node in previous.iter().chain(&nodes) {
            union.entry(node.id).or_default().extend(&node.edges);
        }
        while let Some(id) = changed.pop() {
            if dirty.insert(id) {
                changed.extend(union.get(&id).into_iter().flatten().copied());
            }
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
