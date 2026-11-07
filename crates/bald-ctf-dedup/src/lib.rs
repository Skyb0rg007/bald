//! Exact equivalence of ordered, labeled CTF type graphs, including cycles.
//!
//! Local shapes seed the partition. A block is then a splitter for every
//! reference slot: predecessors pointing into it must form entire equivalence
//! classes. Only the smaller half of a split is scheduled unless the old block
//! was already pending. Thus each reverse edge is visited O(log N) times, rather
//! than rescanning the graph once per level of a deeply nested type.
#![forbid(unsafe_code)]

mod dag;

pub mod bindings;
use std::collections::{HashMap, VecDeque};
use std::hash::{BuildHasher, RandomState};

use anyhow::{Result, bail, ensure};
use bald_ctf_types::{Graph, Limits, Partition};

/// Partition types by their complete recursive structure. Type names, member
/// order and offsets, encodings, and qualifiers all participate. Root visibility
/// does not; the caller merges it after choosing representatives. Forwards are
/// ordinary distinct shapes here: resolving them belongs to dictionary merging.
///
/// References are global, one-based IDs; zero denotes void. The returned node
/// indices and class indices are zero-based and deterministic in input order.
pub fn partition(graph: &Graph, limits: Limits) -> Result<Partition> {
    partition_with_hasher(graph, limits, RandomState::new()).map(|(part, _)| part)
}

/// Exact local-shape classes retained across reference-only graph edits.
/// Existing names, kinds, sizes, and void versus nonvoid slots must remain unchanged.
/// Append a clone's original shape or a genuinely new shape before refinement.
pub struct InitialShapes {
    classes: Vec<usize>,
    count: usize,
}

impl InitialShapes {
    pub fn same_local_shape(&self, a: usize, b: usize) -> bool {
        self.classes[a] == self.classes[b]
    }

    pub fn append_alias(&mut self, source: usize) -> Result<()> {
        let class = *self.classes.get(source).ok_or_else(|| anyhow::anyhow!("CTF shape alias outside graph"))?;
        self.classes.push(class);
        Ok(())
    }

    pub fn append_unique(&mut self) {
        self.classes.push(self.count);
        self.count += 1;
    }
}

/// Partition and preserve initial shapes for a later reference-only rewrite.
pub fn partition_recording_shapes(graph: &Graph, limits: Limits) -> Result<(Partition, InitialShapes)> {
    let (part, _, shapes) = partition_with_shapes(graph, limits, RandomState::new(), true)?;
    Ok((part, shapes.expect("requested CTF initial shapes")))
}

/// Refine preserved local shapes against the complete current reference graph.
/// The caller must preserve existing shapes and account for every appended node.
pub fn partition_from_shapes(graph: &Graph, limits: Limits, shapes: &InitialShapes) -> Result<Partition> {
    let incoming = incoming(graph, limits)?;
    ensure!(shapes.classes.len() == graph.types.len(), "CTF initial shape count differs from graph");
    if shapes.count == graph.types.len() {
        return Ok(singleton(graph.types.len()));
    }
    if let Some((partition, _)) = dag::partition(graph, &incoming, &shapes.classes) {
        return Ok(partition);
    }
    let mut blocks = vec![Vec::new(); shapes.count];
    for (node, &class) in shapes.classes.iter().enumerate() {
        blocks[class].push(node);
    }
    Ok(refine(incoming, shapes.classes.clone(), blocks).0)
}

fn partition_with_hasher<S: BuildHasher>(graph: &Graph, limits: Limits, hasher: S) -> Result<(Partition, usize)> {
    partition_with_shapes(graph, limits, hasher, false).map(|(part, visits, _)| (part, visits))
}

type Incoming = Vec<Vec<(usize, usize)>>;

fn incoming(graph: &Graph, limits: Limits) -> Result<Incoming> {
    let n = graph.types.len();
    ensure!(n <= limits.max_types, "CTF graph exceeds type limit");
    ensure!(n <= u32::MAX as usize, "CTF graph exceeds type ID range");
    let mut incoming = vec![Vec::new(); n];
    let mut reference_count = 0usize;
    for (source, ty) in graph.types.iter().enumerate() {
        let mut slot = 0usize;
        let mut invalid = None;
        ty.kind.for_each_ref(|id| {
            if invalid.is_some() {
                return;
            }
            if reference_count == limits.max_references {
                invalid = Some("reference limit");
                return;
            }
            reference_count += 1;
            if id.0 as usize > n {
                invalid = Some("invalid reference");
                return;
            }
            if id.0 != 0 {
                incoming[id.0 as usize - 1].push((source, slot));
            }
            slot += 1;
        });
        if let Some(reason) = invalid {
            bail!("CTF graph type {}: {reason}", source + 1);
        }
    }

    Ok(incoming)
}

fn partition_with_shapes<S: BuildHasher>(
    graph: &Graph,
    limits: Limits,
    hasher: S,
    record: bool,
) -> Result<(Partition, usize, Option<InitialShapes>)> {
    let incoming = incoming(graph, limits)?;
    let n = graph.types.len();
    // Hashing only indexes candidates: HashMap also compares every complete
    // shape for equality, so even deliberate hash collisions cannot merge types.
    let mut seeds = HashMap::with_capacity_and_hasher(n, hasher);
    let mut class_of = Vec::with_capacity(n);
    for ty in &graph.types {
        let next = seeds.len();
        let block = *seeds.entry(ty.shape()).or_insert(next);
        class_of.push(block);
    }
    let count = seeds.len();
    drop(seeds);
    let shapes = record.then(|| InitialShapes { classes: class_of.clone(), count });
    let (part, visits) = if count == n {
        (singleton(n), 0)
    } else if let Some(result) = dag::partition(graph, &incoming, &class_of) {
        result
    } else {
        let mut blocks = vec![Vec::new(); count];
        for (node, &class) in class_of.iter().enumerate() {
            blocks[class].push(node);
        }
        refine(incoming, class_of, blocks)
    };
    Ok((part, visits, shapes))
}

fn singleton(count: usize) -> Partition {
    Partition { class_of: (0..count).collect(), classes: (0..count).map(|node| vec![node]).collect() }
}

fn refine(incoming: Incoming, mut class_of: Vec<usize>, blocks: Vec<Vec<usize>>) -> (Partition, usize) {
    let n = incoming.len();
    // Every block is a range in one node permutation. Per-block Vec capacities
    // would retain removed nodes' storage after each split, accumulating memory
    // proportional to refinement work rather than to the graph itself.
    let mut nodes = Vec::with_capacity(n);
    let mut blocks: Vec<_> = blocks
        .into_iter()
        .map(|block| {
            let start = nodes.len();
            nodes.extend(block);
            start..nodes.len()
        })
        .collect();
    let mut position = vec![0; n];
    for (pos, &node) in nodes.iter().enumerate() {
        position[node] = pos;
    }
    let mut pending: VecDeque<usize> = (0..blocks.len()).collect();
    let mut queued = vec![true; blocks.len()];
    let mut edge_visits = 0;
    while let Some(splitter) = pending.pop_front() {
        queued[splitter] = false;
        let mut by_slot: HashMap<usize, Vec<usize>> = HashMap::new();
        // Snapshot the complete splitter before any splitting: it may itself
        // be split below, including by one of its own reference slots.
        for &node in &nodes[blocks[splitter].clone()] {
            for &(source, slot) in &incoming[node] {
                edge_visits += 1;
                by_slot.entry(slot).or_default().push(source);
            }
        }
        for sources in by_slot.into_values() {
            let mut touched: HashMap<usize, Vec<usize>> = HashMap::new();
            for source in sources {
                touched.entry(class_of[source]).or_default().push(source);
            }
            for (block, selected) in touched {
                if selected.len() == blocks[block].len() {
                    continue;
                }
                let new_block = blocks.len();
                let end = blocks[block].end;
                let mut cursor = end;
                // Each source has at most one outgoing edge in a given slot,
                // so selected has no duplicates. Remove only selected nodes;
                // scanning the unselected complement makes chains quadratic.
                for node in selected {
                    let pos = position[node];
                    cursor -= 1;
                    let last = nodes[cursor];
                    nodes.swap(pos, cursor);
                    position[last] = pos;
                    position[node] = cursor;
                    class_of[node] = new_block;
                }
                blocks[block].end = cursor;
                blocks.push(cursor..end);
                queued.push(false);
                let schedule =
                    if queued[block] || blocks[new_block].len() <= blocks[block].len() { new_block } else { block };
                if !queued[schedule] {
                    queued[schedule] = true;
                    pending.push_back(schedule);
                }
            }
        }
    }

    // The refinement order deliberately has no bearing on output IDs. Walking
    // the original nodes makes classes and members canonical by first occurrence.
    let mut canonical = vec![usize::MAX; blocks.len()];
    let mut classes: Vec<Vec<usize>> = Vec::with_capacity(blocks.len());
    for (node, block) in class_of.iter_mut().enumerate() {
        if canonical[*block] == usize::MAX {
            canonical[*block] = classes.len();
            classes.push(Vec::new());
        }
        *block = canonical[*block];
        classes[*block].push(node);
    }
    (Partition { class_of, classes }, edge_visits)
}

#[cfg(test)]
mod tests;
