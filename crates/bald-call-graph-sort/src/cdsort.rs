//! Cache-Directed Sort, lld's `--call-graph-profile-sort=cdsort`: a port of
//! LLVM's `CDSortImpl` (llvm/lib/Transforms/Utils/CodeLayout.cpp) that
//! reproduces its order exactly, ties and floating point included.
//!
//! Every section starts as a chain of its own. Chains joined by calls are
//! merged greedily, best gain first, where the gain weighs how close the
//! merged layout puts each call to its callee (distance locality) and how
//! much denser the merged chain keeps the hot code (a cache-miss estimate).
//! The chains are then emitted densest first.

use crate::{Edge, NodeId};
use std::cell::Cell;
use std::cmp::Ordering;
mod queue;
use queue::Queue;

/// lld's defaults (CDSortConfig).
const CACHE_ENTRIES: f64 = 16.0;
const CACHE_SIZE: f64 = 2048.0;
const MAX_CHAIN_SIZE: usize = 128;
const DISTANCE_POWER: f64 = 0.25;
const FREQUENCY_SCALE: f64 = 0.25;
const EPS: f64 = 1e-8;

struct Node {
    size: u64,
    count: u64,
    chain: usize,
    /// Scratch: the node's offset in the merge being scored.
    address: Cell<u64>,
}

struct Jump {
    source: usize,
    target: usize,
    count: u64,
    offset: u64,
}

struct Chain {
    id: u64,
    count: f64,
    size: u64,
    frequency_cost: Cell<f64>,
    nodes: Vec<usize>,
    /// Adjacent chains and the edge to each, in the order they were linked.
    edges: Vec<(usize, usize)>,
}

impl Chain {
    fn edge(&self, other: usize) -> Option<usize> {
        self.edges.iter().find(|e| e.0 == other).map(|e| e.1)
    }

    fn remove_edge(&mut self, other: usize) {
        if let Some(at) = self.edges.iter().position(|e| e.0 == other) {
            self.edges.remove(at);
        }
    }
}

/// Which chain goes first in a merge.
#[derive(Clone, Copy, PartialEq, Eq)]
enum MergeType {
    XY,
    YX,
}

#[derive(Clone, Copy)]
struct Gain {
    score: f64,
    kind: MergeType,
}

const NO_GAIN: Gain = Gain { score: -1.0, kind: MergeType::XY };

struct ChainEdge {
    src: usize,
    dst: usize,
    jumps: Vec<usize>,
    gain: Gain,
    /// Its key while it is in the queue.
    queued: Option<Key>,
}

/// The queue's order: the highest gain first, then the lower source and
/// destination chain ids.
#[derive(Clone, Copy)]
struct Key(f64, u64, u64, usize);

impl PartialEq for Key {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for Key {}

impl PartialOrd for Key {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Key {
    fn cmp(&self, other: &Self) -> Ordering {
        (-self.0).total_cmp(&-other.0).then(self.1.cmp(&other.1)).then(self.2.cmp(&other.2)).then(self.3.cmp(&other.3))
    }
}

struct CdSort {
    nodes: Vec<Node>,
    jumps: Vec<Jump>,
    chains: Vec<Chain>,
    edges: Vec<ChainEdge>,
    total_samples: u64,
    far_distance_factor: f64,
    distance_factors: [Cell<f64>; 128],
}

/// Order the nodes the graph's weighted calls connect, as lld's cdsort
/// does. Zero-weight edges are ignored; a node only in self-calls is
/// ordered, cold. Nodes are numbered as lld numbers them, by first
/// appearance in `edges`, which decides ties.
pub fn sort(sizes: &[u64], edges: &[Edge]) -> Vec<NodeId> {
    let mut local = vec![usize::MAX; sizes.len()];
    let mut global: Vec<NodeId> = Vec::new();
    let mut node_sizes: Vec<u64> = Vec::new();
    let mut counts: Vec<u64> = Vec::new();
    let mut calls: Vec<(usize, usize, u64, u64)> = Vec::new();
    for edge in edges.iter().filter(|e| e.weight != 0) {
        let mut node = |id: NodeId| {
            if local[id.index()] == usize::MAX {
                local[id.index()] = global.len();
                global.push(id);
                node_sizes.push(sizes[id.index()]);
                counts.push(0);
            }
            local[id.index()]
        };
        let (from, to) = (node(edge.from), node(edge.to));
        if from == to {
            continue;
        }
        // The profile has no call offsets: assume the middle of the caller.
        calls.push((from, to, edge.weight, node_sizes[from].div_ceil(2)));
        counts[to] = counts[to].wrapping_add(edge.weight);
    }
    // With no non-self calls every discovered node is cold. Chain IDs are
    // first-encounter ordinals, so density sorting would preserve this order.
    if calls.is_empty() {
        return global;
    }
    let mut sort = CdSort::new(&node_sizes, &counts, &calls);
    sort.merge_chain_pairs();
    sort.concat_chains().into_iter().map(|node| global[node]).collect()
}

impl CdSort {
    fn new(sizes: &[u64], counts: &[u64], calls: &[(usize, usize, u64, u64)]) -> Self {
        let mut total_samples = 0u64;
        let mut total_size = 0u64;
        let mut nodes: Vec<Node> = (0..sizes.len())
            .map(|i| {
                let size = sizes[i].max(1);
                total_samples = total_samples.wrapping_add(counts[i]);
                if counts[i] > 0 {
                    total_size = total_size.wrapping_add(size);
                }
                Node { size, count: counts[i], chain: i, address: Cell::new(0) }
            })
            .collect();
        let mut out_jumps: Vec<Vec<usize>> = vec![Vec::new(); nodes.len()];
        let mut in_count = vec![0u64; nodes.len()];
        let mut out_count = vec![0u64; nodes.len()];
        let mut jumps = Vec::with_capacity(calls.len());
        for &(source, target, count, offset) in calls {
            out_jumps[source].push(jumps.len());
            jumps.push(Jump { source, target, count, offset });
            in_count[target] = in_count[target].wrapping_add(count);
            out_count[source] = out_count[source].wrapping_add(count);
            nodes[source].count = nodes[source].count.max(count);
            nodes[target].count = nodes[target].count.max(count);
        }
        let mut chains: Vec<Chain> = nodes
            .iter_mut()
            .enumerate()
            .map(|(i, node)| {
                node.count = node.count.max(in_count[i]).max(out_count[i]);
                Chain {
                    id: i as u64,
                    count: node.count as f64,
                    size: node.size,
                    frequency_cost: Cell::new(f64::NAN),
                    nodes: vec![i],
                    edges: Vec::new(),
                }
            })
            .collect();
        let mut edges: Vec<ChainEdge> = Vec::with_capacity(jumps.len());
        // Reuse a dense lookup for each predecessor. Scanning its growing
        // adjacency list per call makes fan-out and duplicate-heavy profiles
        // quadratic. Seed incoming edges to keep reverse calls on the same
        // edge, and clear only touched slots before the next predecessor.
        let mut edge_for = Vec::new();
        for (pred, out) in out_jumps.iter().enumerate() {
            if out.is_empty() {
                continue;
            }
            let indexed = out.len() + chains[pred].edges.len() >= 16;
            if indexed {
                edge_for.resize(nodes.len(), usize::MAX);
                for &(succ, edge) in &chains[pred].edges {
                    edge_for[succ] = edge;
                }
            }
            for &jump in out {
                let succ = jumps[jump].target;
                let existing = if indexed {
                    (edge_for[succ] != usize::MAX).then_some(edge_for[succ])
                } else {
                    chains[pred].edge(succ)
                };
                if let Some(edge) = existing {
                    edges[edge].jumps.push(jump);
                    continue;
                }
                if indexed {
                    edge_for[succ] = edges.len();
                }
                chains[pred].edges.push((succ, edges.len()));
                chains[succ].edges.push((pred, edges.len()));
                edges.push(ChainEdge { src: pred, dst: succ, jumps: vec![jump], gain: NO_GAIN, queued: None });
            }
            if indexed {
                for &(succ, _) in &chains[pred].edges {
                    edge_for[succ] = usize::MAX;
                }
            }
        }
        let distance = if total_size == 0 { 0.1 } else { total_size as f64 };
        CdSort {
            nodes,
            jumps,
            chains,
            edges,
            total_samples,
            far_distance_factor: distance.powf(-DISTANCE_POWER),
            distance_factors: [const { Cell::new(f64::NAN) }; 128],
        }
    }

    fn key(&self, edge: usize) -> Key {
        let e = &self.edges[edge];
        Key(e.gain.score, self.chains[e.src].id, self.chains[e.dst].id, edge)
    }

    fn enqueue(&mut self, queue: &mut Queue, edge: usize) {
        debug_assert!(self.edges[edge].queued.is_none());
        let gain = self.best_merge_gain(edge);
        self.edges[edge].gain = gain;
        if gain.score > EPS {
            let key = self.key(edge);
            self.edges[edge].queued = Some(key);
            queue.insert(key);
        }
    }

    fn merge_chain_pairs(&mut self) {
        let mut queue = Queue::new(self.edges.len());
        for node in 0..self.nodes.len() {
            if self.nodes[node].count == 0 {
                continue;
            }
            let chain = self.nodes[node].chain;
            for i in 0..self.chains[chain].edges.len() {
                let edge = self.chains[chain].edges[i].1;
                let e = &self.edges[edge];
                if e.src == e.dst || e.gain.score != -1.0 {
                    continue;
                }
                self.enqueue(&mut queue, edge);
            }
        }
        while let Some(best) = queue.pop_first() {
            let best = best.3;
            self.edges[best].queued = None;
            let (src, dst) = (self.edges[best].src, self.edges[best].dst);
            for chain in [src, dst] {
                for i in 0..self.chains[chain].edges.len() {
                    let edge = self.chains[chain].edges[i].1;
                    if let Some(key) = self.edges[edge].queued.take() {
                        queue.remove(&key);
                    }
                }
            }
            self.merge_chains(src, dst, self.edges[best].gain.kind);
            for i in 0..self.chains[src].edges.len() {
                let edge = self.chains[src].edges[i].1;
                let e = &self.edges[edge];
                if e.src == e.dst || self.chains[e.src].nodes.len() + self.chains[e.dst].nodes.len() > MAX_CHAIN_SIZE {
                    continue;
                }
                self.enqueue(&mut queue, edge);
            }
        }
    }

    fn best_merge_gain(&self, edge: usize) -> Gain {
        let e = &self.edges[edge];
        let (src, dst) = (&self.chains[e.src], &self.chains[e.dst]);
        let mut gain = NO_GAIN;
        let frequency_gain = self.frequency_gain(src, dst);
        for kind in [MergeType::XY, MergeType::YX] {
            let new = self.merge_gain(src, dst, &e.jumps, kind, frequency_gain);
            // On a tie, keep the functions' original order.
            if (gain.score - new.score).abs() < EPS {
                if (kind == MergeType::XY && src.id < dst.id) || (kind == MergeType::YX && src.id > dst.id) {
                    gain = new;
                }
            } else if new.score > gain.score + EPS {
                gain = new;
            }
        }
        gain
    }

    fn merge_gain(&self, pred: &Chain, succ: &Chain, jumps: &[usize], kind: MergeType, freq_gain: f64) -> Gain {
        let (first, second) = match kind {
            MergeType::XY => (pred, succ),
            MergeType::YX => (succ, pred),
        };
        let dist_gain = self.distance_gain(first, second, jumps);
        let mut score = dist_gain + FREQUENCY_SCALE * freq_gain;
        // Merging short chains matters more.
        if score >= 0.0 {
            score /= pred.size.min(succ.size) as f64;
        }
        Gain { score, kind }
    }

    fn frequency_gain(&self, pred: &Chain, succ: &Chain) -> f64 {
        let current = self.chain_frequency_cost(pred) + self.chain_frequency_cost(succ);
        let counts = pred.count + succ.count;
        current - self.frequency_cost(counts, pred.size.wrapping_add(succ.size))
    }

    fn chain_frequency_cost(&self, chain: &Chain) -> f64 {
        let cached = chain.frequency_cost.get();
        if !cached.is_nan() {
            return cached;
        }
        let value = self.frequency_cost(chain.count, chain.size);
        chain.frequency_cost.set(value);
        value
    }

    fn frequency_cost(&self, count: f64, size: u64) -> f64 {
        let total = self.total_samples as f64;
        let page_samples = (count / size as f64) * CACHE_SIZE;
        count * if page_samples >= total { 0.0 } else { (1.0 - page_samples / total).powf(CACHE_ENTRIES) }
    }

    fn distance_factor(&self, distance: u64) -> f64 {
        let cell = usize::try_from(distance).ok().and_then(|index| self.distance_factors.get(index));
        if let Some(cell) = cell {
            let cached = cell.get();
            if !cached.is_nan() {
                return cached;
            }
        }
        let value = (if distance == 0 { 0.1 } else { distance as f64 }).powf(-DISTANCE_POWER);
        if let Some(cell) = cell {
            cell.set(value);
        }
        value
    }

    fn distance_gain(&self, first: &Chain, second: &Chain, jumps: &[usize]) -> f64 {
        let mut at = 0u64;
        for &n in first.nodes.iter().chain(&second.nodes) {
            self.nodes[n].address.set(at);
            at = at.wrapping_add(self.nodes[n].size);
        }
        let address = |node: usize| self.nodes[node].address.get();
        let score = |from: u64, to: u64, count: u64| {
            let distance = from.abs_diff(to);
            count as f64 * self.distance_factor(distance)
        };
        let (mut current, mut new) = (0.0, 0.0);
        for &jump in jumps {
            let j = &self.jumps[jump];
            new += score(address(j.source).wrapping_add(j.offset), address(j.target), j.count);
            current += j.count as f64 * self.far_distance_factor;
        }
        new - current
    }

    fn merge_chains(&mut self, into: usize, from: usize, kind: MergeType) {
        let from_nodes = std::mem::take(&mut self.chains[from].nodes);
        let into_nodes = std::mem::take(&mut self.chains[into].nodes);
        let (mut nodes, mut tail) = match kind {
            MergeType::XY => (into_nodes, from_nodes),
            MergeType::YX => (from_nodes, into_nodes),
        };
        // Keep the leading chain's allocation. Exact reservation avoids
        // speculative capacity while append copies only the trailing nodes.
        nodes.reserve_exact(tail.len());
        nodes.append(&mut tail);
        drop(tail);
        for &node in &nodes {
            self.nodes[node].chain = into;
        }
        let (count, size) = (self.chains[from].count, self.chains[from].size);
        let chain = &mut self.chains[into];
        chain.count += count;
        chain.size = chain.size.wrapping_add(size);
        chain.frequency_cost.set(f64::NAN);
        chain.id = nodes[0] as u64;
        chain.nodes = nodes;
        // Move the edges of `from` onto `into`.
        let from_edges = std::mem::take(&mut self.chains[from].edges);
        for (dst_chain, dst_edge) in from_edges {
            let target = if dst_chain == from { into } else { dst_chain };
            match self.chains[into].edge(target) {
                None => {
                    let e = &mut self.edges[dst_edge];
                    if e.src == from {
                        e.src = into;
                    }
                    if e.dst == from {
                        e.dst = into;
                    }
                    self.chains[into].edges.push((target, dst_edge));
                    if dst_chain != into && dst_chain != from {
                        self.chains[dst_chain].edges.push((into, dst_edge));
                    }
                }
                Some(current) => {
                    let moved = std::mem::take(&mut self.edges[dst_edge].jumps);
                    self.edges[current].jumps.extend(moved);
                }
            }
            if dst_chain != from {
                self.chains[dst_chain].remove_edge(from);
            }
        }
    }

    fn concat_chains(&self) -> Vec<usize> {
        let mut live: Vec<(f64, u64, usize)> = self
            .chains
            .iter()
            .enumerate()
            .filter(|(_, chain)| !chain.nodes.is_empty())
            .map(|(i, chain)| {
                let (mut size, mut count) = (0.0, 0.0);
                for &node in &chain.nodes {
                    size += self.nodes[node].size as f64;
                    count += self.nodes[node].count as f64;
                }
                (count / size, chain.id, i)
            })
            .collect();
        live.sort_by(|a, b| (-a.0).total_cmp(&-b.0).then(a.1.cmp(&b.1)));
        live.iter().flat_map(|&(.., chain)| self.chains[chain].nodes.iter().copied()).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::sort;
    use crate::{Edge, NodeId};

    fn graph(edges: &[(usize, usize, u64)]) -> Vec<Edge> {
        edges
            .iter()
            .map(|&(from, to, weight)| Edge {
                from: NodeId::from_usize_unchecked(from),
                to: NodeId::from_usize_unchecked(to),
                weight,
            })
            .collect()
    }

    fn indices(order: Vec<NodeId>) -> Vec<usize> {
        order.into_iter().map(NodeId::index).collect()
    }

    /// ld.lld 18's order for this graph: zero weights ignored, a node only
    /// in a self-call ordered last and cold.
    #[test]
    fn matches_lld() {
        let sizes = [16, 300, 64, 1000, 4, 100, 5000, 1];
        let edges =
            graph(&[(7, 7, 1000), (3, 6, 100), (1, 2, 5), (2, 1, 7), (4, 5, 1000), (5, 0, 900), (0, 3, 10), (6, 6, 3)]);
        assert_eq!(indices(sort(&sizes, &edges)), [4, 5, 0, 3, 6, 2, 1, 7]);
        assert_eq!(indices(crate::sort(&sizes, &edges)), [7, 4, 5, 0, 1, 2, 3, 6]);
    }

    #[test]
    fn zero_weight_calls_are_left_out() {
        assert!(sort(&[1, 1], &graph(&[(0, 1, 0)])).is_empty());
    }
}

#[cfg(test)]
mod construction_bench {
    use super::CdSort;
    use std::{hint::black_box, time::Instant};

    #[test]
    #[ignore = "component performance diagnostic"]
    fn measure() {
        for (case, n, repeats, iterations) in
            [("fan", 4096, 1, 20), ("duplicates", 512, 32, 20), ("chain", 4096, 1, 50), ("tiny", 16, 1, 2000)]
        {
            let sizes = vec![64; n];
            let counts = vec![100; n];
            let calls: Vec<_> = (1..n)
                .flat_map(|to| (0..repeats).map(move |_| (if case == "chain" { to - 1 } else { 0 }, to, 100, 32)))
                .collect();
            let start = Instant::now();
            for _ in 0..iterations {
                black_box(CdSort::new(black_box(&sizes), black_box(&counts), black_box(&calls)));
            }
            println!(
                "BENCH {{\"case\":\"{case}\",\"iterations\":{iterations},\"nodes\":{n},\"calls\":{},\"ns\":{}}}",
                calls.len(),
                start.elapsed().as_nanos()
            );
        }
    }
}
