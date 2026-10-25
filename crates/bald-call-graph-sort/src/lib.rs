//! Call-Chain Clustering: order text sections so that functions which call
//! each other end up on the same pages.
//!
//! The heuristic is C³, from "Optimizing Function Placement for Large-Scale
//! Data-Center Applications" (Ottoni & Maher), which is what lld's
//! `--call-graph-profile-sort` implements and where the two constants below
//! come from. Each section starts as its own cluster; a cluster is merged
//! into its heaviest caller's cluster when the merge is both plausible (the
//! edge carries a real share of the callee's incoming weight) and not
//! ruinous (the combined cluster's density stays within a factor of the
//! parts'). The clusters are then emitted densest first, so the hottest
//! chains lead the section.
//!
//! The linker supplies the graph — from `.llvm.call-graph-profile` sections
//! or a `--call-graph-ordering-file` — and gets back an order over the same
//! node indices. Nothing here knows what a section is.

pub mod cdsort;

use std::num::NonZeroU64;

/// One call, with its measured count.
#[derive(Clone, Copy)]
pub struct Edge {
    pub from: NodeId,
    pub to: NodeId,
    pub weight: u64,
}

const _: [(); 16] = [(); std::mem::size_of::<Edge>()];

/// Index in the compact graph passed to the clustering algorithm.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NodeId(u32);

impl NodeId {
    /// Construct after the graph's node count has been validated.
    #[inline]
    pub const fn from_usize_unchecked(value: usize) -> Self {
        debug_assert!(value <= u32::MAX as usize);
        Self(value as u32)
    }

    #[inline]
    pub const fn index(self) -> usize {
        self.0 as usize
    }
}

const _: [(); std::mem::size_of::<u32>()] = [(); std::mem::size_of::<NodeId>()];

/// A cluster stops growing here: past a megabyte the pages it spans stop
/// being a locality argument.
const MAX_CLUSTER_SIZE: u64 = 1024 * 1024;

/// How much density a merge may cost, as a divisor of the parts' density.
const MAX_DENSITY_DEGRADATION: f64 = 8.0;

struct Cluster {
    // Intrusive member list, headed by the leader's node. A tail points to
    // itself. Concatenation touches only the old tail and the leader, so a
    // growing callee chain never copies its members into successive callers.
    next: NodeId,
    tail: NodeId,
    size: u64,
    weight: u64,
    /// The heaviest single call into this cluster's first section, and where
    /// it came from.
    // A candidate edge always has positive weight; its niche pays for the
    // cached density without growing the 64-byte cluster on 64-bit hosts.
    best_pred: Option<(NodeId, NonZeroU64)>,
    density: f64,
    /// The incoming weight this section had before any merging, which is
    /// what "a real share" is measured against.
    initial_weight: u64,
    /// Merged away — its members now live in another cluster.
    merged: bool,
}

impl Cluster {
    fn density(&self) -> f64 {
        self.density
    }
}

fn density(weight: u64, size: u64) -> f64 {
    if size == 0 {
        return 0.0;
    }
    weight as f64 / size as f64
}

/// Sort `nodes` densest cluster first, ties by node index.
fn sort_densest_first(clusters: &[Cluster], nodes: &mut [NodeId]) {
    nodes.sort_by(|&a, &b| {
        clusters[b.index()]
            .density()
            .total_cmp(&clusters[a.index()].density())
            .then(a.cmp(&b))
    });
}

/// Order `sizes.len()` nodes by the call graph. Returns the node indices of
/// everything the graph mentions, hottest chain first; a node with no edges
/// is not in the result, and the caller leaves it where it was.
pub fn sort(sizes: &[u64], edges: &[Edge]) -> Vec<NodeId> {
    if edges.is_empty() {
        return Vec::new();
    }
    debug_assert!(u32::try_from(sizes.len()).is_ok());
    let mut clusters: Vec<Cluster> = sizes
        .iter()
        .enumerate()
        .map(|(i, &size)| Cluster {
            next: NodeId::from_usize_unchecked(i),
            tail: NodeId::from_usize_unchecked(i),
            size,
            weight: 0,
            best_pred: None,
            density: 0.0,
            initial_weight: 0,
            merged: true,
        })
        .collect();
    // Only the nodes the graph mentions take part.
    for edge in edges {
        for node in [edge.from, edge.to] {
            clusters[node.index()].merged = false;
        }
        // As in lld, a self-call adds to the section's weight (its density)
        // but is no candidate predecessor.
        let to = &mut clusters[edge.to.index()];
        to.weight = to.weight.saturating_add(edge.weight);
        if edge.from == edge.to {
            continue;
        }
        let Some(weight) = NonZeroU64::new(edge.weight) else {
            continue;
        };
        if to.best_pred.is_none_or(|(_, w)| weight > w) {
            to.best_pred = Some((edge.from, weight));
        }
    }
    for c in &mut clusters {
        c.initial_weight = c.weight;
        if !c.merged {
            c.density = density(c.weight, c.size);
        }
    }

    // Union-find over cluster leaders: every later edge into a merged member
    // means the cluster it joined.
    let mut leader: Vec<NodeId> = (0..clusters.len())
        .map(NodeId::from_usize_unchecked)
        .collect();
    fn find(leader: &mut [NodeId], mut node: NodeId) -> NodeId {
        while leader[node.index()] != node {
            leader[node.index()] = leader[leader[node.index()].index()];
            node = leader[node.index()];
        }
        node
    }

    // Densest first, so a hot callee gets to pick its caller before a cold
    // one drags it away.
    let mut order: Vec<NodeId> = (0..clusters.len())
        .map(NodeId::from_usize_unchecked)
        .filter(|&node| !clusters[node.index()].merged)
        .collect();
    sort_densest_first(&clusters, &mut order);

    for &node in &order {
        let this = find(&mut leader, node);
        let Some((pred, weight)) = clusters[node.index()].best_pred else {
            continue;
        };
        let pred = find(&mut leader, pred);
        if pred == this {
            continue;
        }
        // A call that accounts for a tenth of what reaches this section is
        // not what the section is for.
        if u128::from(weight.get()) * 10 <= u128::from(clusters[node.index()].initial_weight) {
            continue;
        }
        let (size, weight_sum) = (
            clusters[pred.index()]
                .size
                .saturating_add(clusters[this.index()].size),
            clusters[pred.index()]
                .weight
                .saturating_add(clusters[this.index()].weight),
        );
        if size > MAX_CLUSTER_SIZE {
            continue;
        }
        // Measured against the caller's cluster, as lld measures it.
        let new_density = density(weight_sum, size);
        if new_density < clusters[pred.index()].density() / MAX_DENSITY_DEGRADATION {
            continue;
        }
        let tail = clusters[pred.index()].tail;
        clusters[tail.index()].next = this;
        let tail = clusters[this.index()].tail;
        let target = &mut clusters[pred.index()];
        target.tail = tail;
        target.size = size;
        target.weight = weight_sum;
        target.density = new_density;
        clusters[this.index()].density = 0.0;
        clusters[this.index()].merged = true;
        clusters[this.index()].size = 0;
        clusters[this.index()].weight = 0;
        leader[this.index()] = pred;
    }

    let mut out = Vec::with_capacity(order.len());
    // Every surviving leader was a participating node. Reuse that list rather
    // than allocating another and scanning even the untouched clusters. Its
    // density order also leaves unchanged leaders in runs for the final sort.
    // lld orders only clusters with bytes in them.
    order.retain(|&node| !clusters[node.index()].merged && clusters[node.index()].size > 0);
    sort_densest_first(&clusters, &mut order);
    for mut node in order {
        loop {
            out.push(node);
            let next = clusters[node.index()].next;
            if next == node {
                break;
            }
            node = next;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(target_pointer_width = "64")]
    fn density_cache_does_not_grow_cluster_records() {
        assert_eq!(std::mem::size_of::<Cluster>(), 64);
        assert_eq!(std::mem::size_of::<Option<(NodeId, u64)>>(), 24);
        assert_eq!(std::mem::size_of::<Option<(NodeId, NonZeroU64)>>(), 16);
    }

    fn node(value: usize) -> NodeId {
        NodeId::from_usize_unchecked(value)
    }

    fn ids(values: &[usize]) -> Vec<NodeId> {
        values.iter().map(|&value| node(value)).collect()
    }

    /// A chain a → b → c comes out in call order, whatever order the edges
    /// arrive in: the point of the heuristic is that the callee follows the
    /// caller onto the same page.
    #[test]
    fn a_hot_chain_comes_out_in_call_order() {
        let sizes = [100, 100, 100, 100];
        let edges = [
            Edge {
                from: node(1),
                to: node(2),
                weight: 50,
            },
            Edge {
                from: node(0),
                to: node(1),
                weight: 100,
            },
        ];
        assert_eq!(sort(&sizes, &edges), ids(&[0, 1, 2]));
    }

    /// A section nothing calls is not in the order at all — the caller
    /// leaves those where they were rather than moving them for no reason.
    #[test]
    fn untouched_sections_are_left_out() {
        let sizes = [10, 10, 10];
        let edges = [Edge {
            from: node(0),
            to: node(1),
            weight: 5,
        }];
        let order = sort(&sizes, &edges);
        assert!(!order.contains(&node(2)), "{order:?}");
        assert_eq!(order, ids(&[0, 1]));
    }

    /// Two independent chains: the hotter one leads, because it is the one
    /// worth the first pages.
    #[test]
    fn the_denser_chain_leads() {
        let sizes = [100, 100, 100, 100];
        let edges = [
            Edge {
                from: node(0),
                to: node(1),
                weight: 5,
            },
            Edge {
                from: node(2),
                to: node(3),
                weight: 5000,
            },
        ];
        assert_eq!(sort(&sizes, &edges), ids(&[2, 3, 0, 1]));
    }

    /// A cluster stops growing at a megabyte: past that the merge is not a
    /// locality argument any more.
    #[test]
    fn clusters_stop_at_the_size_limit() {
        let sizes = [MAX_CLUSTER_SIZE, MAX_CLUSTER_SIZE];
        let edges = [Edge {
            from: node(0),
            to: node(1),
            weight: 1000,
        }];
        let order = sort(&sizes, &edges);
        assert_eq!(order.len(), 2);
        // Both are still ordered, just not merged into one cluster.
        assert!(order.contains(&node(0)) && order.contains(&node(1)));
    }

    /// Weight into a section from many callers: the heaviest one wins the
    /// merge, the rest do not fight over it.
    #[test]
    fn the_heaviest_caller_takes_the_callee() {
        let sizes = [100, 100, 100];
        let edges = [
            Edge {
                from: node(0),
                to: node(2),
                weight: 10,
            },
            Edge {
                from: node(1),
                to: node(2),
                weight: 1000,
            },
        ];
        let order = sort(&sizes, &edges);
        let at = |n: usize| order.iter().position(|&x| x == node(n)).unwrap();
        assert_eq!(at(2), at(1) + 1, "{order:?}");
    }

    /// A self-call says nothing about placement and must not make a cluster
    /// of one look infinitely dense.
    #[test]
    fn a_self_edge_is_ignored() {
        let sizes = [100, 100];
        let edges = [
            Edge {
                from: node(0),
                to: node(0),
                weight: 10_000,
            },
            Edge {
                from: node(0),
                to: node(1),
                weight: 10,
            },
        ];
        assert_eq!(sort(&sizes, &edges), ids(&[0, 1]));
    }

    #[test]
    fn maximum_profile_weights_do_not_overflow() {
        let nodes = ids(&[0, 1, 2]);
        let edges = [
            Edge {
                from: nodes[0],
                to: nodes[1],
                weight: u64::MAX,
            },
            Edge {
                from: nodes[1],
                to: nodes[2],
                weight: u64::MAX,
            },
        ];
        assert_eq!(sort(&[16, 16, 16], &edges), nodes);
    }
}
