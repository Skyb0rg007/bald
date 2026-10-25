// Vector-based C3 reference retained for exact-order differential tests.
use bald_call_graph_sort::{Edge, NodeId};

const MAX_CLUSTER_SIZE: u64 = 1024 * 1024;

/// How much density a merge may cost, as a divisor of the parts' density.
const MAX_DENSITY_DEGRADATION: f64 = 8.0;

struct Cluster {
    members: Vec<NodeId>,
    size: u64,
    weight: u64,
    /// The heaviest single call into this cluster's first section, and where
    /// it came from.
    best_pred: Option<(NodeId, u64)>,
    /// The incoming weight this section had before any merging, which is
    /// what "a real share" is measured against.
    initial_weight: u64,
    /// Merged away — its members now live in another cluster.
    merged: bool,
}

impl Cluster {
    fn density(&self) -> f64 {
        density(self.weight, self.size)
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
        .map(|&size| Cluster {
            members: Vec::new(),
            size,
            weight: 0,
            best_pred: None,
            initial_weight: 0,
            merged: true,
        })
        .collect();
    // Only the nodes the graph mentions take part.
    for edge in edges {
        for node in [edge.from, edge.to] {
            let c = &mut clusters[node.index()];
            if c.merged {
                c.merged = false;
                c.members.push(node);
            }
        }
    }
    for edge in edges {
        // As in lld, a self-call adds to the section's weight (its density)
        // but is no candidate predecessor.
        let to = &mut clusters[edge.to.index()];
        to.weight = to.weight.saturating_add(edge.weight);
        if edge.from == edge.to || edge.weight == 0 {
            continue;
        }
        if to.best_pred.is_none_or(|(_, w)| edge.weight > w) {
            to.best_pred = Some((edge.from, edge.weight));
        }
    }
    for c in &mut clusters {
        c.initial_weight = c.weight;
    }

    // Union-find over cluster leaders: a merged cluster's members move, and
    // every later edge into one of them means the cluster it joined.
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
        if u128::from(weight) * 10 <= u128::from(clusters[node.index()].initial_weight) {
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
        let moved = std::mem::take(&mut clusters[this.index()].members);
        let target = &mut clusters[pred.index()];
        target.members.extend(moved);
        target.size = size;
        target.weight = weight_sum;
        clusters[this.index()].merged = true;
        clusters[this.index()].size = 0;
        clusters[this.index()].weight = 0;
        leader[this.index()] = pred;
    }

    let mut live: Vec<NodeId> = (0..clusters.len())
        .map(NodeId::from_usize_unchecked)
        // lld orders only clusters with bytes in them.
        .filter(|&node| !clusters[node.index()].merged && clusters[node.index()].size > 0)
        .collect();
    sort_densest_first(&clusters, &mut live);
    let mut out = Vec::new();
    for c in live {
        out.extend_from_slice(&clusters[c.index()].members);
    }
    out
}
