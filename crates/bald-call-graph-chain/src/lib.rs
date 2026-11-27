#![forbid(unsafe_code)]
#[cfg(test)]
use bald_call_graph_sort::c3::DEFAULT_MAX_CLUSTER_SIZE;
use bald_call_graph_sort::{Edge, NodeId};

#[cfg(test)]
/// Every cluster is a contiguous path interval. Equal positive sizes and
/// nondecreasing incoming weights make a callee interval at least as dense
/// as its caller. Unique positive incoming edges pass the weight test, so
/// each complete path merges if its bytes fit the cap and sums do not
/// saturate. Independent paths then use C3's final density/head-index order.
/// All other graph shapes use the general clustering implementation.
fn order(sizes: &[u64], edges: &[Edge]) -> Option<Vec<NodeId>> {
    order_with_size(sizes, edges, DEFAULT_MAX_CLUSTER_SIZE)
}
/// Use the same target-specific cluster cap as the general C3 fallback.
pub fn order_with_size(sizes: &[u64], edges: &[Edge], max_cluster_size: u64) -> Option<Vec<NodeId>> {
    if edges.is_empty() || edges.len() >= sizes.len() {
        return None;
    }
    let mut next = vec![(u32::MAX, 0u64); sizes.len()];
    let mut incoming = vec![false; sizes.len()];
    for edge in edges {
        if edge.weight == 0 || next[edge.from.index()].0 != u32::MAX || incoming[edge.to.index()] {
            return None;
        }
        next[edge.from.index()] = (edge.to.index() as u32, edge.weight);
        incoming[edge.to.index()] = true;
    }
    let mut paths = Vec::new();
    let mut nodes = Vec::with_capacity(sizes.len());
    for head in (0..sizes.len()).filter(|&i| next[i].0 != u32::MAX && !incoming[i]) {
        let size = sizes[head];
        if size == 0 {
            return None;
        }
        let start = nodes.len();
        let (mut node, mut previous_weight, mut weight_sum) = (head, 0, 0u64);
        loop {
            if sizes[node] != size || nodes.len() > edges.len() + paths.len() {
                return None;
            }
            // Every node here is an edge's endpoint, so it fits a NodeId.
            nodes.push(NodeId::new(node as u32));
            let (to, weight) = next[node];
            if to == u32::MAX {
                break;
            }
            if weight < previous_weight {
                return None;
            }
            weight_sum = weight_sum.checked_add(weight)?;
            previous_weight = weight;
            node = to as usize;
        }
        let bytes = size.checked_mul((nodes.len() - start) as u64)?;
        if bytes > max_cluster_size {
            return None;
        }
        paths.push((weight_sum as f64 / bytes as f64, head, start..nodes.len()));
    }
    if nodes.len() != edges.len() + paths.len() {
        return None;
    } // Includes disconnected cycles.
    if paths.len() == 1 {
        return Some(nodes);
    }
    paths.sort_unstable_by(|a, b| b.0.total_cmp(&a.0).then(a.1.cmp(&b.1)));
    let mut result = Vec::with_capacity(nodes.len());
    for (_, _, range) in paths {
        result.extend_from_slice(&nodes[range]);
    }
    Some(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn edge(from: usize, to: usize, weight: u64) -> Edge {
        Edge::new(NodeId::try_from(from).unwrap(), NodeId::try_from(to).unwrap(), weight)
    }
    #[test]
    fn permuted_monotone_chains_match_full_c3() {
        let mut seed = 17u64;
        for length in 2..=20 {
            for _ in 0..100 {
                let mut nodes: Vec<_> = (0..length).collect();
                let mut shuffle = |values: &mut [_]| {
                    for i in (1..values.len()).rev() {
                        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                        values.swap(i, seed as usize % (i + 1));
                    }
                };
                shuffle(&mut nodes);
                let mut edges: Vec<_> =
                    nodes.windows(2).enumerate().map(|(i, pair)| edge(pair[0], pair[1], (i / 3 + 1) as u64)).collect();
                // Different edge orders must not affect the inferred chain.
                edges.reverse();
                let sizes = vec![16; length + 2]; // Unprofiled nodes stay absent.
                let fast = order(&sizes, &edges).expect("accepted monotone path");
                assert_eq!(fast, bald_call_graph_sort::c3::sort(&sizes, &edges));
                assert_eq!(fast.iter().map(|node| node.index()).collect::<Vec<_>>(), nodes);
            }
        }
    }
    #[test]
    fn disjoint_paths_match_full_c3_density_and_ties() {
        let mut seed = 29u64;
        for length in 4..=25 {
            for _ in 0..100 {
                let mut nodes: Vec<_> = (0..length).collect();
                for i in (1..nodes.len()).rev() {
                    seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                    nodes.swap(i, seed as usize % (i + 1));
                }
                let mut sizes = vec![16; length + 2];
                let mut edges = Vec::new();
                for (ci, component) in nodes.chunks(3).enumerate() {
                    for &node in component {
                        sizes[node] = 16 * (ci as u64 % 3 + 1);
                    }
                    for (i, pair) in component.windows(2).enumerate() {
                        edges.push(edge(pair[0], pair[1], (i as u64 + 1) * (ci as u64 % 3 + 1)));
                    }
                }
                edges.reverse();
                assert_eq!(
                    order(&sizes, &edges).expect("accepted path forest"),
                    bald_call_graph_sort::c3::sort(&sizes, &edges)
                );
            }
        }
    }
    #[test]
    fn other_graphs_and_saturation_use_full_c3() {
        for edges in [
            vec![edge(0, 1, 1), edge(0, 2, 2)], // Branch.
            vec![edge(0, 2, 1), edge(1, 2, 2)], // Join.
            vec![edge(0, 1, 1), edge(1, 0, 2)], // Cycle.
            vec![edge(0, 1, 1), edge(0, 1, 1)], // Duplicate edge.
            vec![edge(0, 1, 1), edge(1, 2, 0)], // Zero-weight edge.
            vec![edge(0, 1, 2), edge(1, 2, 1)], // Decreasing weight.
            vec![edge(0, 1, u64::MAX), edge(1, 2, u64::MAX)],
        ] {
            assert!(order(&[16; 4], &edges).is_none());
        }
        assert!(order(&[16, 32], &[edge(0, 1, 1)]).is_none());
        assert!(order(&[0, 0], &[edge(0, 1, 1)]).is_none());
        assert!(order(&[DEFAULT_MAX_CLUSTER_SIZE; 2], &[edge(0, 1, 1)]).is_none());
        assert!(
            order_with_size(&[12; 2000], &(0..1999).map(|i| edge(i, i + 1, i as u64 + 10)).collect::<Vec<_>>(), 16384)
                .is_none()
        );
    }
}
