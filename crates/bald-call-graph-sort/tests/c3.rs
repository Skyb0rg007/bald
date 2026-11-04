use bald_call_graph_sort::{Edge, MAX_CLUSTER_SIZE, NodeId, sort, sort_with_size};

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
    let edges = [Edge { from: node(1), to: node(2), weight: 50 }, Edge { from: node(0), to: node(1), weight: 100 }];
    assert_eq!(sort(&sizes, &edges), ids(&[0, 1, 2]));
}

/// A section nothing calls is not in the order at all — the caller
/// leaves those where they were rather than moving them for no reason.
#[test]
fn untouched_sections_are_left_out() {
    let sizes = [10, 10, 10];
    let edges = [Edge { from: node(0), to: node(1), weight: 5 }];
    let order = sort(&sizes, &edges);
    assert!(!order.contains(&node(2)), "{order:?}");
    assert_eq!(order, ids(&[0, 1]));
}

/// Two independent chains: the hotter one leads, because it is the one
/// worth the first pages.
#[test]
fn the_denser_chain_leads() {
    let sizes = [100, 100, 100, 100];
    let edges = [Edge { from: node(0), to: node(1), weight: 5 }, Edge { from: node(2), to: node(3), weight: 5000 }];
    assert_eq!(sort(&sizes, &edges), ids(&[2, 3, 0, 1]));
}

/// A cluster stops growing at a megabyte: past that the merge is not a
/// locality argument any more.
#[test]
fn clusters_stop_at_the_size_limit() {
    let sizes = [MAX_CLUSTER_SIZE, MAX_CLUSTER_SIZE];
    let edges = [Edge { from: node(0), to: node(1), weight: 1000 }];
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
    let edges = [Edge { from: node(0), to: node(2), weight: 10 }, Edge { from: node(1), to: node(2), weight: 1000 }];
    let order = sort(&sizes, &edges);
    let at = |n: usize| order.iter().position(|&x| x == node(n)).unwrap();
    assert_eq!(at(2), at(1) + 1, "{order:?}");
}

/// A self-call says nothing about placement and must not make a cluster
/// of one look infinitely dense.
#[test]
fn a_self_edge_is_ignored() {
    let sizes = [100, 100];
    let edges = [Edge { from: node(0), to: node(0), weight: 10_000 }, Edge { from: node(0), to: node(1), weight: 10 }];
    assert_eq!(sort(&sizes, &edges), ids(&[0, 1]));
}

#[test]
fn maximum_profile_weights_do_not_overflow() {
    let nodes = ids(&[0, 1, 2]);
    let edges = [
        Edge { from: nodes[0], to: nodes[1], weight: u64::MAX },
        Edge { from: nodes[1], to: nodes[2], weight: u64::MAX },
    ];
    assert_eq!(sort(&[16, 16, 16], &edges), nodes);
}

#[test]
fn macho_page_cap_preserves_the_default_and_splits_long_chains() {
    let sizes = vec![12; 2000];
    let edges: Vec<_> = (0..1999).map(|i| Edge { from: node(i), to: node(i + 1), weight: i as u64 + 10 }).collect();
    assert_eq!(sort(&sizes, &edges)[0], node(0));
    assert_eq!(sort_with_size(&sizes, &edges, 16384)[0], node(635));
}
