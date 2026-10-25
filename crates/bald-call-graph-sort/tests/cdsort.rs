mod cdsort_reference;

use bald_call_graph_sort::{Edge, NodeId, cdsort};

#[test]
fn complete_cache_directed_orders_match_frozen_reference() {
    let mut state = 0x123456789abcdef0u64;
    let mut random = || {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        state >> 32
    };
    for n in [0, 1, 2, 3, 17, 64, 127, 256] {
        for case in 0..50 {
            let sizes: Vec<_> = (0..n)
                .map(|_| match random() % 8 {
                    0 => 0,
                    1 => u64::MAX,
                    _ => random() % 4096,
                })
                .collect();
            let edges: Vec<_> = (0..n * 4)
                .map(|_| Edge {
                    from: NodeId::from_usize_unchecked(random() as usize % n),
                    to: NodeId::from_usize_unchecked(random() as usize % n),
                    weight: match random() % 5 {
                        0 => 0,
                        1 => u64::MAX,
                        _ => random() % 65536,
                    },
                })
                .collect();
            assert_eq!(
                cdsort::sort(&sizes, &edges),
                cdsort_reference::sort(&sizes, &edges),
                "nodes={n} case={case}"
            );
        }
    }
}

#[test]
fn forward_reverse_and_duplicate_chains_preserve_merge_order() {
    for n in [2, 17, 257, 4096] {
        let sizes: Vec<_> = (0..n).map(|i| 16 + (i * 37 % 512) as u64).collect();
        for reverse in [false, true] {
            for duplicates in [1, 3] {
                let mut edges = Vec::new();
                for i in 1..n {
                    for j in 0..duplicates {
                        let (from, to) = if reverse { (i, i - 1) } else { (i - 1, i) };
                        edges.push(Edge {
                            from: NodeId::from_usize_unchecked(from),
                            to: NodeId::from_usize_unchecked(to),
                            weight: (i + j) as u64 + 1,
                        });
                    }
                }
                assert_eq!(
                    cdsort::sort(&sizes, &edges),
                    cdsort_reference::sort(&sizes, &edges)
                );
            }
        }
    }
}

#[test]
fn self_only_profiles_preserve_first_encounter_order_and_ignore_zero_edges() {
    let sizes = [1, 1, u64::MAX, 1, 1, 17, 1, 0];
    let edge = |from, to, weight| Edge {
        from: NodeId::from_usize_unchecked(from),
        to: NodeId::from_usize_unchecked(to),
        weight,
    };
    let edges = [
        edge(7, 7, 100),
        edge(0, 1, 0),
        edge(2, 2, 9),
        edge(7, 7, 1),
        edge(5, 5, 50),
        edge(2, 2, 3),
    ];
    let actual = cdsort::sort(&sizes, &edges);
    assert_eq!(actual, cdsort_reference::sort(&sizes, &edges));
    assert_eq!(
        actual.into_iter().map(NodeId::index).collect::<Vec<_>>(),
        [7, 2, 5]
    );
}

#[test]
fn high_degree_reverse_and_duplicate_calls_keep_reference_edge_order() {
    for n in [15, 16, 17, 128, 257] {
        let sizes: Vec<_> = (0..n).map(|i| 1 + (i * 37 % 512) as u64).collect();
        let mut edges = Vec::new();
        for to in 1..n {
            for (from, to) in [(0, to), (to, 0), (to - 1, to), (0, to)] {
                edges.push(Edge {
                    from: NodeId::from_usize_unchecked(from),
                    to: NodeId::from_usize_unchecked(to),
                    weight: (from + to) as u64 + 1,
                });
            }
        }
        assert_eq!(
            cdsort::sort(&sizes, &edges),
            cdsort_reference::sort(&sizes, &edges)
        );
    }
}
