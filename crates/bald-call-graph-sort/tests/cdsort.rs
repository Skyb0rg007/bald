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
