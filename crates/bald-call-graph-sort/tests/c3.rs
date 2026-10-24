mod reference;

use bald_call_graph_sort::{Edge, NodeId, sort};

fn node(i: usize) -> NodeId {
    NodeId::from_usize_unchecked(i)
}

#[test]
fn exact_order_matches_vector_reference() {
    let mut state = 0xa7b8c9d0e1f23456u64;
    let mut random = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for n in [0, 1, 2, 3, 7, 32, 127, 512] {
        for _ in 0..100 {
            let sizes: Vec<_> = (0..n)
                .map(|_| match random() % 8 {
                    0 => 0,
                    1 => 1024 * 1024,
                    2 => u64::MAX,
                    _ => random() % 1024,
                })
                .collect();
            let edges: Vec<_> = (0..n * 4)
                .map(|_| Edge {
                    from: node(random() as usize % n),
                    to: node(random() as usize % n),
                    weight: match random() % 4 {
                        0 => 0,
                        1 => u64::MAX,
                        _ => random() % 1024,
                    },
                })
                .collect();
            assert_eq!(sort(&sizes, &edges), reference::sort(&sizes, &edges));
        }
    }
}

#[test]
fn repeated_prepend_and_append_preserve_every_member() {
    for n in [2, 127, 4096] {
        let sizes = vec![1; n];
        for reverse in [false, true] {
            let edges: Vec<_> = (1..n)
                .map(|i| Edge {
                    from: node(if reverse { i } else { i - 1 }),
                    to: node(if reverse { i - 1 } else { i }),
                    weight: i as u64 + 1,
                })
                .collect();
            assert_eq!(sort(&sizes, &edges), reference::sort(&sizes, &edges));
        }
    }
}

#[test]
fn rounded_density_ties_and_saturating_merges_match_reference() {
    let mut state = 0x0078_324a_bc91_u64;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for count in [2, 3, 7, 32, 257] {
        for _ in 0..100 {
            let sizes: Vec<_> = (0..count)
                .map(|_| match next() % 6 {
                    0 => 0,
                    1 => 1,
                    2 => 1024 * 1024,
                    3 => (1u64 << 53) + next() % 64,
                    4 => u64::MAX - next() % 64,
                    _ => next() % 1024,
                })
                .collect();
            let edges: Vec<_> = (0..count * 4)
                .map(|_| Edge {
                    from: node(next() as usize % count),
                    to: node(next() as usize % count),
                    weight: match next() % 5 {
                        0 => 0,
                        1 => u64::MAX - next() % 64,
                        2 => (1u64 << 53) + next() % 64,
                        3 => next() % 1024,
                        _ => next(),
                    },
                })
                .collect();
            assert_eq!(sort(&sizes, &edges), reference::sort(&sizes, &edges));
        }
    }
    // Distinct integer ratios can round to equal f64 densities: node-index
    // tie ordering must remain exactly as in the uncached comparator.
    for count in [32, 257, 4096] {
        let sizes = vec![1u64 << 53; count];
        let edges: Vec<_> = (0..count)
            .map(|i| Edge {
                from: node(i),
                to: node(i),
                weight: (1u64 << 53) + (i % 2) as u64,
            })
            .collect();
        assert_eq!(sort(&sizes, &edges), reference::sort(&sizes, &edges));
    }
}
