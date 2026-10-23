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
