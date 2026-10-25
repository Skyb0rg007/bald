mod reference;

use bald_call_graph_sort::{Edge, NodeId, sort};

#[test]
fn survivor_reuse_preserves_order_for_random_profiles() {
    let mut state = 0x1234_5678_abcd_ef01u64;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for count in [0, 1, 2, 8, 32, 257, 1024] {
        for case in 0..32 {
            let sizes: Vec<_> = (0..count)
                .map(|_| match next() % 8 {
                    0 => 0,
                    1 => u64::MAX,
                    2 => 1 << 20,
                    _ => 1 + next() % 1024,
                })
                .collect();
            let mut edges = Vec::new();
            for _ in 0..count * 4 {
                // Sparse cases leave most clusters untouched; dense cases
                // exercise merges, ties, zero sizes and saturated weights.
                let domain = if case % 2 == 0 { count.min(8) } else { count };
                let from = NodeId::from_usize_unchecked(next() as usize % domain);
                let to = NodeId::from_usize_unchecked(next() as usize % domain);
                let weight = match next() % 8 {
                    0 => 0,
                    1 => u64::MAX,
                    _ => next() % 32,
                };
                edges.push(Edge { from, to, weight });
            }
            assert_eq!(
                sort(&sizes, &edges),
                reference::sort(&sizes, &edges),
                "nodes={count} case={case}"
            );
        }
    }
}
