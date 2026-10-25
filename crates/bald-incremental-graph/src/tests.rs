use super::{identity, update};

#[test]
fn serialized_legacy_identities_reuse_unchanged_nodes() {
    let old_ids: Vec<_> = (0..4)
        .map(|i| {
            let mut key = bald_relink_reuse::Key::default();
            key.bytes(b"legacy/object.o");
            key.word(i);
            key.finish()
        })
        .collect();
    let edges = [vec![1, 1], vec![2], vec![1], vec![]];
    let roots = [true, false, false, false];
    let (old, _) = update(&[], &old_ids, &edges, &roots);
    let bytes = serde_json::to_vec(&old).unwrap();
    let restored: Vec<super::Node> = serde_json::from_slice(&bytes).unwrap();
    let ids: Vec<_> = (0..4).map(|i| identity(b"legacy/object.o", i)).collect();
    let (next, reused) = update(&restored, &ids, &edges, &roots);
    assert_eq!(reused, 4);
    assert_eq!(serde_json::to_vec(&next).unwrap(), bytes);
    assert_eq!(
        next.iter().map(|node| node.live).collect::<Vec<_>>(),
        [true, true, true, false]
    );
}

#[test]
fn deletions_collect_cycles_and_preserve_independent_nodes() {
    let ids: Vec<_> = (0..5).map(|i| identity(b"unit", i)).collect();
    let roots = [true, false, false, true, false];
    let edges = vec![vec![1], vec![2], vec![1], vec![4], vec![]];
    let (old, _) = update(&[], &ids, &edges, &roots);
    let mut changed = edges.clone();
    changed[0].clear();
    let (next, reused) = update(&old, &ids, &changed, &roots);
    assert_eq!(
        next.iter().map(|n| n.live).collect::<Vec<_>>(),
        [true, false, false, true, true]
    );
    assert_eq!(reused, 2);
    let (again, _) = update(&next, &ids, &edges, &roots);
    assert!(again.iter().all(|n| n.live));
}
#[test]
fn repeated_graph_and_root_edits_match_a_fresh_walk() {
    let mut seed = 41u64;
    let mut random = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed as usize
    };
    let mut previous = Vec::new();
    for _ in 0..500 {
        let n = 2 + random() % 30;
        let ids: Vec<_> = (0..n).map(|i| identity(b"unit", i)).collect();
        let roots: Vec<_> = (0..n).map(|_| random() % 7 == 0).collect();
        let edges: Vec<Vec<usize>> = (0..n)
            .map(|_| (0..random() % 4).map(|_| random() % n).collect())
            .collect();
        let (next, _) = update(&previous, &ids, &edges, &roots);
        let mut expected = vec![false; n];
        let mut queue: Vec<_> = (0..n).filter(|&i| roots[i]).collect();
        while let Some(i) = queue.pop() {
            if !std::mem::replace(&mut expected[i], true) {
                queue.extend(&edges[i]);
            }
        }
        assert_eq!(next.iter().map(|n| n.live).collect::<Vec<_>>(), expected);
        previous = next;
    }
}
#[test]
fn node_reordering_and_removed_bridges_preserve_identity() {
    let ids: Vec<_> = (0..4).map(|i| identity(b"unit", i)).collect();
    let (old, _) = update(
        &[],
        &ids,
        &[vec![1], vec![2], vec![], vec![]],
        &[true, false, false, true],
    );
    let (next, reused) = update(
        &old,
        &[ids[3], ids[2], ids[0]],
        &[vec![], vec![], vec![]],
        &[true, false, true],
    );
    assert_eq!(
        next.iter().map(|n| n.live).collect::<Vec<_>>(),
        [true, false, true]
    );
    assert_eq!(reused, 1);
}

/// Measures reachability-state updates, including ID indexing, graph copies,
/// dirty-cone discovery and destruction, with input construction untimed.
#[test]
#[ignore]
fn graph_update_scaling() {
    use std::{hint::black_box, time::Instant};
    for count in [1024, 16_384, 65_536] {
        let ids: Vec<_> = (0..count)
            .map(|i| identity(b"graph-benchmark", i))
            .collect();
        // Independent 32-node chains with some back edges form cyclic cones.
        let edges: Vec<Vec<usize>> = (0..count)
            .map(|i| {
                let mut out = Vec::new();
                if i % 32 != 31 {
                    out.push(i + 1);
                }
                if i % 4 == 3 {
                    out.push(i - 3);
                }
                out
            })
            .collect();
        let roots: Vec<_> = (0..count).map(|i| i % 32 == 0).collect();
        let (previous, _) = update(&[], &ids, &edges, &roots);
        for case in ["cold", "unchanged", "edit", "middle", "late", "reordered"] {
            let mut changed = edges.clone();
            let edited = matches!(case, "edit" | "middle" | "late");
            if edited {
                let root = match case {
                    "middle" => count / 2,
                    "late" => count - 32,
                    _ => 0,
                };
                changed[root].clear();
            }
            let mut current_ids = ids.clone();
            let mut current_roots = roots.clone();
            if case == "reordered" {
                current_ids.reverse();
                current_roots.reverse();
                changed = edges
                    .iter()
                    .rev()
                    .map(|out| out.iter().map(|&j| count - 1 - j).collect())
                    .collect();
            }
            let old = if case == "cold" { &[][..] } else { &previous };
            let (nodes, reused) = update(old, &current_ids, &changed, &current_roots);
            let live = nodes.iter().filter(|n| n.live).count();
            assert_eq!(live, if edited { count - 31 } else { count });
            assert_eq!(
                reused,
                match case {
                    "cold" => 0,
                    "edit" | "middle" | "late" => count - 32,
                    _ => count,
                }
            );
            let iterations = if count >= 65_536 { 5 } else { 20 };
            let start = Instant::now();
            for _ in 0..iterations {
                black_box(update(
                    black_box(old),
                    black_box(&current_ids),
                    black_box(&changed),
                    black_box(&current_roots),
                ));
            }
            println!(
                "nodes={count} case={case} iterations={iterations} live={live} reused={reused} ns={}",
                start.elapsed().as_nanos()
            );
        }
    }
}

#[test]
fn duplicate_current_ids_disable_reuse_and_repeated_updates_keep_bytes() {
    let ids: Vec<_> = (0..3).map(|i| identity(b"duplicates", i)).collect();
    let (old, _) = update(
        &[],
        &ids,
        &[vec![1], vec![2], vec![]],
        &[true, false, false],
    );
    let duplicated = [ids[0], ids[0], ids[2]];
    let edges = [vec![1], vec![], vec![]];
    let roots = [true, false, false];
    let (next, reused) = update(&old, &duplicated, &edges, &roots);
    assert_eq!(reused, 0);
    assert_eq!(
        next.iter().map(|n| n.live).collect::<Vec<_>>(),
        [true, true, false]
    );
    let expected = serde_json::to_vec(&next).unwrap();
    for _ in 0..32 {
        let (again, reused) = update(&old, &duplicated, &edges, &roots);
        assert_eq!(reused, 0);
        assert_eq!(serde_json::to_vec(&again).unwrap(), expected);
    }
}

#[test]
fn unchanged_graph_reuses_identity_state_across_order_and_edge_duplicates() {
    let ids: Vec<_> = (0..4).map(|i| identity(b"unchanged", i)).collect();
    let (old, _) = update(
        &[],
        &ids,
        &[vec![1, 2], vec![0], vec![], vec![]],
        &[true, false, false, false],
    );
    let (next, reused) = update(
        &old,
        &[ids[3], ids[2], ids[1], ids[0]],
        &[vec![], vec![], vec![3], vec![1, 2, 1]],
        &[false, false, false, true],
    );
    assert_eq!(reused, 4);
    assert_eq!(
        next.iter().map(|n| n.live).collect::<Vec<_>>(),
        [false, true, true, true]
    );
    assert_eq!(next[3].edges, old[0].edges);
    let mut stale = old;
    stale[0].live = false;
    let (next, reused) = update(
        &stale,
        &ids,
        &[vec![1, 2], vec![0], vec![], vec![]],
        &[true, false, false, false],
    );
    assert_eq!(reused, 4);
    assert!(next[0].live);
}

#[test]
fn cold_graphs_walk_disconnected_cycles_and_duplicate_ids() {
    let id = identity(b"cold", 0);
    let ids = [id; 6];
    let edges = [vec![1, 1], vec![0, 2], vec![], vec![4], vec![3], vec![5]];
    let (nodes, reused) = update(
        &[],
        &ids,
        &edges,
        &[true, false, false, false, false, false],
    );
    assert_eq!(reused, 0);
    assert_eq!(
        nodes.iter().map(|n| n.live).collect::<Vec<_>>(),
        [true, true, true, false, false, false]
    );
    let (empty, reused) = update(&[], &[], &[], &[]);
    assert_eq!(reused, 0);
    assert!(empty.is_empty());
}

#[test]
fn batched_identities_match_scalar_encoding_and_keep_section_offsets() {
    for length in [0, 1, 15, 16, 17, 31, 32, 64, 256, 4096] {
        let origin: Vec<_> = (0..length).map(|i| (i * 73 + i / 7) as u8).collect();
        for count in [0, 1, 2, 63, 64, 65, 4096] {
            let mut batch = vec![[0xff; 16]];
            super::append_identities(&mut batch, &origin, count);
            assert_eq!(batch.len(), count + 1);
            assert_eq!(batch[0], [0xff; 16]);
            for index in 0..count {
                assert_eq!(batch[index + 1], identity(&origin, index));
            }
        }
    }
    let inputs: [(&[u8], usize); 4] = [(b"a", 0), (b"b", 3), (b"c", 0), (b"b", 2)];
    let (ids, starts) = super::section_identities(inputs);
    assert_eq!(starts, [0, 0, 3, 3, 5]);
    assert_eq!(
        ids,
        inputs
            .into_iter()
            .flat_map(|(name, count)| (0..count).map(move |i| identity(name, i)))
            .collect::<Vec<_>>()
    );
}
