use super::{identity, update};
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
        for case in ["cold", "unchanged", "edit"] {
            let mut changed = edges.clone();
            if case == "edit" {
                changed[0].clear();
            }
            let old = if case == "cold" { &[][..] } else { &previous };
            let (nodes, reused) = update(old, &ids, &changed, &roots);
            let live = nodes.iter().filter(|n| n.live).count();
            assert_eq!(live, if case == "edit" { count - 31 } else { count });
            assert_eq!(
                reused,
                match case {
                    "cold" => 0,
                    "unchanged" => count,
                    _ => count - 32,
                }
            );
            let iterations = if count >= 65_536 { 5 } else { 20 };
            let start = Instant::now();
            for _ in 0..iterations {
                black_box(update(
                    black_box(old),
                    black_box(&ids),
                    black_box(&changed),
                    black_box(&roots),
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
