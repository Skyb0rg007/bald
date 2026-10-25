mod reference;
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
        let (next, reused) = update(&previous, &ids, &edges, &roots);
        let indices = ids.iter().copied().collect();
        let (old, old_reused) =
            reference::update_indexed(&previous, &ids, &edges, &roots, &indices);
        assert_eq!(reused, old_reused);
        assert_eq!(super::codec::encode(&next), super::codec::encode(&old));
        let mut expected = vec![false; n];
        let mut queue: Vec<_> = (0..n).filter(|&i| roots[i]).collect();
        while let Some(i) = queue.pop() {
            if !std::mem::replace(&mut expected[i], true) {
                queue.extend(&edges[i]);
            }
        }
        assert_eq!(next.iter().map(|n| n.live).collect::<Vec<_>>(), expected);
        // Exercise repeated additions, deletions and cycles through the
        // persistent representation, not only the in-memory update path.
        previous = super::codec::decode(&super::codec::encode(&next).unwrap()).unwrap();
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
#[ignore = "component performance measurement"]
fn graph_update_scaling() {
    graph_update_cases(&[32, 1024, 16_384, 65_536], true);
}

#[test]
fn graph_update_cones_preserve_liveness_and_reuse() {
    graph_update_cases(&[32, 1024, 16_384], false);
}

fn graph_update_cases(counts: &[usize], measure: bool) {
    use std::{hint::black_box, time::Instant};
    for &count in counts {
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
        for case in [
            "cold",
            "unchanged",
            "edit",
            "middle",
            "late",
            "all",
            "roots",
            "reordered",
        ] {
            let mut changed = edges.clone();
            let edited = matches!(case, "edit" | "middle" | "late");
            if edited {
                let root = match case {
                    "middle" => count / 64 * 32,
                    "late" => count - 32,
                    _ => 0,
                };
                changed[root].clear();
            }
            if case == "all" {
                for root in (0..count).step_by(32) {
                    changed[root].clear();
                }
            }
            let mut current_ids = ids.clone();
            let mut current_roots = roots.clone();
            if case == "roots" {
                current_roots[0] = false;
            }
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
            assert_eq!(
                live,
                if case == "all" {
                    count / 32
                } else if case == "roots" {
                    count - 32
                } else if edited {
                    count - 31
                } else {
                    count
                }
            );
            assert_eq!(
                reused,
                match case {
                    "cold" | "all" => 0,
                    "edit" | "middle" | "late" | "roots" => count - 32,
                    _ => count,
                }
            );
            if !measure {
                continue;
            }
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
            let elapsed = start.elapsed().as_nanos();
            let fingerprint = super::codec::encode(&nodes)
                .unwrap()
                .iter()
                .fold(0u64, |h, &b| h.wrapping_mul(31).wrapping_add(b.into()));
            println!(
                "BENCH {{\"case\":\"{count}-{case}\",\"iterations\":{iterations},\"ns\":{elapsed},\"live\":{live},\"reused\":{reused},\"fingerprint\":{fingerprint}}}"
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

#[test]
fn binary_snapshot_reuses_nodes_after_reopening_and_rejects_bad_payloads() {
    use bald_input_cache_state::{CacheHandles, open_for_output};
    use bald_input_storage::LinkStorage;
    use bald_relink_reuse::{Key, Session};
    let directory = tempfile::tempdir().unwrap();
    let storage = LinkStorage::new();
    let cache = open_for_output(
        &storage,
        &bald_env::CacheMode::Path(directory.path().join("cache")),
        &directory.path().join("output"),
        1,
        1,
        1,
        true,
    )
    .unwrap();
    let read = CacheHandles::new(Some(&cache)).recorder().read();
    let ids: Vec<_> = (0..5).map(|i| identity(b"saved-graph", i)).collect();
    let mut edges = [vec![1], vec![2], vec![1], vec![4], vec![]];
    let roots = [true, false, false, true, false];
    let open = || Session::open_proven(read, "graph-test").unwrap();
    let session = open();
    let cold = super::solve(Some(&session), "test", &ids, &edges, &roots);
    assert_eq!(cold.reused, 0);
    session.save_current();
    drop(session);
    let session = open();
    assert!(session.warm);
    let warm = super::solve(Some(&session), "test", &ids, &edges, &roots);
    assert_eq!(warm.reused, ids.len());
    assert_eq!(warm.live, cold.live);
    edges[0].clear();
    let changed = super::solve(Some(&session), "test", &ids, &edges, &roots);
    assert_eq!(changed.live, [true, false, false, true, true]);
    assert_eq!(changed.reused, 2);
    // Session entries are first-wins. Open a fresh recording generation before
    // injecting an invalid snapshot for the existing key.
    drop(session);
    let session = open();
    let mut key = Key::default();
    key.bytes(b"incremental-graph-v2");
    key.bytes(b"test");
    session.record(key.finish(), b"truncated or unknown snapshot");
    session.save_current();
    drop(session);
    let session = open();
    let bad = super::solve(Some(&session), "test", &ids, &edges, &roots);
    assert_eq!(bad.reused, 0);
    assert_eq!(bad.live, changed.live);
}
