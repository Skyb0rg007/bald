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
