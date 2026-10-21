use super::*;
use bald_env::CacheMode;
use bald_input_cache_state::{CacheHandles, open_for_output};
use bald_input_storage::LinkStorage;
use std::path::Path;
fn session(dir: &Path) -> Arc<Session> {
    let storage = LinkStorage::new();
    let state = open_for_output(
        &storage,
        &CacheMode::Path(dir.join("cache")),
        &dir.join("out"),
        1,
        1,
        0,
        true,
    )
    .unwrap();
    Session::open_proven(
        CacheHandles::new(Some(&state)).commit().read(),
        "paged-map-test",
    )
    .unwrap()
}
fn loaded(tree: &Tree<'_>) -> usize {
    tree.verified.borrow().values().map(|v| v.bytes.len()).sum()
}
#[test]
fn large_directory_point_and_narrow_range_proofs_are_bounded_after_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let s = session(dir.path());
    let root = initial(
        &s,
        (0u128..100_000)
            .map(|n| (n * 2, vec![(n % 251) as u8; 64]))
            .collect(),
    )
    .unwrap();
    s.save();
    let s = session(dir.path());
    let mut tree = Tree::new(&s, root).unwrap();
    assert!(loaded(&tree) < pages::SIZE);
    assert_eq!(
        tree.get(100_002).unwrap().unwrap().as_ref(),
        &[(50_001 % 251) as u8; 64]
    );
    assert!(tree.get(100_003).unwrap().is_none());
    assert!(tree.get(u128::MAX).unwrap().is_none());
    assert!(loaded(&tree) < 2 * pages::SIZE);
    let rows = tree.range(100_000, 100_006).unwrap();
    assert_eq!(
        rows.iter().map(|v| v.0).collect::<Vec<_>>(),
        [100_000, 100_002, 100_004]
    );
    assert!(loaded(&tree) < 3 * pages::SIZE);
    tree.set(100_002, None).unwrap();
    tree.set(100_003, Some(&[9])).unwrap();
    let updated = tree.root();
    s.save();
    let s = session(dir.path());
    let tree = Tree::new(&s, updated).unwrap();
    assert!(tree.get(100_002).unwrap().is_none());
    assert_eq!(tree.get(100_003).unwrap().unwrap().as_ref(), &[9]);
    assert_eq!(tree.get(0).unwrap().unwrap().as_ref(), &[0; 64]);
}
#[test]
fn oversized_single_value_does_not_broaden_absence_proofs() {
    let dir = tempfile::tempdir().unwrap();
    let s = session(dir.path());
    let root = initial(&s, vec![(17, vec![8; 1_000_000])]).unwrap();
    s.save();
    let s = session(dir.path());
    let tree = Tree::new(&s, root).unwrap();
    assert!(tree.get(16).unwrap().is_none());
    assert!(tree.get(18).unwrap().is_none());
    assert!(tree.range(18, u128::MAX).unwrap().is_empty());
    assert!(tree.first_at_or_after(18).unwrap().is_none());
    assert_eq!(loaded(&tree), 49);
    assert_eq!(tree.get(17).unwrap().unwrap().len(), 1_000_000);
}
#[test]
fn paged_initial_rejects_duplicate_and_empty_values() {
    let dir = tempfile::tempdir().unwrap();
    let s = session(dir.path());
    assert!(initial(&s, vec![(1, vec![8; 100_000]), (1, vec![9])]).is_none());
    assert!(initial(&s, vec![(1, vec![8; 100_000]), (2, vec![])]).is_none());
}

#[test]
fn indexed_missing_children_and_overlapping_intervals_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    let s = session(dir.path());
    let mut bytes = vec![6];
    for value in [17u128, 19] {
        bytes.extend_from_slice(&value.to_le_bytes());
    }
    bytes.extend_from_slice(&[9; 16]);
    let root = id(&bytes);
    s.record_owned(root, bytes.clone());
    // A second overlapping child must invalidate the entire index.
    let row = bytes[1..].to_vec();
    bytes.extend_from_slice(&row);
    let overlapping = id(&bytes);
    s.record_owned(overlapping, bytes);
    s.save();
    let s = session(dir.path());
    assert!(Tree::new(&s, overlapping).is_none());
    let tree = Tree::new(&s, root).unwrap();
    assert!(tree.get(17).is_none());
    assert!(tree.range(17, 20).is_none());
    assert!(tree.get(20).unwrap().is_none());
    assert!(tree.first_at_or_after(17).is_none());
    assert!(tree.first_at_or_after(20).unwrap().is_none());
}

#[test]
fn nested_indexes_preserve_extreme_keys_and_overlay_ranges() {
    let dir = tempfile::tempdir().unwrap();
    let s = session(dir.path());
    let left = initial(&s, vec![(0, vec![1]), (2, vec![2])]).unwrap();
    let right = initial(&s, vec![(u128::MAX - 1, vec![3]), (u128::MAX, vec![4])]).unwrap();
    let index = |entries: &[(u128, u128, Id)]| {
        let mut bytes = vec![6];
        for (first, last, child) in entries {
            bytes.extend_from_slice(&first.to_le_bytes());
            bytes.extend_from_slice(&last.to_le_bytes());
            bytes.extend_from_slice(child);
        }
        let root = id(&bytes);
        s.record_owned(root, bytes);
        root
    };
    let middle = index(&[(0, 2, left), (u128::MAX - 1, u128::MAX, right)]);
    let root = index(&[(0, u128::MAX, middle)]);
    s.save();
    let s = session(dir.path());
    let mut tree = Tree::new(&s, root).unwrap();
    assert_eq!(tree.get(u128::MAX).unwrap().unwrap().as_ref(), &[4]);
    assert_eq!(
        tree.first_at_or_after(19).unwrap().unwrap().0,
        u128::MAX - 1
    );
    assert!(tree.get(19).unwrap().is_none());
    tree.set(2, None).unwrap();
    tree.set(19, Some(&[8])).unwrap();
    let actual: Vec<_> = tree
        .range(1, u128::MAX)
        .unwrap()
        .into_iter()
        .map(|(k, v)| (k, v.to_vec()))
        .collect();
    assert_eq!(actual, [(19, vec![8]), (u128::MAX - 1, vec![3])]);
    assert_eq!(tree.first_at_or_after(2).unwrap().unwrap().0, 19);
    assert_eq!(
        tree.first_at_or_after(u128::MAX).unwrap().unwrap().0,
        u128::MAX
    );
}

#[test]
fn existing_binary_page_directories_keep_point_range_and_seek_proofs() {
    let dir = tempfile::tempdir().unwrap();
    let s = session(dir.path());
    let left = initial(&s, vec![(3, vec![7])]).unwrap();
    let right = initial(&s, vec![(9, vec![8]), (u128::MAX, vec![4])]).unwrap();
    let mut bytes = vec![5];
    bytes.extend_from_slice(&9u128.to_le_bytes());
    bytes.extend_from_slice(&left);
    bytes.extend_from_slice(&right);
    let root = id(&bytes);
    s.record_owned(root, bytes);
    s.save();
    let s = session(dir.path());
    let mut tree = Tree::new(&s, root).unwrap();
    assert_eq!(tree.get(3).unwrap().unwrap().as_ref(), &[7]);
    assert!(tree.get(4).unwrap().is_none());
    assert_eq!(tree.first_at_or_after(4).unwrap().unwrap().0, 9);
    tree.set(9, None).unwrap();
    assert_eq!(tree.first_at_or_after(4).unwrap().unwrap().0, u128::MAX);
    assert_eq!(tree.range(3, 10).unwrap().len(), 1);
}

#[test]
fn compact_directory_wire_identity_is_unchanged() {
    let dir = tempfile::tempdir().unwrap();
    let s = session(dir.path());
    let wire = [
        1, 64, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0,
        0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 7, 8, 4,
    ];
    let root = initial(&s, vec![(10, vec![4]), (3, vec![7, 8])]).unwrap();
    assert_eq!(root, id(&wire));
}
