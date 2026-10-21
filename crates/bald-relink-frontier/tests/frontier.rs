use bald_env::CacheMode;
use bald_input_cache_state::{CacheHandles, open_for_output};
use bald_input_storage::LinkStorage;
use bald_relink_frontier::{Frontier, empty, initial};
use bald_relink_reuse::Session;
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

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
        "frontier-test",
    )
    .unwrap()
}
fn value(key: u128) -> Vec<u8> {
    key.to_le_bytes().repeat(3)
}
fn check(tree: &Frontier<'_>, expected: &BTreeMap<u128, Vec<u8>>) {
    assert_eq!(
        tree.first().unwrap().map(|(k, v)| (k, v.to_vec())),
        expected.first_key_value().map(|(&k, v)| (k, v.clone()))
    );
    for (&key, value) in expected {
        assert_eq!(tree.get(key).unwrap().as_deref(), Some(value.as_slice()));
    }
}
#[test]
fn paged_edits_retire_prefixes_and_reopen_without_tombstone_history() {
    let dir = tempfile::tempdir().unwrap();
    let s = session(dir.path());
    let mut expected: BTreeMap<_, _> = (0..4096u128).map(|k| (k << 64, value(k))).collect();
    let root = initial(&s, expected.clone().into_iter().collect()).unwrap();
    s.save();
    let s = session(dir.path());
    let mut tree = Frontier::new(&s, root).unwrap();
    check(&tree, &expected);
    for key in 0..4095u128 {
        tree.set(key << 64, None).unwrap();
        expected.remove(&(key << 64));
        assert_eq!(tree.first().unwrap().unwrap().0, (key + 1) << 64);
    }
    for key in [0, 1, 1 << 127, u128::MAX] {
        tree.set(key, Some(&value(key))).unwrap();
        expected.insert(key, value(key));
    }
    let root = tree.root();
    drop(tree);
    s.save();
    let s = session(dir.path());
    let mut tree = Frontier::new(&s, root).unwrap();
    check(&tree, &expected);
    for key in expected.keys() {
        tree.set(*key, None).unwrap();
    }
    assert_eq!(tree.root(), empty());
    assert_eq!(tree.first(), Some(None));
}
#[test]
fn random_point_updates_match_an_ordered_map() {
    let dir = tempfile::tempdir().unwrap();
    let s = session(dir.path());
    let mut tree = Frontier::new(&s, empty()).unwrap();
    let mut expected = BTreeMap::new();
    let mut seed = 73u128;
    for step in 0..1500 {
        seed = seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let key = if step % 3 == 0 { seed & 255 } else { seed };
        if step % 5 == 0 {
            let victim = expected.keys().next().copied().unwrap_or(key);
            tree.set(victim, None).unwrap();
            expected.remove(&victim);
        } else {
            tree.set(key, Some(&value(seed))).unwrap();
            expected.insert(key, value(seed));
        }
        assert_eq!(
            tree.first().unwrap().map(|(k, v)| (k, v.to_vec())),
            expected.first_key_value().map(|(&k, v)| (k, v.clone()))
        );
        assert_eq!(
            tree.get(key).unwrap().as_deref(),
            expected.get(&key).map(Vec::as_slice)
        );
    }
    check(&tree, &expected);
}
#[test]
fn missing_publication_and_invalid_entries_are_not_empty_proofs() {
    let dir = tempfile::tempdir().unwrap();
    let s = session(dir.path());
    assert!(Frontier::new(&s, [0; 16]).is_none());
    assert!(Frontier::new(&s, [9; 16]).is_none());
    assert!(initial(&s, vec![(1, vec![1]), (1, vec![2])]).is_none());
    assert!(initial(&s, vec![(1, vec![])]).is_none());
    let mut tree = Frontier::new(&s, empty()).unwrap();
    assert!(tree.set(1, Some(&[])).is_none());
    assert_eq!(tree.first(), Some(None));
    tree.set(u128::MAX, Some(&[1])).unwrap();
    let root = tree.root();
    let before = session(dir.path());
    assert!(Frontier::new(&before, root).is_none());
    s.save();
    let after = session(dir.path());
    assert_eq!(
        Frontier::new(&after, root).unwrap().first(),
        Some(Some((u128::MAX, Arc::from([1u8]))))
    );
}
