use bald_env::CacheMode;
use bald_input_cache_state::{CacheHandles, open_for_output};
use bald_input_storage::LinkStorage;
use bald_relink_reuse::Session;
use bald_relink_state_map::{Tree, empty, initial};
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
    Session::open_proven(CacheHandles::new(Some(&state)).commit().read(), "map-test").unwrap()
}
#[test]
fn updates_ranges_and_reopened_roots_match_an_ordered_map() {
    let dir = tempfile::tempdir().unwrap();
    let s = session(dir.path());
    let mut expected: BTreeMap<_, _> = (0u128..40)
        .map(|n| (n << 65, n.to_le_bytes().to_vec()))
        .collect();
    let root = initial(&s, expected.clone().into_iter().collect()).unwrap();
    s.save();
    let s = session(dir.path());
    let mut tree = Tree::new(&s, root).unwrap();
    let mut seed = 19u128;
    for step in 0..400 {
        seed = seed.wrapping_mul(0xda942042e4dd58b5).wrapping_add(1);
        let key = if step % 2 == 0 {
            (seed % 64) << 65
        } else {
            seed
        };
        let value = (step % 3 != 0).then(|| seed.to_le_bytes().to_vec());
        tree.set(key, value.as_deref()).unwrap();
        match value {
            Some(value) => {
                expected.insert(key, value);
            }
            None => {
                expected.remove(&key);
            }
        }
        assert_eq!(
            tree.get(key).unwrap().map(|v| v.to_vec()),
            expected.get(&key).cloned()
        );
        for low in [0, key, seed.rotate_left(51), u128::MAX] {
            assert_eq!(
                tree.first_at_or_after(low)
                    .unwrap()
                    .map(|(k, v)| (k, v.to_vec())),
                expected.range(low..).next().map(|(&k, v)| (k, v.clone()))
            );
        }
        let (lo, hi) = (
            seed.min(seed.rotate_left(51)),
            seed.max(seed.rotate_left(51)),
        );
        let actual: Vec<_> = tree
            .range(lo, hi)
            .unwrap()
            .into_iter()
            .map(|(k, v)| (k, v.to_vec()))
            .collect();
        let wanted: Vec<_> = expected
            .range(lo..hi)
            .map(|(&k, v)| (k, v.clone()))
            .collect();
        assert_eq!(actual, wanted);
    }
    let updated = tree.root();
    s.save();
    let reopened = session(dir.path());
    let updated = Tree::new(&reopened, updated).unwrap();
    for (&key, value) in &expected {
        assert_eq!(updated.get(key).unwrap().unwrap().as_ref(), value);
    }
    let original = Tree::new(&reopened, root).unwrap();
    assert_eq!(
        original.get(0).unwrap().unwrap().as_ref(),
        &0u128.to_le_bytes()
    );
}
#[test]
fn absent_or_truncated_publication_cannot_reuse_a_previous_root() {
    let dir = tempfile::tempdir().unwrap();
    let s = session(dir.path());
    let root = initial(&s, vec![(1, vec![2])]).unwrap();
    s.save();
    let path = dir.path().join("cache.map-test-reuse");
    let old = std::fs::read(&path).unwrap();
    let s = session(dir.path());
    let mut tree = Tree::new(&s, root).unwrap();
    tree.set(1, Some(&[3])).unwrap();
    let updated = tree.root();
    s.save();
    std::fs::write(&path, &old).unwrap();
    let reopened = session(dir.path());
    assert!(Tree::new(&reopened, updated).is_none());
    assert_eq!(
        Tree::new(&reopened, root)
            .unwrap()
            .get(1)
            .unwrap()
            .unwrap()
            .as_ref(),
        &[2]
    );
    std::fs::write(&path, &old[..old.len() / 2]).unwrap();
    assert!(Tree::new(&session(dir.path()), root).is_none());
    assert!(Tree::new(&reopened, [0; 16]).is_none());
    assert!(
        Tree::new(&reopened, empty())
            .unwrap()
            .get(1)
            .unwrap()
            .is_none()
    );
}
