use bald_env::CacheMode;
use bald_input_cache_state::{CacheHandles, open_for_output};
use bald_input_storage::LinkStorage;
use bald_relink_reuse::Session;
use bald_relink_state_map::{Tree, initial, initial_local};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

fn session(dir: &Path) -> Arc<Session> {
    let storage = LinkStorage::new();
    let cache = open_for_output(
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
        CacheHandles::new(Some(&cache)).commit().read(),
        "paged-map-test",
    )
    .unwrap()
}
fn value(key: u128) -> Vec<u8> {
    format!("value-{key:08}-entry").into_bytes()
}

#[test]
fn large_initial_maps_support_scoped_ranges_overlays_and_reopening() {
    let dir = tempfile::tempdir().unwrap();
    let s = session(dir.path());
    let mut expected: BTreeMap<_, _> = (0u128..8192).map(|key| (key << 65, value(key))).collect();
    let root = initial(&s, expected.clone().into_iter().collect()).unwrap();
    s.save();
    let s = session(dir.path());
    let mut tree = Tree::new(&s, root).unwrap();
    for (key, next) in [
        (0, Some(b"first".as_slice())),
        (1299, None),
        (4096, Some(b"changed")),
        (8191, None),
        (9000, Some(b"new")),
    ] {
        let key = key << 65;
        tree.set(key, next).unwrap();
        if let Some(next) = next {
            expected.insert(key, next.to_vec());
        } else {
            expected.remove(&key);
        }
    }
    for (low, high) in [(0, 2), (1200, 1500), (4000, 4100), (8000, 9500), (0, 10000)] {
        let (low, high) = (low << 65, high << 65);
        let actual: Vec<_> = tree
            .range(low, high)
            .unwrap()
            .into_iter()
            .map(|(key, v)| (key, v.to_vec()))
            .collect();
        assert_eq!(
            actual,
            expected
                .range(low..high)
                .map(|(&key, v)| (key, v.clone()))
                .collect::<Vec<_>>()
        );
    }
    let updated = tree.root();
    s.save();
    let s = session(dir.path());
    let tree = Tree::new(&s, updated).unwrap();
    for key in [0, 1299, 4096, 8191, 9000, 10000] {
        let key = key << 65;
        assert_eq!(
            tree.get(key).unwrap().map(|v| v.to_vec()),
            expected.get(&key).cloned()
        );
    }
}

#[test]
fn a_damaged_unrequested_page_does_not_invalidate_independent_keys() {
    let dir = tempfile::tempdir().unwrap();
    let s = session(dir.path());
    let root = initial(&s, (0u128..4096).map(|key| (key, value(key))).collect()).unwrap();
    s.save();
    drop(s);
    let path = dir.path().join("cache.paged-map-test-reuse");
    let mut bytes = std::fs::read(&path).unwrap();
    let needle = value(4095);
    let matches: Vec<_> = bytes
        .windows(needle.len())
        .enumerate()
        .filter_map(|(at, v)| (v == needle).then_some(at))
        .collect();
    assert_eq!(matches.len(), 1);
    bytes[matches[0]] ^= 1;
    std::fs::write(&path, bytes).unwrap();
    let s = session(dir.path());
    let mut tree = Tree::new(&s, root).expect("unrelated leaf must not be read with the directory");
    assert_eq!(tree.get(0).unwrap().unwrap().as_ref(), value(0));
    assert_eq!(tree.range(0, 10).unwrap().len(), 10);
    assert_eq!(tree.first_at_or_after(0).unwrap().unwrap().0, 0);
    assert!(tree.first_at_or_after(4095).is_none());
    assert!(tree.get(4095).is_none());
    assert!(tree.range(4090, 4096).is_none());
    tree.set(7, Some(b"safe update")).unwrap();
    let updated = tree.root();
    s.save();
    drop(s);
    let s = session(dir.path());
    let tree = Tree::new(&s, updated).unwrap();
    assert_eq!(tree.get(7).unwrap().unwrap().as_ref(), b"safe update");
    assert!(tree.get(4095).is_none());
}

#[test]
fn an_individually_large_value_and_small_legacy_bases_remain_supported() {
    let dir = tempfile::tempdir().unwrap();
    let s = session(dir.path());
    let small = initial(&s, vec![(1, vec![2]), (3, vec![4])]).unwrap();
    s.save();
    let s = session(dir.path());
    assert_eq!(s.retained(small).unwrap()[0], 1);
    let big = vec![5; 200 << 10];
    let root = initial(&s, vec![(0, vec![7]), (1, big.clone()), (2, vec![9])]).unwrap();
    s.save();
    let s = session(dir.path());
    let tree = Tree::new(&s, root).unwrap();
    assert_eq!(tree.get(0).unwrap().unwrap().as_ref(), &[7]);
    assert_eq!(tree.get(1).unwrap().unwrap().as_ref(), big);
    assert_eq!(tree.get(2).unwrap().unwrap().as_ref(), &[9]);
    assert_eq!(tree.range(0, 3).unwrap().len(), 3);
    assert!(initial(&s, vec![(1, vec![2]), (1, vec![3])]).is_none());
    assert!(initial(&s, vec![(1, Vec::new())]).is_none());
}

#[test]
fn first_rows_cross_page_boundaries_and_deleted_prefixes_without_wrapping() {
    let dir = tempfile::tempdir().unwrap();
    let s = session(dir.path());
    let root = initial(&s, (0u128..4096).map(|key| (key * 2, value(key))).collect()).unwrap();
    s.save();
    let s = session(dir.path());
    let mut tree = Tree::new(&s, root).unwrap();
    for key in 0..80 {
        tree.set(key * 2, None).unwrap();
    }
    tree.set(157, Some(b"new lower first")).unwrap();
    assert_eq!(tree.first_at_or_after(0).unwrap().unwrap().0, 157);
    assert_eq!(tree.first_at_or_after(158).unwrap().unwrap().0, 160);
    tree.set(u128::MAX, Some(b"last")).unwrap();
    assert_eq!(
        tree.first_at_or_after(u128::MAX)
            .unwrap()
            .unwrap()
            .1
            .as_ref(),
        b"last"
    );
    tree.set(u128::MAX, None).unwrap();
    assert!(tree.first_at_or_after(u128::MAX).unwrap().is_none());
    let root = tree.root();
    s.save();
    let s = session(dir.path());
    let tree = Tree::new(&s, root).unwrap();
    assert_eq!(tree.first_at_or_after(0).unwrap().unwrap().0, 157);
    assert_eq!(tree.first_at_or_after(3999).unwrap().unwrap().0, 4000);
}

#[test]
fn paged_initial_rejects_duplicate_and_empty_values() {
    let dir = tempfile::tempdir().unwrap();
    let s = session(dir.path());
    assert!(initial(&s, vec![(1, vec![8; 100_000]), (1, vec![9])]).is_none());
    assert!(initial(&s, vec![(1, vec![8; 100_000]), (2, vec![])]).is_none());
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
    let mut key = bald_relink_reuse::Key::default();
    key.bytes(b"bald-sparse-state-v1");
    key.bytes(&wire);
    assert_eq!(root, key.finish());
}

#[test]
fn compact_fixed_width_edits_preserve_old_roots_and_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let s = session(dir.path());
    let root = initial(&s, vec![(1, vec![3; 48]), (2, vec![4; 16])]).unwrap();
    s.save();
    let s = session(dir.path());
    let mut tree = Tree::new(&s, root).unwrap();
    for byte in 5..10 {
        tree.set(1, Some(&[byte; 48])).unwrap();
        assert_eq!(published_tag(&s, dir.path(), tree.root()), 1);
        assert_eq!(tree.get(2).unwrap().unwrap().as_ref(), &[4; 16]);
    }
    let changed = tree.root();
    assert_eq!(
        Tree::new(&s, root)
            .unwrap()
            .get(1)
            .unwrap()
            .unwrap()
            .as_ref(),
        &[3; 48]
    );
    s.save();
    let s = session(dir.path());
    let mut tree = Tree::new(&s, changed).unwrap();
    assert_eq!(tree.get(1).unwrap().unwrap().as_ref(), &[9; 48]);
    tree.set(1, Some(&[8; 47])).unwrap();
    assert_eq!(published_tag(&s, dir.path(), tree.root()), 2);
    tree.set(2, None).unwrap();
    assert!(tree.get(2).unwrap().is_none());
    tree.set(3, Some(&[7; 16])).unwrap();
    assert_eq!(tree.get(3).unwrap().unwrap().as_ref(), &[7; 16]);
}

#[test]
fn large_flat_edits_keep_sparse_publication() {
    let dir = tempfile::tempdir().unwrap();
    let s = session(dir.path());
    let root = initial(&s, vec![(1, vec![3; 2048]), (2, vec![4; 16])]).unwrap();
    s.save();
    let s = session(dir.path());
    let mut tree = Tree::new(&s, root).unwrap();
    tree.set(2, Some(&[5; 16])).unwrap();
    assert_eq!(published_tag(&s, dir.path(), tree.root()), 2);
    assert_eq!(tree.get(1).unwrap().unwrap().as_ref(), &[3; 2048]);
}

fn published_tag(s: &Session, dir: &Path, root: [u8; 16]) -> u8 {
    s.save();
    session(dir).retained(root).unwrap()[0]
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

fn id(bytes: &[u8]) -> [u8; 16] {
    let mut key = bald_relink_reuse::Key::default();
    key.bytes(b"bald-sparse-state-v1");
    key.bytes(bytes);
    key.finish()
}

#[test]
fn overlapping_legacy_values_keep_independent_sparse_edits() {
    let dir = tempfile::tempdir().unwrap();
    let s = session(dir.path());
    let root = initial(&s, vec![(1, vec![3; 8]), (2, vec![4; 8])]).unwrap();
    s.save();
    let s = session(dir.path());
    let mut wire = s.retained(root).unwrap().to_vec();
    // The second row aliases the first row's eight-byte value.
    wire[57..65].copy_from_slice(&0u64.to_le_bytes());
    let aliased = id(&wire);
    s.record_owned(aliased, wire);
    s.save();
    let s = session(dir.path());
    let mut tree = Tree::new(&s, aliased).unwrap();
    assert_eq!(tree.get(2).unwrap().unwrap().as_ref(), &[3; 8]);
    tree.set(1, Some(&[9; 8])).unwrap();
    assert_eq!(tree.get(2).unwrap().unwrap().as_ref(), &[3; 8]);
    assert_eq!(published_tag(&s, dir.path(), tree.root()), 2);
    let s = session(dir.path());
    let tree = Tree::new(&s, tree.root()).unwrap();
    assert_eq!(tree.get(1).unwrap().unwrap().as_ref(), &[9; 8]);
    assert_eq!(tree.get(2).unwrap().unwrap().as_ref(), &[3; 8]);
}

#[test]
fn freshly_staged_directories_can_be_opened_without_publishing_or_claiming_hits() {
    let dir = tempfile::tempdir().unwrap();
    let s = session(dir.path());
    let root = initial(&s, vec![(1, vec![2; 16]), (3, vec![4; 48])]).unwrap();
    assert!(s.retained(root).is_none());
    assert!(s.probe(root).is_none());
    let mut first = Tree::new(&s, root).unwrap();
    assert_eq!(first.get(3).unwrap().unwrap().as_ref(), &[4; 48]);
    first.set(3, Some(&[5; 48])).unwrap();
    let second = Tree::new(&s, first.root()).unwrap();
    assert_eq!(second.get(1).unwrap().unwrap().as_ref(), &[2; 16]);
    assert_eq!(second.get(3).unwrap().unwrap().as_ref(), &[5; 48]);
    assert!(s.probe(first.root()).is_none());
    assert!(!dir.path().join("cache.paged-map-test-reuse").exists());
    s.save();
    let s = session(dir.path());
    let reopened = Tree::new(&s, second.root()).unwrap();
    assert_eq!(reopened.get(3).unwrap().unwrap().as_ref(), &[5; 48]);
    assert!(s.recorded(second.root()).is_none());
    assert!(s.probe(second.root()).is_some());
}

#[test]
fn variable_sized_pages_keep_their_legacy_roots_and_values() {
    let dir = tempfile::tempdir().unwrap();
    let s = session(dir.path());
    let expected: BTreeMap<_, _> = (0u128..513)
        .map(|n| {
            let width = match n {
                0 => 300_000,
                257 => 5000,
                512 => 200_000,
                _ => 1 + (n as usize * 17 % 8000),
            };
            (n * 2, vec![(n % 251) as u8; width])
        })
        .collect();
    let shared = initial(&s, expected.clone().into_iter().collect()).unwrap();
    let local = initial_local(&s, expected.clone().into_iter().collect()).unwrap();
    assert_eq!(
        shared,
        [
            31, 182, 193, 17, 86, 28, 136, 53, 221, 78, 218, 244, 9, 114, 10, 58
        ]
    );
    assert_eq!(
        local,
        [
            183, 75, 192, 244, 198, 134, 40, 49, 141, 29, 17, 170, 66, 232, 43, 217
        ]
    );
    s.save();
    let reopened = session(dir.path());
    for root in [shared, local] {
        let tree = Tree::new(&reopened, root).unwrap();
        let rows: Vec<_> = tree
            .range(0, u128::MAX)
            .unwrap()
            .into_iter()
            .map(|(key, value)| (key, value.to_vec()))
            .collect();
        assert_eq!(
            rows,
            expected
                .iter()
                .map(|(&key, value)| (key, value.clone()))
                .collect::<Vec<_>>()
        );
        for n in [0u128, 1, 127, 257, 511, 512] {
            assert_eq!(
                tree.get(n * 2).unwrap().unwrap().as_ref(),
                expected[&(n * 2)]
            );
            assert!(tree.get(n * 2 + 1).unwrap().is_none());
            assert_eq!(tree.first_at_or_after(n * 2).unwrap().unwrap().0, n * 2);
        }
        assert!(tree.first_at_or_after(1025).unwrap().is_none());
    }
}
