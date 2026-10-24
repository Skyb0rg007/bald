use bald_env::CacheMode;
use bald_input_cache_state::{CacheHandles, open_for_output};
use bald_input_storage::LinkStorage;
use bald_relink_reuse::{Key, Session};
use bald_relink_state_map::{Tree, empty};
use std::{path::Path, sync::Arc};
fn session(path: &Path) -> Arc<Session> {
    let storage = LinkStorage::new();
    let cache = open_for_output(
        &storage,
        &CacheMode::Path(path.to_owned()),
        &path.with_extension("out"),
        1,
        1,
        0,
        true,
    )
    .unwrap();
    Session::open_proven(CacheHandles::new(Some(&cache)).commit().read(), "wire-test").unwrap()
}
fn id(bytes: &[u8]) -> [u8; 16] {
    let mut key = Key::default();
    key.bytes(b"bald-sparse-state-v1");
    key.bytes(bytes);
    key.finish()
}
fn leaf(key: u128, value: Option<&[u8]>) -> Vec<u8> {
    let mut bytes = vec![3, u8::from(value.is_some())];
    bytes.extend_from_slice(&key.to_le_bytes());
    bytes.extend_from_slice(&value.map_or([0; 16], id));
    bytes
}
fn branch(bit: u8, left: &[u8], right: &[u8]) -> Vec<u8> {
    let mut bytes = vec![4, bit];
    bytes.extend_from_slice(&1u128.to_le_bytes());
    bytes.extend_from_slice(&id(left));
    bytes.extend_from_slice(&id(right));
    bytes
}
fn overlay(delta: &[u8]) -> Vec<u8> {
    let mut bytes = vec![2];
    bytes.extend_from_slice(&id(&[0]));
    bytes.extend_from_slice(&id(delta));
    bytes
}
#[test]
fn sparse_edits_keep_original_leaf_branch_overlay_bytes_and_root_ids() {
    let temp = tempfile::tempdir().unwrap();
    let s = session(&temp.path().join("cache"));
    assert_eq!(empty(), id(&[0]));
    let mut tree = Tree::new(&s, empty()).unwrap();
    let a = leaf(1, Some(b"a"));
    let b = leaf(u128::MAX, Some(b"bb"));
    let tombstone = leaf(1, None);
    let fork = branch(0, &a, &b);
    let removed = branch(0, &tombstone, &b);
    let c = leaf(2, Some(b"ccc"));
    let nested = branch(0, &branch(126, &a, &c), &b);
    let steps = [
        (1, Some(b"a".as_slice()), overlay(&a)),
        (u128::MAX, Some(b"bb".as_slice()), overlay(&fork)),
        (1, None, overlay(&removed)),
        (1, Some(b"a".as_slice()), overlay(&fork)),
        (2, Some(b"ccc".as_slice()), overlay(&nested)),
    ];
    for (key, value, wire) in steps {
        tree.set(key, value).unwrap();
        assert_eq!(tree.root(), id(&wire));
        assert_eq!(s.recorded(tree.root()).unwrap().as_ref(), wire);
    }
    s.save();
    let reopened = session(&temp.path().join("cache"));
    let tree = Tree::new(&reopened, tree.root()).unwrap();
    for (key, value) in [(1, b"a".as_slice()), (2, b"ccc"), (u128::MAX, b"bb")] {
        assert_eq!(tree.get(key).unwrap().unwrap().as_ref(), value);
    }
}
#[test]
fn independently_seeded_original_nodes_authenticate_after_reopening() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("cache");
    let s = session(&path);
    let a = leaf(1, Some(b"a"));
    let b = leaf(u128::MAX, Some(b"bb"));
    let fork = branch(0, &a, &b);
    let root = overlay(&fork);
    for bytes in [b"a".to_vec(), b"bb".to_vec(), a, b, fork, root.clone()] {
        s.record_owned(id(&bytes), bytes);
    }
    s.save();
    let s = session(&path);
    assert!(s.warm);
    let mut tree = Tree::new(&s, id(&root)).unwrap();
    assert_eq!(tree.first_at_or_after(2).unwrap().unwrap().0, u128::MAX);
    assert_eq!(tree.get(1).unwrap().unwrap().as_ref(), b"a");
    tree.set(1, None).unwrap();
    assert!(tree.get(1).unwrap().is_none());
    assert_eq!(tree.get(u128::MAX).unwrap().unwrap().as_ref(), b"bb");
}
