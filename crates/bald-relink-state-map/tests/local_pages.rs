use bald_env::CacheMode;
use bald_input_cache_state::{CacheHandles, open_for_output};
use bald_input_storage::LinkStorage;
use bald_relink_reuse::Session;
use bald_relink_state_map::{Tree, initial, initial_local};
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
        "local-pages-test",
    )
    .unwrap()
}

#[test]
fn local_pages_preserve_legacy_readers_and_sparse_updates() {
    let dir = tempfile::tempdir().unwrap();
    let s = session(dir.path());
    let rows = || (0u128..512).map(|n| (2 * n, vec![7; 32])).collect();
    let legacy = initial(&s, rows()).unwrap();
    let local = initial_local(&s, rows()).unwrap();
    let small = initial_local(&s, vec![(1, vec![9])]).unwrap();
    s.save();
    let s = session(dir.path());
    assert_eq!(s.retained(legacy).unwrap()[0], 1);
    assert_eq!(s.retained(small).unwrap()[0], 1);
    let index = s.retained(local).unwrap();
    assert_eq!(index[0], 6);
    let (children, tail) = index[1..].as_chunks::<48>();
    assert!(tail.is_empty());
    assert!(children.len() > 1);
    for child in children {
        let key = child[32..].try_into().unwrap();
        let bytes = s.retained(key).unwrap();
        assert_eq!(bytes[0], 1);
        assert!(bytes.len() <= 4096);
    }
    for root in [legacy, local] {
        let mut tree = Tree::new(&s, root).unwrap();
        assert_eq!(tree.get(512).unwrap().unwrap().as_ref(), &[7; 32]);
        assert!(tree.get(513).unwrap().is_none());
        assert_eq!(
            tree.range(510, 516)
                .unwrap()
                .iter()
                .map(|row| row.0)
                .collect::<Vec<_>>(),
            [510, 512, 514]
        );
        tree.set(512, Some(&[9])).unwrap();
        tree.set(514, None).unwrap();
        let updated = tree.root();
        s.save();
        let reopened = session(dir.path());
        let tree = Tree::new(&reopened, updated).unwrap();
        assert_eq!(tree.get(512).unwrap().unwrap().as_ref(), &[9]);
        assert!(tree.get(514).unwrap().is_none());
        assert_eq!(tree.get(516).unwrap().unwrap().as_ref(), &[7; 32]);
    }
}
