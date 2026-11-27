use bald_env::CacheMode;
use bald_input_cache_state::{CacheHandles, open_for_output};
use bald_input_storage::LinkStorage;
use bald_pe_incr_source_state::Pending;
use bald_relink_reuse::Session;

#[test]
fn independent_binding_components_publish_all_their_nodes_in_one_session() {
    let dir = tempfile::tempdir().unwrap();
    let storage = LinkStorage::new();
    let state =
        open_for_output(&storage, &CacheMode::Path(dir.path().join("cache")), &dir.path().join("out"), 1, 1, 0, true)
            .unwrap();
    let cache = CacheHandles::new(Some(&state)).commit().read();
    let mut pending = None;
    let absolute = Pending::ensure(cache, &mut pending).unwrap();
    absolute.record([1; 16], b"absolute owner nodes");
    let weak = Pending::ensure(cache, &mut pending).unwrap();
    weak.record([2; 16], b"weak election nodes");
    pending.as_mut().unwrap().push(([3; 16], b"superseded owner index".to_vec()));
    pending.as_mut().unwrap().push(([3; 16], b"committed owner index".to_vec()));
    assert_eq!(pending.as_ref().unwrap().retained([3; 16]).unwrap().as_ref(), b"committed owner index");
    assert!(pending.as_ref().unwrap().retained([4; 16]).is_none());
    pending.unwrap().record();
    let reopened = Session::open_proven(cache, bald_relink_reuse::ReuseStore::Pe).unwrap();
    assert_eq!(reopened.retained([1; 16]).unwrap().as_ref(), b"absolute owner nodes");
    assert_eq!(reopened.retained([2; 16]).unwrap().as_ref(), b"weak election nodes");
    assert_eq!(reopened.retained([3; 16]).unwrap().as_ref(), b"committed owner index");
}
