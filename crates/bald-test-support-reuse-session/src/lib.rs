use bald_env::CacheMode;
use bald_input_cache_state::{CacheHandles, open_for_output};
use bald_input_storage::LinkStorage;
use bald_relink_reuse::Session;
use std::path::Path;
use std::sync::Arc;

pub fn session(cache: &Path, output: &Path, kind: &'static str) -> Arc<Session> {
    let storage = LinkStorage::new();
    let state = open_for_output(&storage, &CacheMode::Path(cache.to_owned()), output, 1, 1, 0, true).unwrap();
    Session::open_proven(CacheHandles::new(Some(&state)).commit().read(), bald_relink_reuse::ReuseStore::Scratch(kind))
        .unwrap()
}
