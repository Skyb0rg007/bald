use bald_cache_metadata_types::CacheInvariantError;
use bald_env::CacheMode;
use bald_input_cache_state::{CacheHandles, finish_recording, open_for_output, validate_recording};
use bald_input_storage::LinkStorage;

#[test]
fn code_root_is_published_once_and_transferred_to_teardown() {
    let temp = tempfile::tempdir().unwrap();
    let storage = LinkStorage::new();
    let mode = CacheMode::Path(temp.path().join("cache"));
    let output = temp.path().join("out");
    let open = || open_for_output(&storage, &mode, &output, 1, 1, 0, true).unwrap();
    let session = open();
    let handles = CacheHandles::new(Some(&session));
    handles.recorder().record_code_root([7; 16]);
    let (_, pending) = finish_recording(handles.commit(), Vec::new())
        .unwrap()
        .into_parts();
    assert_eq!(pending.code_root, [7; 16]);
    let session = open();
    let handles = CacheHandles::new(Some(&session));
    handles.recorder().record_code_root([7; 16]);
    handles.recorder().record_code_root([8; 16]);
    assert_eq!(
        validate_recording(handles.commit()),
        Err(CacheInvariantError::DuplicateCodeRoot)
    );
}
