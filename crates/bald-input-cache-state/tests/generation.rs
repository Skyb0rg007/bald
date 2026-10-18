use bald_input_cache_state::{CacheHandles, CacheRecorder, open_for_output};

#[test]
fn full_recording_generation_is_shared_and_disabled_recordings_do_not_mint_one() {
    assert_eq!(CacheRecorder::disabled().next_generation(), [0; 16]);
    let storage = bald_input_storage::LinkStorage::new();
    let mode = bald_env::CacheMode::Path(
        std::env::temp_dir().join(format!("bald-generation-contract-{}", std::process::id())),
    );
    let session = open_for_output(
        &storage,
        &mode,
        std::path::Path::new("output"),
        1,
        1,
        0,
        false,
    )
    .unwrap();
    let handles = CacheHandles::new(Some(&session));
    let generation = handles.recorder().next_generation();
    assert_ne!(generation, [0; 16]);
    assert_eq!(generation, handles.recorder().next_generation());
}
