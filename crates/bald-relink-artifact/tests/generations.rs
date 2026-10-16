//! A stripped image can keep identical bytes while its input symbol names
//! (and map) change. Output equality alone cannot certify the retained map.
use bald_env::CacheMode;
use bald_input_cache_state::{
    CacheHandles, CacheRead, finish_recording, note_input, open_for_output,
};
use bald_input_cache_store::{finalize_output_best_effort, persist_best_effort};
use bald_input_name::NoteTime;
use bald_input_storage::LinkStorage;
use std::path::Path;

fn with_cache<T>(root: &Path, run: impl FnOnce(CacheHandles<'_>) -> T) -> T {
    let storage = LinkStorage::new();
    let mode = CacheMode::Path(root.join("cache"));
    let session = open_for_output(&storage, &mode, &root.join("out"), 7, 8, 0, false);
    run(CacheHandles::new(session.as_ref()))
}

fn record(root: &Path, data: &'static [u8]) -> u64 {
    with_cache(root, |handles| {
        bald_input_cache_state::mark_cache_stale(handles.recorder());
        note_input(
            handles.recorder(),
            "input.o",
            data,
            NoteTime {
                mtime_ns: 10,
                stamp: 1,
            },
            false,
            None,
        );
        let manifest = bald_relink_artifact::input_manifest(handles.recorder().read()).unwrap();
        persist_best_effort(
            finish_recording(handles.commit(), Vec::new()).unwrap(),
            true,
        );
        finalize_output_best_effort(handles.commit());
        manifest
    })
}

fn load(root: &Path) -> Option<Vec<u8>> {
    with_cache(root, |handles| {
        let read: CacheRead<'_> = handles.recorder().read();
        bald_relink_artifact::load(read)
    })
}

#[test]
fn a_map_is_bound_to_both_output_bytes_and_input_generation() {
    let root = tempfile::tempdir().unwrap();
    let root = root.path();
    std::fs::write(root.join("out"), b"same stripped image").unwrap();
    std::fs::write(root.join("map"), b"input.o:(old_symbol)\n").unwrap();
    let manifest = record(root, b"old_symbol");
    bald_relink_artifact::save(
        &root.join("cache"),
        &root.join("out"),
        &root.join("map"),
        manifest,
    );
    assert_eq!(
        load(root).as_deref(),
        Some(b"input.o:(old_symbol)\n".as_slice())
    );
    std::fs::remove_file(root.join("map")).unwrap();
    assert!(
        load(root).is_some(),
        "the published map is reproducible from its sealed copy"
    );
    let artifact = std::fs::read(root.join("cache.relink-map")).unwrap();
    let mut corrupted = artifact.clone();
    *corrupted.last_mut().unwrap() ^= 1;
    std::fs::write(root.join("cache.relink-map"), corrupted).unwrap();
    assert!(load(root).is_none(), "corrupt payload");
    std::fs::write(root.join("cache.relink-map"), &artifact).unwrap();
    std::fs::write(root.join("out"), b"different image").unwrap();
    assert!(load(root).is_none(), "output drift");
    std::fs::write(root.join("out"), b"same stripped image").unwrap();
    record(root, b"new_symbol");
    assert!(
        load(root).is_none(),
        "same output bytes, different source generation"
    );
}
