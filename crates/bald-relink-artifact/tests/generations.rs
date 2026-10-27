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

/// A deferred map record runs at publication, before the invocation has
/// succeeded. A later rollback restores the previous image and map, so the
/// record it wrote must not survive to certify the abandoned generation:
/// here the restored image has the same bytes, which alone would let the
/// abandoned map replay over the restored one.
#[test]
fn rollback_after_publication_retracts_the_deferred_map_record() {
    let root = tempfile::tempdir().unwrap();
    let root = root.path();
    let (out, map) = (root.join("out"), root.join("map"));
    std::fs::write(&out, b"same stripped image").unwrap();
    std::fs::write(&map, b"input.o:(restored)\n").unwrap();
    record(root, b"symbols");
    with_cache(root, |handles| {
        let transaction = bald_output_io::OutputTransaction::default();
        bald_output_io::write_artifact(&out, b"same stripped image", &transaction).unwrap();
        bald_output_io::write_artifact(&map, b"input.o:(abandoned)\n", &transaction).unwrap();
        bald_relink_artifact::after_publish(handles.recorder().read(), &out, &map, &transaction)
            .unwrap();
        transaction.publish().unwrap();
        assert_eq!(
            bald_relink_artifact::load(handles.recorder().read()).as_deref(),
            Some(b"input.o:(abandoned)\n".as_slice()),
            "the published generation is recorded at publication"
        );
        transaction.rollback().unwrap();
    });
    assert_eq!(std::fs::read(&map).unwrap(), b"input.o:(restored)\n");
    assert_eq!(load(root), None, "a rolled-back record must not replay");
    assert!(!root.join("cache.relink-map").exists());
}
