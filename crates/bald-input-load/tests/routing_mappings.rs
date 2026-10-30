use bald_cache_path_policy::opened::Inputs;
use bald_env::CacheMode;
use bald_input_cache_state::{CacheHandles, open_for_output};
use bald_input_load::{InputContext, mmap_input, mmap_input_meta_mode};
use bald_input_storage::LinkStorage;
use bald_special_output::OutputFile;
use std::fs;

#[test]
fn only_a_disabled_recorder_consumes_routing_bytes_and_dependencies_survive() {
    for recording in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("input.o");
        fs::write(&path, [1; 64]).unwrap();
        let storage = LinkStorage::new();
        let mut inputs = Inputs::new(None);
        let (file, metadata) = inputs.inspect(&path).unwrap();
        inputs.header(&path, &file, metadata, &storage).unwrap();
        let replacement = dir.path().join("next.o");
        fs::write(&replacement, [2; 64]).unwrap();
        fs::rename(&replacement, &path).unwrap();
        let cache = recording.then(|| {
            open_for_output(
                &storage,
                &CacheMode::Path(dir.path().join("cache")),
                &dir.path().join("out"),
                1,
                1,
                0,
                false,
            )
            .unwrap()
        });
        let handles = CacheHandles::new(cache.as_ref());
        let context =
            InputContext::new(&storage, handles.recorder(), true, false, None).with_opened(inputs);
        assert_eq!(
            mmap_input(&context, &path).unwrap(),
            [if recording { 2 } else { 1 }; 64]
        );
        assert_eq!(context.dependencies(), [path]);
    }
}

#[test]
fn a_preopened_named_output_is_still_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("out");
    fs::write(&path, [1; 64]).unwrap();
    let storage = LinkStorage::new();
    let mut inputs = Inputs::new(None);
    let (file, metadata) = inputs.inspect(&path).unwrap();
    inputs.header(&path, &file, metadata, &storage).unwrap();
    let handles = CacheHandles::new(None);
    let context = InputContext::new(&storage, handles.recorder(), false, false, None)
        .with_opened(inputs)
        .with_output(OutputFile::existing(&path));
    let error = mmap_input_meta_mode(&context, &path, true, true, 0)
        .err()
        .unwrap();
    assert!(error.to_string().contains("output file"), "{error:#}");
}

#[test]
fn input_only_routing_mapping_freezes_racy_generations_before_consumption() {
    use bald_input_name::note_time;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("input.o");
    fs::write(&path, [3; 64]).unwrap();
    let storage = LinkStorage::new();
    let mut inputs = Inputs::new(None);
    let (file, metadata) = inputs.inspect(&path).unwrap();
    let time = note_time(&metadata);
    inputs.header(&path, &file, metadata, &storage).unwrap();
    let session = open_for_output(
        &storage,
        &CacheMode::Path(dir.path().join("cache")),
        &dir.path().join("out"),
        1,
        1,
        0,
        true,
    )
    .unwrap();
    let handles = CacheHandles::new(Some(&session)).inputs_only();
    let context =
        InputContext::new(&storage, handles.recorder(), false, false, None).with_opened(inputs);
    let consumed = mmap_input(&context, &path).unwrap();
    assert_eq!(consumed, [3; 64]);
    let notes = context.cache_read().recorded_inputs();
    assert_eq!(notes.len(), 1);
    assert_eq!(notes[0].time, time);
    assert!(
        notes[0].stable || !notes[0].racy,
        "racy borrowed bytes cannot certify a null output"
    );
    assert!(notes[0].content_hash.verified_raw().is_none());
    if notes[0].racy {
        fs::write(&path, [4; 64]).unwrap();
        assert_eq!(consumed, [3; 64], "output must use the private generation");
    }
}
