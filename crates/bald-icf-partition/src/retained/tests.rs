use bald_input_cache_state::{CacheHandles, open_for_output};
use bald_input_storage::LinkStorage;
use bald_relink_reuse::Session;
#[test]
fn retained_refinement_matches_fresh_after_edits_with_colliding_hashes() {
    let tmp = tempfile::tempdir().unwrap();
    let storage = LinkStorage::new();
    let mode = bald_env::CacheMode::Path(tmp.path().join("cache"));
    let cache = open_for_output(&storage, &mode, &tmp.path().join("out"), 1, 1, 1, true).unwrap();
    let read = CacheHandles::new(Some(&cache)).commit().read();
    let initial = vec![0, 0, 2, 2, 4, 4, 6];
    let mut seed = 17u64;
    for step in 0..100 {
        let mut targets = vec![0, 0, 2, 2, 4, 4, 0];
        if step % 3 != 0 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            targets[step % 6] = seed as usize % 6;
        }
        let equal = |a: usize, b: usize, classes: &[u32]| {
            classes[a] == classes[b] && classes[targets[a]] == classes[targets[b]]
        };
        let expected = crate::refine_classes(initial.clone(), |i| std::iter::once(targets[i]), |_, _| 0, equal);
        let session = Session::open_proven(read, bald_relink_reuse::ReuseStore::Scratch("test-icf")).unwrap();
        let actual = super::refine(
            initial.clone(),
            |i| std::iter::once(targets[i]),
            |_, _| 0,
            equal,
            Some(&session),
            bald_relink_reuse::PlanPhase::Icf,
        );
        assert_eq!(actual, expected, "step {step}: {targets:?}");
        session.save();
    }
}

#[test]
fn component_positions_have_canonical_keys_and_reuse_classes() {
    use bald_relink_reuse::Key;
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
    let directory = tempfile::tempdir().unwrap();
    let storage = LinkStorage::new();
    let cache = open_for_output(
        &storage,
        &bald_env::CacheMode::Path(directory.path().join("cache")),
        &directory.path().join("out"),
        1,
        1,
        1,
        true,
    )
    .unwrap();
    let read = CacheHandles::new(Some(&cache)).commit().read();
    let calls = AtomicUsize::new(0);
    let targets = [1, 0, 3, 2];
    let equal = |a: usize, b: usize, classes: &[u32]| {
        calls.fetch_add(1, Relaxed);
        classes[a] == classes[b]
    };
    let run = |session: &Session| {
        super::refine(
            vec![0, 0, 2, 2],
            |i| std::iter::once(targets[i]),
            |i, classes| u64::from(classes[i]),
            equal,
            Some(session),
            bald_relink_reuse::PlanPhase::Icf,
        )
    };
    let mut key = Key::default();
    key.bytes(b"icf-component");
    key.bytes(b"icf");
    // Both components have the same canonical local graph, whose key words
    // are spelled out here independently of the implementation.
    for word in [2, 0, 0, 1, 1, 0, 0, 1, 0] {
        key.word(word);
    }
    let key = key.finish();
    let session = Session::open_proven(read, bald_relink_reuse::ReuseStore::Scratch("component-key")).unwrap();
    assert_eq!(run(&session), [0, 0, 2, 2]);
    assert_eq!(&*session.recorded(key).unwrap(), b"[0,0]");
    let cold = calls.swap(0, Relaxed);
    session.save_current();
    drop(session);
    let session = Session::open_proven(read, bald_relink_reuse::ReuseStore::Scratch("component-key")).unwrap();
    assert_eq!(&*session.probe(key).unwrap(), b"[0,0]");
    assert_eq!(run(&session), [0, 0, 2, 2]);
    assert!(calls.load(Relaxed) < cold, "cached components must skip final equality work");
}
