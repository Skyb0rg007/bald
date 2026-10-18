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
        let expected = crate::refine_classes(
            initial.clone(),
            |i| std::iter::once(targets[i]),
            |_, _| 0,
            equal,
        );
        let session = Session::open_proven(read, "test-icf").unwrap();
        let actual = super::refine(
            initial.clone(),
            |i| std::iter::once(targets[i]),
            |_, _| 0,
            equal,
            Some(&session),
            "components",
        );
        assert_eq!(actual, expected, "step {step}: {targets:?}");
        session.save();
    }
}
