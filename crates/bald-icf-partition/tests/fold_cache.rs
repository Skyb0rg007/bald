use bald_cache_codec::indices;
use bald_icf_partition::folds::reuse;
use bald_input_cache_state::{CacheHandles, open_for_output};
use bald_input_storage::LinkStorage;
use bald_relink_reuse::Session;
use rustc_hash::FxHashMap;

#[test]
fn compact_and_legacy_fold_maps_reuse_and_bad_records_rebuild() {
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
    let rows = [
        [0, 0, 0, 1],
        [0, 2, 0, 3],
        [0, 4, 0, 5],
        [0, 6, 0, 7],
        [0, 8, 0, 9],
    ];
    let expected: FxHashMap<_, _> = rows.iter().map(|&[a, b, c, d]| ((a, b), (c, d))).collect();
    let binary = indices::encode(&rows).unwrap();
    let mut legacy = b" \n".to_vec();
    legacy.extend(serde_json::to_vec(&rows).unwrap());
    legacy.push(b' ');
    let mut truncated = binary.clone();
    truncated.pop();
    let mut impossible = binary.clone();
    impossible[8..16].fill(0xff);
    let invalid = indices::encode(&[[0usize, 0, 0, 10]; 4]).unwrap();
    let wrong_width = indices::encode(&[[0usize, 0, 0]; 4]).unwrap();
    let snapshots = [
        legacy,
        binary.clone(),
        truncated,
        impossible,
        invalid,
        wrong_width,
    ];
    let session = Session::open_proven(read, "fold-codec-test").unwrap();
    for (i, bytes) in snapshots.iter().enumerate() {
        session.record([i as u8; 16], bytes);
    }
    session.save_current();
    drop(session);
    let session = Session::open_proven(read, "fold-codec-test").unwrap();
    for i in 0..snapshots.len() {
        let mut rebuilt = false;
        let actual = reuse(
            Some(&session),
            [i as u8; 16],
            |object, section| object == 0 && section < 10,
            |a, b| (a, b),
            |(a, b)| [a, b],
            || {
                rebuilt = true;
                expected.clone()
            },
        );
        assert_eq!(actual, expected);
        assert_eq!(rebuilt, i >= 2);
        let recorded = session.recorded([i as u8; 16]).unwrap();
        if i != 0 {
            assert_eq!(indices::decode::<4>(&recorded), Some(rows.to_vec()));
        }
    }
    session.save_current();
    drop(session);
    let session = Session::open_proven(read, "fold-codec-test").unwrap();
    for i in 0..snapshots.len() {
        let actual = reuse(
            Some(&session),
            [i as u8; 16],
            |object, section| object == 0 && section < 10,
            |a, b| (a, b),
            |(a, b)| [a, b],
            || panic!("saved map must reuse"),
        );
        assert_eq!(actual, expected);
    }
}
