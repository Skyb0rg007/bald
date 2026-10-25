//! A large byte count alone must not make a much larger note index worthwhile.
use bald_input_cache_notes::retained::RetainedNotes;
use bald_input_cache_notes::{CacheNoteRecord, cache_notes_encoded_len, encode_cache_notes};
use bald_input_name::NoteTime;

#[test]
fn many_small_notes_raise_the_digest_index_crossover() {
    let paths: Vec<_> = (0..300).map(|i| format!("object-{i}.o")).collect();
    let mut bytes = vec![
        0;
        cache_notes_encoded_len(
            paths.iter(),
            std::iter::empty::<&str>(),
            std::iter::empty::<&str>(),
        )
        .unwrap()
    ];
    let time = NoteTime {
        mtime_ns: 20,
        stamp: 30,
    };
    encode_cache_notes(
        paths.iter().map(|path| CacheNoteRecord {
            path,
            size: 10,
            time,
            content_hash: 40,
        }),
        std::iter::empty::<&str>(),
        std::iter::empty::<&str>(),
        &mut bytes,
    )
    .unwrap();
    assert!(RetainedNotes::for_large_inputs(&bytes, 0, [1 << 20].into_iter()).is_none());
    let retained = RetainedNotes::for_large_inputs(&bytes, 0, [300 * 4096].into_iter()).unwrap();
    assert_eq!(retained.content_hash(&paths[0], 10, time), Some(40));
}
