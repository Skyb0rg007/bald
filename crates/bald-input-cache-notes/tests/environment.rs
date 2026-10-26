use bald_input_cache_notes::environment::{matches_probe, snapshot, valid_notes};
use bald_input_cache_notes::{CacheNoteRecord, cache_notes_encoded_len, encode_cache_notes};

fn encode(record: &str) -> Vec<u8> {
    let length = cache_notes_encoded_len(
        std::iter::empty::<&str>(),
        [record].into_iter(),
        std::iter::empty::<&str>(),
    )
    .unwrap();
    let mut bytes = vec![0; length];
    encode_cache_notes(
        std::iter::empty::<CacheNoteRecord<'_>>(),
        [record].into_iter(),
        std::iter::empty::<&str>(),
        &mut bytes,
    )
    .unwrap();
    bytes
}

#[test]
fn environment_snapshot_validation_is_scoped_and_rejects_changed_proofs() {
    let record = snapshot(&["PATH", "BALD_ABSENT_ENV_PROBE_3278EFA"]);
    assert_eq!(matches_probe(&record), Some(true));
    let encoded = encode(&record);
    assert_ne!(encoded[12] & 1, 0);
    assert!(valid_notes(&encoded));
    let mut changed = record;
    let value = changed.find("PATH\0").unwrap() + 5;
    changed.insert(value, '0');
    assert_eq!(matches_probe(&changed), Some(false));
    assert!(!valid_notes(&encode(&changed)));
    let ordinary = encode("missing.a");
    assert_eq!(ordinary[12], 0);
    assert!(valid_notes(&ordinary));
}
