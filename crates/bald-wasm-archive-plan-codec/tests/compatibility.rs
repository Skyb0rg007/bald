use bald_wasm_archive_plan_codec::{Source, decode, decode_reads, encode, encode_reads};

const LEGACY: &str = include_str!("fixtures/archive-plan-v6.json");

#[test]
fn existing_archive_record_keeps_its_encoding_and_defaults() {
    let bytes = LEGACY.trim_end().as_bytes();
    let record = decode(bytes).unwrap();
    assert!(record.custom.is_empty());
    assert!(matches!(record.objects[0].source, Source::Eager(0)));
    assert!(matches!(record.objects[1].source, Source::Member(1)));
    assert!(matches!(record.objects[2].source, Source::Generated(0, 0)));
    assert_eq!(encode(&record).unwrap(), bytes);
}

#[test]
fn custom_masks_persist_and_generated_lto_bytes_remain_transient() {
    let mut record = decode(LEGACY.as_bytes()).unwrap();
    record.custom.push((1, vec![true, false]));
    let expected = encode(&record).unwrap();
    record.rounds[0].generated.push(vec![1, 2, 3]);
    assert_eq!(encode(&record).unwrap(), expected);
    let decoded = decode(&expected).unwrap();
    assert_eq!(decoded.custom, vec![(1, vec![true, false])]);
    assert!(decoded.rounds[0].generated.is_empty());
}

#[test]
fn existing_variant_index_keeps_its_encoding() {
    let bytes = b"[[0,2],[1]]";
    let reads = decode_reads(bytes).unwrap();
    assert_eq!(reads, vec![vec![0, 2], vec![1]]);
    assert_eq!(encode_reads(&reads).unwrap(), bytes);
}

#[test]
fn malformed_cache_payloads_are_rejected() {
    for bytes in [b"{".as_slice(), b"null", b"{}", b"[]"] {
        assert!(decode(bytes).is_none());
    }
    for bytes in [b"{".as_slice(), b"null", b"[1]", b"[[true]]"] {
        assert!(decode_reads(bytes).is_none());
    }
}
