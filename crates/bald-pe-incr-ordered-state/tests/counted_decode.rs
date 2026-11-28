use bald_binary_read::endian::{ByteOrder, Le};
use bald_pe_incr_ordered_state::{Row, TLS, decode_rows};

// Hand-written wire fields keep this independent of the current encoder.
fn fixture() -> (Vec<u8>, Row) {
    let mut bytes = 1u64.to_le_bytes().to_vec();
    for word in [7u32, 11, 3, 16] {
        bytes.extend_from_slice(&word.to_le_bytes());
    }
    for word in [1u64 << 40, 8, 1] {
        bytes.extend_from_slice(&word.to_le_bytes());
    }
    bytes.push(0xff);
    bytes.extend_from_slice(&6u64.to_le_bytes());
    bytes.extend_from_slice(b".tls$M");
    bytes.extend_from_slice(&2u64.to_le_bytes());
    for (key, value) in [(1u128 << 100, 23u32), (u128::MAX, u32::MAX)] {
        bytes.extend_from_slice(&key.to_le_bytes());
        bytes.extend_from_slice(&value.to_le_bytes());
    }
    let row = Row {
        owner: 7,
        ordinal: 11,
        output: 3,
        alignment: 16,
        offset: 1u64 << 40,
        len: 8,
        key: vec![0xff],
        name: b".tls$M".to_vec(),
        definitions: vec![(1u128 << 100, 23), (u128::MAX, u32::MAX)],
    };
    (bytes, row)
}

#[test]
fn counted_rows_preserve_values_and_reject_truncation_and_forged_counts() {
    let (bytes, row) = fixture();
    assert_eq!(decode_rows(&bytes, TLS), Some(vec![row.clone()]));
    let mut pair = 2u64.to_le_bytes().to_vec();
    pair.extend_from_slice(&bytes[8..]);
    pair.extend_from_slice(&bytes[8..]);
    assert_eq!(decode_rows(&pair, TLS), Some(vec![row.clone(), row]));
    for end in 0..pair.len() {
        assert_eq!(decode_rows(&pair[..end], TLS), None, "prefix {end}");
    }
    for count in [0u64, 2, u64::MAX] {
        let mut bad = bytes.clone();
        Le::put_at::<u64>(&mut bad, 0, count);
        assert_eq!(decode_rows(&bad, TLS), None);
    }
    for count in [0u64, 1, 3, u64::MAX] {
        let mut bad = bytes.clone();
        Le::put_at::<u64>(&mut bad, 63, count);
        assert_eq!(decode_rows(&bad, TLS), None);
    }
    assert_eq!(decode_rows(&0u64.to_le_bytes(), TLS), Some(Vec::new()));
    assert_eq!(decode_rows(&bytes, 1), None);
    assert_eq!(decode_rows(&bytes, 2), None);
}

#[test]
fn counted_definitions_still_reject_duplicate_and_descending_keys() {
    let (bytes, _) = fixture();
    for key in [0u128, 1u128 << 100] {
        let mut bad = bytes.clone();
        bad[91..107].copy_from_slice(&key.to_le_bytes());
        assert_eq!(decode_rows(&bad, TLS), None);
    }
}
