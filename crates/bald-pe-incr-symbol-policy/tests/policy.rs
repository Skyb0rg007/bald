use bald_cache_codec::Cursor;
use bald_pe_incr_symbol_policy::{decode, encode, read_shapes, write_shapes};
use bald_pe_write_plan::PeOptions;

#[test]
fn retained_names_and_linker_identities_have_separate_bounds() {
    let opts = PeOptions {
        coff_symbols: true,
        retain_symbols: Some(vec![b"first".to_vec(), b"second".to_vec()]),
        ..PeOptions::default()
    };
    let mut bytes = encode(&opts);
    bytes.truncate(bytes.len() - 8);
    bytes.extend_from_slice(&1u32.to_le_bytes());
    bytes.extend_from_slice(&91u128.to_le_bytes());
    bytes.extend_from_slice(&0u32.to_le_bytes());
    let policy = decode(&bytes).unwrap();
    let (flags, retain, identities) = (policy.flags, policy.retain, policy.linker);
    assert_eq!(flags & 21, 21);
    assert_eq!(retain.len(), 2);
    assert!(retain.contains(b"first".as_slice()));
    assert!(retain.contains(b"second".as_slice()));
    assert_eq!(identities.into_iter().collect::<Vec<_>>(), vec![91]);
    for n in 1..bytes.len() {
        assert!(decode(&bytes[..n]).is_err(), "accepted partial policy {n}");
    }
}

#[test]
fn ordinary_images_omit_symbol_shapes_from_the_cache() {
    let shape = [7; 16];
    let mut out = Vec::new();
    write_shapes(&mut out, &[], &[shape]);
    assert!(out.is_empty());
    let mut cursor = Cursor::new(&[31]);
    assert_eq!(read_shapes(&mut cursor, &[], 1), Some(Vec::new()));
    assert_eq!(cursor.array::<1>(), Some([31]));
    write_shapes(&mut out, &[1], &[shape]);
    out.push(31);
    let mut cursor = Cursor::new(&out);
    assert_eq!(read_shapes(&mut cursor, &[1], 1), Some(vec![shape]));
    assert_eq!(cursor.array::<1>(), Some([31]));
    assert!(read_shapes(&mut Cursor::new(&[0; 15]), &[1], 1).is_none());
}
