use bald_elf_incr_errata::codec::{Rewrite, Section, decode_section, encode_section};
fn section(input: u32) -> Section {
    let offset = 0x1000 + u64::from(input) * 128;
    Section {
        input,
        offset,
        address: offset + 0x400000,
        len: 24,
        capacity: 96,
        rewrites: vec![Rewrite {
            offset: offset + 16,
            original: 0x9b031040,
            applied: 0x14000002,
            stub: Some(offset + 24),
        }],
    }
}
#[test]
fn changed_rows_preserve_every_bit_and_reject_invalid_bounds_and_flags() {
    let mut row = section(9);
    row.offset = u64::MAX - 128;
    row.address = u64::MAX - 128;
    row.rewrites[0].offset = row.offset + 16;
    let bytes = encode_section(&row);
    assert_eq!(decode_section(&bytes), Some(row.clone()));
    for len in 0..bytes.len() {
        assert!(decode_section(&bytes[..len]).is_none());
    }
    row.capacity = 23;
    assert!(decode_section(&encode_section(&row)).is_none());
    row.capacity = 96;
    row.rewrites[0].offset = row.offset + 22;
    assert!(decode_section(&encode_section(&row)).is_none());
    let mut invalid = bytes;
    invalid.push(0);
    assert!(decode_section(&invalid).is_none());
}
