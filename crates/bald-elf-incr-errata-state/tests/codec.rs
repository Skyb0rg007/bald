use bald_elf_incr_errata_state::{Rewrite, Section, decode_section, encode_section};
fn section(input: u32) -> Section {
    let offset = 0x1000 + u64::from(input) * 128;
    Section {
        pool: true,
        input,
        offset,
        address: offset + 0x400000,
        len: 24,
        capacity: 96,
        reserved: vec![offset + 24],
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
    row.rewrites[0].stub = Some(row.offset + 25);
    row.reserved = vec![row.offset + 25];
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

#[test]
fn pool_rows_require_an_owned_tail_and_a_known_wire_flag() {
    let mut row = section(1);
    row.rewrites[0].stub = Some(row.offset + 16);
    assert!(decode_section(&encode_section(&row)).is_none());
    row.rewrites[0].stub = Some(row.offset + row.capacity - 4);
    assert!(decode_section(&encode_section(&row)).is_none());
    let mut bytes = encode_section(&section(1));
    bytes[12] = 2;
    assert!(decode_section(&bytes).is_none());
    bytes[..8].copy_from_slice(b"BA53SC03");
    assert!(decode_section(&bytes).is_none());
}

#[test]
fn reservations_are_complete_ordered_disjoint_and_owned() {
    let mut row = section(1);
    row.reserved.clear();
    assert!(decode_section(&encode_section(&row)).is_none());
    for reserved in [
        vec![row.offset + 20],
        vec![row.offset + 24, row.offset + 28],
        vec![row.offset + 32, row.offset + 24],
        vec![row.offset + 24, row.offset + 92],
    ] {
        row.reserved = reserved;
        assert!(decode_section(&encode_section(&row)).is_none());
    }
    row.reserved = vec![row.offset + 24, row.offset + 32];
    assert_eq!(decode_section(&encode_section(&row)), Some(row.clone()));
    row.pool = false;
    assert!(decode_section(&encode_section(&row)).is_none());
}
