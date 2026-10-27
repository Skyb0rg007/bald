use bald_elf_property_read::read;

fn word(value: u32, big: bool) -> [u8; 4] {
    if big {
        value.to_be_bytes()
    } else {
        value.to_le_bytes()
    }
}

fn note(owner: &[u8], kind: u32, payload: &[u8], big: bool) -> Vec<u8> {
    framed_note(owner, kind, payload, big, 4)
}

fn framed_note(owner: &[u8], kind: u32, payload: &[u8], big: bool, align: usize) -> Vec<u8> {
    let mut bytes = Vec::new();
    for value in [owner.len() as u32, payload.len() as u32, kind] {
        bytes.extend(word(value, big));
    }
    bytes.extend(owner);
    bytes.resize(bytes.len().next_multiple_of(align), 0xa5);
    bytes.extend(payload);
    bytes.resize(bytes.len().next_multiple_of(align), 0x5a);
    bytes
}

#[test]
fn foreign_owners_cannot_contribute_properties_or_hide_following_records() {
    for big in [false, true] {
        for elf32 in [false, true] {
            let mut property = Vec::new();
            property.extend(word(0xc000_0002, big));
            property.extend(word(4, big));
            property.extend(word(3, big));
            property.resize(if elf32 { 12 } else { 16 }, 0xe7);
            let valid = note(b"GNU\0", 5, &property, big);
            for length in 0..17 {
                let owner = vec![b'X'; length];
                for kind in [0, 5, u32::MAX] {
                    let foreign = note(&owner, kind, &property, big);
                    for reverse in [false, true] {
                        let bytes = if reverse {
                            [valid.as_slice(), foreign.as_slice()].concat()
                        } else {
                            [foreign.as_slice(), valid.as_slice()].concat()
                        };
                        let values = read(&bytes, big, elf32, 4, |_, size| size == 4).unwrap();
                        assert_eq!(values, vec![(0xc000_0002, &property[8..12])]);
                    }
                }
            }
            for owner in [b"GNU".as_slice(), b"GNUx", b"GNU\0x"] {
                assert!(
                    read(&note(owner, 5, &property, big), big, elf32, 4, |_, _| true)
                        .unwrap()
                        .is_empty()
                );
            }
        }
    }
}

#[test]
fn descriptor_cannot_borrow_header_or_payload_from_the_next_note() {
    for big in [false, true] {
        for elf32 in [false, true] {
            for size in 1..8 {
                let bytes = [
                    note(b"GNU\0", 5, &vec![0; size], big),
                    note(b"GNU\0", 5, &[0; 16], big),
                ]
                .concat();
                assert!(read(&bytes, big, elf32, 4, |_, _| true).is_err());
            }
            let mut payload = Vec::new();
            payload.extend(word(0xc000_0002, big));
            payload.extend(word(u32::MAX, big));
            let bytes = note(b"GNU\0", 5, &payload, big);
            assert!(read(&bytes, big, elf32, 4, |_, _| true).is_err());
            let mut huge = note(b"GNU\0", 5, &[], big);
            huge[4..8].copy_from_slice(&word(u32::MAX, big));
            assert!(read(&huge, big, elf32, 4, |_, _| true).is_err());
            // Incomplete trailing framing is ignored, as opposed to recognized
            // GNU descriptors whose declared extent must be validated.
            for size in 0..12 {
                assert!(
                    read(&vec![0xff; size], big, elf32, 4, |_, _| true)
                        .unwrap()
                        .is_empty()
                );
            }
        }
    }
}

fn and_property(big: bool, elf32: bool, value: u32) -> Vec<u8> {
    let mut property = Vec::new();
    property.extend(word(0xc000_0002, big));
    property.extend(word(4, big));
    property.extend(word(value, big));
    property.resize(if elf32 { 12 } else { 16 }, 0);
    property
}

#[test]
fn eight_aligned_sections_pad_foreign_names_and_descriptors_to_eight() {
    // GNU ld and LLD frame every note of an 8-aligned section by 8.
    for big in [false, true] {
        let property = and_property(big, false, 3);
        for length in 0..17 {
            for descsz in [0, 1, 4, 8, 12] {
                let foreign = framed_note(&vec![b'X'; length], 1, &vec![0; descsz], big, 8);
                let bytes = [foreign, framed_note(b"GNU\0", 5, &property, big, 8)].concat();
                let values = read(&bytes, big, false, 8, |_, size| size == 4).unwrap();
                assert_eq!(
                    values,
                    vec![(0xc000_0002, &property[8..12])],
                    "{length} {descsz}"
                );
            }
        }
        // GNU ld parses no note of a section aligned to neither 4 nor 8.
        let bytes = framed_note(b"GNU\0", 5, &property, big, 8);
        assert!(
            read(&bytes, big, false, 16, |_, _| true)
                .unwrap()
                .is_empty()
        );
        assert_eq!(read(&bytes, big, false, 1, |_, _| true).unwrap().len(), 1);
    }
}

#[test]
fn truncated_descriptors_never_read_the_next_note() {
    for big in [false, true] {
        for elf32 in [false, true] {
            let property = and_property(big, elf32, 3);
            let neighbor = note(b"GNU\0", 5, &and_property(big, elf32, 1), big);
            for size in 0..property.len() {
                let mut first = note(b"GNU\0", 5, &property[..size], big);
                // The neighbor's header follows the shortened descriptor.
                first.extend(&neighbor);
                let error = read(&first, big, elf32, 4, |_, size| size == 4).unwrap_err();
                // GNU ld: the descriptor is too short or misaligned for the
                // class, or its one header's payload is missing, whatever
                // bytes follow it.
                let expected = if size == 8 {
                    "corrupt GNU_PROPERTY_TYPE (5) type (0xc0000002) datasz: 0x4".to_owned()
                } else {
                    format!("corrupt GNU_PROPERTY_TYPE (5) size: {size:#x}")
                };
                assert_eq!(error, expected, "{big} {elf32} {size}");
            }
        }
    }
}

#[test]
fn property_payloads_stay_inside_their_descriptor() {
    for big in [false, true] {
        for elf32 in [false, true] {
            let align = if elf32 { 4 } else { 8 };
            // A descriptor holding one header whose payload would be the
            // neighbor's bytes.
            let mut descriptor = Vec::new();
            descriptor.extend(word(0xc000_0002, big));
            descriptor.extend(word(4, big));
            descriptor.resize(align.max(8), 0);
            let mut bytes = note(b"GNU\0", 5, &descriptor, big);
            bytes.extend(note(b"GNU\0", 5, &and_property(big, elf32, 1), big));
            assert_eq!(
                read(&bytes, big, elf32, 4, |_, _| true).unwrap_err(),
                "corrupt GNU_PROPERTY_TYPE (5) type (0xc0000002) datasz: 0x4"
            );
        }
    }
}
