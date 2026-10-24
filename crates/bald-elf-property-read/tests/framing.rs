use bald_elf_property_read::read;

fn word(value: u32, big: bool) -> [u8; 4] {
    if big {
        value.to_be_bytes()
    } else {
        value.to_le_bytes()
    }
}

fn note(owner: &[u8], kind: u32, payload: &[u8], big: bool) -> Vec<u8> {
    let mut bytes = Vec::new();
    for value in [owner.len() as u32, payload.len() as u32, kind] {
        bytes.extend(word(value, big));
    }
    bytes.extend(owner);
    bytes.resize(bytes.len().next_multiple_of(4), 0xa5);
    bytes.extend(payload);
    bytes.resize(bytes.len().next_multiple_of(4), 0x5a);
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
                        let values = read(&bytes, big, elf32, |_, size| size == 4).unwrap();
                        assert_eq!(values, vec![(0xc000_0002, &property[8..12])]);
                    }
                }
            }
            for owner in [b"GNU".as_slice(), b"GNUx", b"GNU\0x"] {
                assert!(
                    read(&note(owner, 5, &property, big), big, elf32, |_, _| true)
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
                assert!(read(&bytes, big, elf32, |_, _| true).is_err());
            }
            let mut payload = Vec::new();
            payload.extend(word(0xc000_0002, big));
            payload.extend(word(u32::MAX, big));
            let bytes = note(b"GNU\0", 5, &payload, big);
            assert!(read(&bytes, big, elf32, |_, _| true).is_err());
            let mut huge = note(b"GNU\0", 5, &[], big);
            huge[4..8].copy_from_slice(&word(u32::MAX, big));
            assert!(read(&huge, big, elf32, |_, _| true).is_err());
            // Incomplete trailing framing is ignored, as opposed to recognized
            // GNU descriptors whose declared extent must be validated.
            for size in 0..12 {
                assert!(
                    read(&vec![0xff; size], big, elf32, |_, _| true)
                        .unwrap()
                        .is_empty()
                );
            }
        }
    }
}
