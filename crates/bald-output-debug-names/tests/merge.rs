mod reference;
use bald_binary_read::endian::Endian;
use bald_output_debug_names::merge;

fn unit(endian: Endian, cu: u32) -> Vec<u8> {
    let abbreviation = [1, 0x34, 3, 0x13, 4, 0x19, 0, 0, 0];
    let mut bytes = vec![0; 4];
    bytes.extend_from_slice(&endian.bytes16(5));
    bytes.extend_from_slice(&[0, 0]);
    // One CU, bucket, name and entry; no type units or augmentation.
    for value in [
        1,
        0,
        0,
        1,
        1,
        abbreviation.len() as u32,
        0,
        cu,
        1,
        0x7c9b_0c46,
        1,
        0,
    ] {
        bytes.extend_from_slice(&endian.bytes32(value));
    }
    bytes.extend_from_slice(&abbreviation);
    bytes.push(1);
    bytes.extend_from_slice(&endian.bytes32(17));
    bytes.push(0);
    bytes.resize(bytes.len().next_multiple_of(4), 0);
    let length = bytes.len() as u32 - 4;
    bytes[..4].copy_from_slice(&endian.bytes32(length));
    bytes
}

#[test]
fn coalesces_names_and_rebases_implicit_compilation_unit_indexes() {
    for endian in [Endian::Little, Endian::Big] {
        let names = [unit(endian, 12), unit(endian, 24)].concat();
        let merged = merge(&names, b"\0name\0", endian).unwrap();
        assert_eq!(endian.read32(&merged, 8), Some(2));
        assert_eq!(endian.read32(&merged, 24), Some(1));
        assert_eq!(endian.read32(&merged, 36), Some(12));
        assert_eq!(endian.read32(&merged, 40), Some(24));
        assert_eq!(merge(&merged, b"\0name\0", endian).unwrap(), merged);
    }
}

#[test]
fn rejects_truncation_bad_counts_and_unsupported_units() {
    for endian in [Endian::Little, Endian::Big] {
        let original = unit(endian, 12);
        for length in 1..original.len() {
            assert!(
                merge(&original[..length], b"\0name\0", endian).is_err(),
                "{endian:?}: {length}"
            );
        }
        for (at, value) in [
            (0, u32::MAX),
            (8, u32::MAX),
            (12, 1),
            (24, u32::MAX),
            (28, u32::MAX),
        ] {
            let mut bad = original.clone();
            bad[at..at + 4].copy_from_slice(&endian.bytes32(value));
            assert!(
                merge(&bad, b"\0name\0", endian).is_err(),
                "{endian:?}: {at}"
            );
        }
        assert!(merge(&original, b"\0unterminated", endian).is_err());
    }
}

#[test]
fn name_scanning_and_hashing_preserve_complete_merged_bytes() {
    for endian in [Endian::Little, Endian::Big] {
        let mut strings = vec![0];
        let mut names = Vec::new();
        for length in 0..512 {
            let offset = strings.len() as u32;
            for i in 0..length {
                strings.push(match (length + i) % 4 {
                    0 => b'A' + (i % 26) as u8,
                    1 => b'z' - (i % 26) as u8,
                    2 => b'0' + (i % 10) as u8,
                    _ => b'_',
                });
            }
            if length != 0 && length % 13 == 0 {
                strings.push(0xff);
            }
            strings.push(0);
            let mut input = unit(endian, length as u32 * 17);
            input[48..52].copy_from_slice(&endian.bytes32(offset));
            names.extend(input);
        }
        let expected = reference::merge(&names, &strings, endian).unwrap();
        assert_eq!(merge(&names, &strings, endian).unwrap(), expected);
    }
}

#[test]
fn borrowed_word_tables_match_reference_at_unaligned_offsets_and_truncations() {
    for endian in [Endian::Little, Endian::Big] {
        for augmentation in [0, 1, 3] {
            for strings in [b"\0name\0".as_slice(), b"\0\xc3\x84\0"] {
                let mut bytes = unit(endian, 12);
                bytes.splice(36..36, vec![b'X'; augmentation]);
                bytes[32..36].copy_from_slice(&endian.bytes32(augmentation as u32));
                let length = bytes.len() as u32 - 4;
                bytes[..4].copy_from_slice(&endian.bytes32(length));
                let expected = reference::merge(&bytes, strings, endian).unwrap();
                let mut unaligned = vec![0x55];
                unaligned.extend_from_slice(&bytes);
                assert_eq!(merge(&unaligned[1..], strings, endian).unwrap(), expected);
                // Update the outer length so each prefix reaches table parsing
                // rather than failing only the outer section-size check.
                for end in 4..bytes.len() {
                    let mut truncated = bytes[..end].to_vec();
                    truncated[..4].copy_from_slice(&endian.bytes32(end as u32 - 4));
                    let actual = merge(&truncated, strings, endian);
                    let expected = reference::merge(&truncated, strings, endian);
                    assert_eq!(actual.is_ok(), expected.is_ok(), "{endian:?}: {end}");
                    match (actual, expected) {
                        (Ok(actual), Ok(expected)) => assert_eq!(actual, expected),
                        (Err(actual), Err(expected)) => {
                            assert_eq!(actual.to_string(), expected.to_string());
                        }
                        _ => unreachable!(),
                    }
                }
                let bucket = 40 + augmentation;
                bytes[bucket..bucket + 4].copy_from_slice(&endian.bytes32(2));
                assert_eq!(
                    merge(&bytes, strings, endian).unwrap_err().to_string(),
                    "invalid .debug_names bucket index"
                );
            }
        }
    }
}

#[test]
fn accepts_type_unit_tables_and_preserves_compile_unit_entries() {
    for endian in [Endian::Little, Endian::Big] {
        let original = unit(endian, 12);
        let mut input = original.clone();
        input[12..16].copy_from_slice(&endian.bytes32(1));
        input[16..20].copy_from_slice(&endian.bytes32(1));
        input.splice(40..40, [0u8; 12]);
        let length = input.len() as u32 - 4;
        input[..4].copy_from_slice(&endian.bytes32(length));
        assert_eq!(
            merge(&input, b"\0name\0", endian).unwrap(),
            merge(&original, b"\0name\0", endian).unwrap()
        );
    }
}
