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
