use bald_binary_read::endian::Endian;
use bald_output_debug_names::merge;

/// One DWARF 5 name index with one CU and one local type unit: name 1
/// ("name") has a single CU entry, name 2 ("tu_only") only a type-unit entry.
fn unit_with_type_unit_only_name(endian: Endian) -> Vec<u8> {
    // Abbreviation 1: DW_TAG_base_type, DW_IDX_die_offset/ref4.
    // Abbreviation 2: DW_TAG_base_type, DW_IDX_type_unit/data1, DW_IDX_die_offset/ref4.
    let abbreviations = [1, 0x24, 3, 0x13, 0, 0, 2, 0x24, 2, 0x0b, 3, 0x13, 0, 0, 0];
    let mut bytes = vec![0; 4];
    bytes.extend_from_slice(&endian.bytes16(5));
    bytes.extend_from_slice(&[0, 0]);
    // CU count, local TU count, foreign TU count, bucket count, name count,
    // abbreviation table size, augmentation size.
    for value in [1, 1, 0, 0, 2, abbreviations.len() as u32, 0] {
        bytes.extend_from_slice(&endian.bytes32(value));
    }
    bytes.extend_from_slice(&endian.bytes32(12)); // CU offset
    bytes.extend_from_slice(&endian.bytes32(0)); // TU offset
    // No buckets, so no hashes. String offsets, then entry offsets.
    for value in [1, 6, 0, 6] {
        bytes.extend_from_slice(&endian.bytes32(value));
    }
    bytes.extend_from_slice(&abbreviations);
    // Entry pool: name 1 at 0, name 2 at 6.
    bytes.push(1);
    bytes.extend_from_slice(&endian.bytes32(0x20));
    bytes.push(0);
    bytes.extend_from_slice(&[2, 0]);
    bytes.extend_from_slice(&endian.bytes32(0x30));
    bytes.push(0);
    bytes.resize(bytes.len().next_multiple_of(4), 0);
    let length = bytes.len() as u32 - 4;
    bytes[..4].copy_from_slice(&endian.bytes32(length));
    bytes
}

/// Every name in a DWARF 5 name index owns a non-empty entry list
/// (DWARF 5 §6.1.1.4.7; LLVM's verifier rejects empty lists).
#[test]
fn type_unit_only_names_are_not_emitted_with_empty_entry_lists() {
    for endian in [Endian::Little, Endian::Big] {
        let input = unit_with_type_unit_only_name(endian);
        let merged = merge(&input, b"\0name\0tu_only\0", endian).unwrap();
        // Header: length, version/padding, CU count, local TU count, foreign
        // TU count, bucket count, name count.
        assert_eq!(endian.read32(&merged, 8), Some(1), "one compile unit");
        assert_eq!(endian.read32(&merged, 24), Some(1), "only the name with a compile-unit entry remains");
    }
}
