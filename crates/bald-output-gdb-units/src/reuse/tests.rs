use super::*;
use bald_dwarf_read::{
    DW_AT_ADDR_BASE, DW_AT_LOW_PC, DW_AT_RANGES, DW_AT_RNGLISTS_BASE, DW_FORM_ADDR,
    DW_FORM_RNGLISTX, DW_FORM_SEC_OFFSET,
};
fn info(version: u16, root: &[u8]) -> Vec<u8> {
    let mut body = version.to_le_bytes().to_vec();
    if version >= 5 {
        body.extend_from_slice(&[1, 8]);
        body.extend_from_slice(&0u32.to_le_bytes());
    } else {
        body.extend_from_slice(&0u32.to_le_bytes());
        body.push(8);
    }
    body.extend_from_slice(root);
    let mut info = (body.len() as u32).to_le_bytes().to_vec();
    info.extend(body);
    info
}
fn record(s: &DebugSections<'_>) -> Vec<u8> {
    let unit = super::super::units(s.info, false, s.endian)
        .unwrap()
        .remove(0);
    let mut spans = Vec::new();
    let mut trace = |kind, at, len, present| spans.push((kind, at, len, present));
    let ranges = coalesce(
        decoded_ranges(s, &unit, &mut trace).unwrap(),
        s.zero_is_mapped,
        unit.addr_size,
    );
    encode(s, spans, &ranges).unwrap()
}
fn legacy() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let mut root = vec![1];
    root.extend_from_slice(&0u64.to_le_bytes());
    root.extend_from_slice(&0u32.to_le_bytes());
    let abbrev = vec![
        1,
        0x11,
        0,
        DW_AT_LOW_PC as u8,
        DW_FORM_ADDR as u8,
        DW_AT_RANGES as u8,
        DW_FORM_SEC_OFFSET as u8,
        0,
        0,
        0,
    ];
    let ranges = [0x100u64, 0x110, 0, 0]
        .into_iter()
        .flat_map(u64::to_le_bytes)
        .collect();
    (info(4, &root), abbrev, ranges)
}
#[test]
fn only_consumed_legacy_ranges_and_abbreviations_invalidate_a_unit() {
    let (info, mut abbrev, mut ranges) = legacy();
    ranges.extend_from_slice(&[0xaa; 16]);
    let sections = DebugSections {
        info: &info,
        abbrev: &abbrev,
        ranges: &ranges,
        ..DebugSections::default()
    };
    let bytes = record(&sections);
    assert_eq!(decode(&bytes, &sections), Some(vec![(0x100, 0x110)]));
    ranges[32] ^= 1;
    let sections = DebugSections {
        info: &info,
        abbrev: &abbrev,
        ranges: &ranges,
        ..DebugSections::default()
    };
    assert_eq!(decode(&bytes, &sections), Some(vec![(0x100, 0x110)]));
    ranges[0] ^= 1;
    let sections = DebugSections {
        info: &info,
        abbrev: &abbrev,
        ranges: &ranges,
        ..DebugSections::default()
    };
    assert!(decode(&bytes, &sections).is_none());
    ranges[0] ^= 1;
    abbrev[4] ^= 1;
    let sections = DebugSections {
        info: &info,
        abbrev: &abbrev,
        ranges: &ranges,
        ..DebugSections::default()
    };
    assert!(decode(&bytes, &sections).is_none());
}
#[test]
fn unterminated_ranges_and_abbreviations_prove_their_old_end_of_section() {
    let (info, mut abbrev, mut ranges) = legacy();
    ranges.truncate(16);
    abbrev.pop();
    let s = DebugSections {
        info: &info,
        abbrev: &abbrev,
        ranges: &ranges,
        ..DebugSections::default()
    };
    let bytes = record(&s);
    ranges.extend([0x200u64, 0x210].into_iter().flat_map(u64::to_le_bytes));
    let s = DebugSections {
        info: &info,
        abbrev: &abbrev,
        ranges: &ranges,
        ..DebugSections::default()
    };
    assert!(decode(&bytes, &s).is_none());
    ranges.truncate(16);
    abbrev.push(0);
    let s = DebugSections {
        info: &info,
        abbrev: &abbrev,
        ranges: &ranges,
        ..DebugSections::default()
    };
    assert!(decode(&bytes, &s).is_none());
}
fn indexed() -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
    let abbrev = vec![
        1,
        0x11,
        0,
        DW_AT_ADDR_BASE as u8,
        DW_FORM_SEC_OFFSET as u8,
        DW_AT_RNGLISTS_BASE as u8,
        DW_FORM_SEC_OFFSET as u8,
        DW_AT_RANGES as u8,
        DW_FORM_RNGLISTX as u8,
        0,
        0,
        0,
    ];
    let mut root = vec![1];
    root.extend_from_slice(&8u32.to_le_bytes());
    root.extend_from_slice(&12u32.to_le_bytes());
    root.push(0);
    let mut lists = 16u32.to_le_bytes().to_vec();
    lists.extend_from_slice(&5u16.to_le_bytes());
    lists.extend_from_slice(&[8, 0]);
    lists.extend_from_slice(&1u32.to_le_bytes());
    lists.extend_from_slice(&4u32.to_le_bytes());
    lists.extend_from_slice(&[2, 0, 1, 0]);
    let mut addr = 20u32.to_le_bytes().to_vec();
    addr.extend_from_slice(&5u16.to_le_bytes());
    addr.extend_from_slice(&[8, 0]);
    addr.extend_from_slice(&0x100u64.to_le_bytes());
    addr.extend_from_slice(&0x200u64.to_le_bytes());
    (info(5, &root), abbrev, lists, addr)
}
#[test]
fn indexed_tables_prove_the_consumed_offset_entries_and_address_values() {
    let (info, abbrev, mut lists, mut addr) = indexed();
    let s = DebugSections {
        info: &info,
        abbrev: &abbrev,
        rnglists: &lists,
        addr: &addr,
        ..DebugSections::default()
    };
    let bytes = record(&s);
    assert_eq!(decode(&bytes, &s), Some(vec![(0x100, 0x200)]));
    // Adjacent reads become one address span, without broadening over gaps.
    assert_eq!(u32::from_le_bytes(bytes[4..8].try_into().unwrap()), 3);
    addr[0] ^= 1;
    let s = DebugSections {
        info: &info,
        abbrev: &abbrev,
        rnglists: &lists,
        addr: &addr,
        ..DebugSections::default()
    };
    assert!(decode(&bytes, &s).is_some());
    addr[8] ^= 1;
    let s = DebugSections {
        info: &info,
        abbrev: &abbrev,
        rnglists: &lists,
        addr: &addr,
        ..DebugSections::default()
    };
    assert!(decode(&bytes, &s).is_none());
    addr[8] ^= 1;
    lists[12] ^= 1;
    let s = DebugSections {
        info: &info,
        abbrev: &abbrev,
        rnglists: &lists,
        addr: &addr,
        ..DebugSections::default()
    };
    assert!(decode(&bytes, &s).is_none());
}
#[test]
fn a_formerly_missing_address_slot_cannot_silently_keep_an_empty_result() {
    let (info, abbrev, lists, mut addr) = indexed();
    addr.truncate(16);
    let s = DebugSections {
        info: &info,
        abbrev: &abbrev,
        rnglists: &lists,
        addr: &addr,
        ..DebugSections::default()
    };
    let bytes = record(&s);
    assert_eq!(decode(&bytes, &s), Some(vec![]));
    addr.extend_from_slice(&0x200u64.to_le_bytes());
    let s = DebugSections {
        info: &info,
        abbrev: &abbrev,
        rnglists: &lists,
        addr: &addr,
        ..DebugSections::default()
    };
    assert!(decode(&bytes, &s).is_none());
    assert_eq!(decode(&record(&s), &s), Some(vec![(0x100, 0x200)]));
}
#[test]
fn tombstones_are_read_at_the_unit_address_width() {
    let ranges = vec![
        (0xffff_ffff, 0x1_0000_0010),
        (0xffff_fffe, 0xffff_ffff),
        (0x100, 0x110),
    ];
    assert_eq!(coalesce(ranges.clone(), false, 4), [(0x100, 0x110)]);
    assert_eq!(coalesce(ranges, false, 8).len(), 2);
}
#[test]
fn dwarf5_ranges_without_rnglists_are_unknown_not_malformed() {
    // gold's `--strip-debug-gdb` keeps `.debug_info` but drops
    // `.debug_rnglists`.
    let mut root = vec![1];
    root.extend_from_slice(&0u32.to_le_bytes());
    let abbrev = [
        1,
        0x11,
        0,
        DW_AT_RANGES as u8,
        DW_FORM_SEC_OFFSET as u8,
        0,
        0,
        0,
    ];
    let info = info(5, &root);
    let sections = DebugSections {
        info: &info,
        abbrev: &abbrev,
        ..DebugSections::default()
    };
    let unit = super::super::units(&info, false, sections.endian)
        .unwrap()
        .remove(0);
    assert_eq!(super::super::unit_ranges(&sections, &unit).unwrap(), []);
}
