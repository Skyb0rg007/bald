use bald_binary_read::endian::Endian;
use bald_output_gdb_units::{DebugSections, Unit};

/// LLD builds the `.gdb_index` address area from the live input
/// sections a unit's ranges name, so a range in a section that
/// `--gc-sections`/COMDAT discarded contributes nothing. In the image such a
/// range shows up through its base address, which the linker tombstoned (0 in
/// `.debug_addr`/`.debug_rnglists` for both LLD and GNU personalities),
/// including a `DW_RLE_offset_pair` after a zero-tombstoned base.
#[test]
fn offset_pairs_from_a_zero_tombstoned_base_are_not_indexed() {
    let endian = Endian::Little;
    // .debug_addr: an 8-byte header, then [dead base = 0, live base = 0x401000].
    let mut addr = vec![0; 8];
    addr.extend_from_slice(&0u64.to_le_bytes());
    addr.extend_from_slice(&0x40_1000u64.to_le_bytes());
    // .debug_rnglists list (no header needed for DW_FORM_sec_offset 0):
    // base_addressx 0; offset_pair 0x20..0x2d; base_addressx 1;
    // offset_pair 0..3; end_of_list.
    let rnglists = [1, 0, 4, 0x20, 0x2d, 1, 1, 4, 0, 3, 0];
    // DW_TAG_compile_unit, no children, DW_AT_low_pc/addr, DW_AT_ranges/sec_offset.
    let abbrev = [1, 0x11, 0, 0x11, 0x01, 0x55, 0x17, 0, 0, 0];
    let mut info = vec![1];
    info.extend_from_slice(&0u64.to_le_bytes());
    info.extend_from_slice(&0u32.to_le_bytes());
    let sections = DebugSections {
        endian,
        info: &info,
        abbrev: &abbrev,
        rnglists: &rnglists,
        addr: &addr,
        ..DebugSections::default()
    };
    let unit = Unit {
        offset: 0,
        length: info.len() as u64,
        version: 5,
        addr_size: 8,
        offset_size: 4,
        abbrev_offset: 0,
        type_signature: None,
        type_offset: 0,
        die_offset: 0,
        end_offset: info.len(),
    };
    let ranges = bald_output_gdb_units::reuse::ranges(&sections, &unit, None).unwrap();
    assert_eq!(ranges, [(0x40_1000, 0x40_1003)]);
}
