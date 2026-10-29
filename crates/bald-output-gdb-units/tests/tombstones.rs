use bald_binary_read::endian::Endian;
use bald_output_gdb_units::{DebugSections, Unit, read_ranges, unit_ranges};

fn address(out: &mut Vec<u8>, value: u64, width: u8, endian: Endian) {
    let bytes = match endian {
        Endian::Little => value.to_le_bytes()[..usize::from(width)].to_vec(),
        Endian::Big => value.to_be_bytes()[8 - usize::from(width)..].to_vec(),
    };
    out.extend(bytes);
}

#[test]
fn dead_dwarf5_ranges_do_not_overflow_or_hide_later_live_ranges() {
    for width in [4, 8] {
        let max = if width == 8 {
            u64::MAX
        } else {
            u64::from(u32::MAX)
        };
        for endian in [Endian::Little, Endian::Big] {
            for dead in [max, max - 1] {
                for kind in [3, 4, 7] {
                    let mut rnglists = Vec::new();
                    let mut addr = vec![0; 8];
                    address(&mut addr, dead, width, endian);
                    match kind {
                        3 => rnglists.extend([3, 0, 16]), // startx_length
                        4 => {
                            rnglists.push(5); // base_address + offset_pair
                            address(&mut rnglists, dead, width, endian);
                            rnglists.extend([4, 0, 16]);
                        }
                        7 => {
                            rnglists.push(7); // start_length
                            address(&mut rnglists, dead, width, endian);
                            rnglists.push(16);
                        }
                        _ => unreachable!(),
                    }
                    rnglists.push(7);
                    address(&mut rnglists, 0x1000, width, endian);
                    rnglists.extend([16, 0]);
                    let info = [1, 0, 0, 0, 0];
                    let sections = DebugSections {
                        endian,
                        info: &info,
                        abbrev: &[1, 0x11, 0, 0x55, 0x17, 0, 0, 0],
                        rnglists: &rnglists,
                        addr: &addr,
                        ..DebugSections::default()
                    };
                    let unit = Unit {
                        offset: 0,
                        length: 5,
                        version: 5,
                        addr_size: width,
                        offset_size: 4,
                        abbrev_offset: 0,
                        type_signature: None,
                        type_offset: 0,
                        die_offset: 0,
                        end_offset: 5,
                    };
                    assert_eq!(unit_ranges(&sections, &unit).unwrap(), [(0x1000, 0x1010)]);
                }
            }
        }
    }
}

#[test]
fn dead_dwarf4_base_is_skipped_until_a_live_base_selection() {
    for width in [4, 8] {
        let max = if width == 8 {
            u64::MAX
        } else {
            u64::from(u32::MAX)
        };
        for endian in [Endian::Little, Endian::Big] {
            for dead in [max, max - 1] {
                let mut ranges = Vec::new();
                for (start, end) in [(max, dead), (0, 16), (max, 0x1000), (0, 16), (0, 0)] {
                    address(&mut ranges, start, width, endian);
                    address(&mut ranges, end, width, endian);
                }
                assert_eq!(
                    read_ranges(&ranges, 0, 0, width, endian).unwrap(),
                    [(0x1000, 0x1010)]
                );
            }
        }
    }
    let mut malformed = Vec::new();
    for (start, end) in [(1, 16), (0, 0)] {
        address(&mut malformed, start, 8, Endian::Little);
        address(&mut malformed, end, 8, Endian::Little);
    }
    assert!(read_ranges(&malformed, 0, u64::MAX - 4, 8, Endian::Little).is_err());
}
