use bald_binary_read::endian::Endian;
use bald_output_gdb_units::{DebugSections, unit_ranges, units};

fn integer(out: &mut Vec<u8>, value: u64, width: usize, endian: Endian) {
    match endian {
        Endian::Little => out.extend_from_slice(&value.to_le_bytes()[..width]),
        Endian::Big => out.extend_from_slice(&value.to_be_bytes()[8 - width..]),
    }
}

fn check(form: u8, depth: usize, ranges: bool, endian: Endian, dwarf64: bool) {
    let width = if dwarf64 { 8 } else { 4 };
    let abbrev = vec![
        1,
        0x11,
        0,
        0x11,
        1,
        if ranges { 0x55 } else { 0x12 },
        if depth == 0 { form } else { 0x16 },
        0,
        0,
        0,
    ];
    let mut body = Vec::new();
    integer(&mut body, 5, 2, endian);
    body.extend_from_slice(&[1, 8]);
    integer(&mut body, 0, width, endian);
    body.push(1);
    integer(&mut body, 0x1000, 8, endian);
    if depth > 0 {
        body.extend(std::iter::repeat_n(0x16, depth - 1));
        body.push(form);
    }
    let index_width = match form {
        0x2a => 2,
        0x2b => 3,
        0x2c | 0x06 => 4,
        0x01 => 8,
        0x17 => width,
        _ => 1,
    };
    let value = match form {
        0x01 => 0x1020,
        0x06 => 32,
        0x17 => {
            if dwarf64 {
                28
            } else {
                16
            }
        }
        _ => u64::from(!ranges),
    };
    integer(&mut body, value, index_width, endian);
    let mut info = Vec::new();
    if dwarf64 {
        integer(&mut info, u64::from(u32::MAX), 4, endian);
    }
    integer(&mut info, body.len() as u64, width, endian);
    info.extend(body);
    let mut addr = Vec::new();
    if dwarf64 {
        integer(&mut addr, u64::from(u32::MAX), 4, endian);
    }
    integer(&mut addr, 20, width, endian);
    integer(&mut addr, 5, 2, endian);
    addr.extend_from_slice(&[8, 0]);
    integer(&mut addr, 0x1000, 8, endian);
    integer(&mut addr, 0x1020, 8, endian);
    let mut rnglists = Vec::new();
    if dwarf64 {
        integer(&mut rnglists, u64::from(u32::MAX), 4, endian);
    }
    integer(&mut rnglists, 26 + width as u64, width, endian);
    integer(&mut rnglists, 5, 2, endian);
    rnglists.extend_from_slice(&[8, 0]);
    integer(&mut rnglists, 1, 4, endian);
    integer(&mut rnglists, width as u64, width, endian);
    rnglists.push(6); // DW_RLE_start_end
    integer(&mut rnglists, 0x1000, 8, endian);
    integer(&mut rnglists, 0x1020, 8, endian);
    rnglists.push(0); // DW_RLE_end_of_list
    let sections = DebugSections {
        endian,
        info: &info,
        abbrev: &abbrev,
        addr: &addr,
        rnglists: &rnglists,
        ..DebugSections::default()
    };
    let unit = units(&info, false, endian).unwrap().remove(0);
    assert_eq!(
        unit_ranges(&sections, &unit).unwrap(),
        [(0x1000, 0x1020)],
        "form {form:#x}, depth {depth}, dwarf64 {dwarf64}"
    );
    // An indirect value may not borrow its missing payload from a following CU.
    if depth > 0 {
        let mut truncated = info.clone();
        truncated.pop();
        let mut unit = unit;
        unit.end_offset -= 1;
        truncated.extend_from_slice(&info);
        let sections = DebugSections {
            info: &truncated,
            ..sections
        };
        assert!(unit_ranges(&sections, &unit).is_err());
    }
}

#[test]
fn indirect_high_pc_keeps_its_indexed_address_class() {
    for endian in [Endian::Little, Endian::Big] {
        for dwarf64 in [false, true] {
            for form in [0x01, 0x06, 0x1b, 0x29, 0x2a, 0x2b, 0x2c] {
                for depth in [0, 1, 2, 64] {
                    check(form, depth, false, endian, dwarf64);
                }
            }
        }
    }
}

#[test]
fn indirect_rnglistx_keeps_its_offset_table_lookup() {
    for endian in [Endian::Little, Endian::Big] {
        for dwarf64 in [false, true] {
            for form in [0x17, 0x23] {
                for depth in [0, 1, 2, 64] {
                    check(form, depth, true, endian, dwarf64);
                }
            }
        }
    }
}
