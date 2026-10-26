use super::label_only_assembler;
use bald_binary_read::endian::Endian;
use bald_output_gdb_units::{DebugSections, units};

fn word(bytes: &mut Vec<u8>, value: u64, size: usize, endian: Endian) {
    match endian {
        Endian::Little => bytes.extend_from_slice(&value.to_le_bytes()[..size]),
        Endian::Big => bytes.extend_from_slice(&value.to_be_bytes()[8 - size..]),
    }
}

fn fixture(
    version: u16,
    wide: bool,
    endian: Endian,
    language: u16,
    tag: u8,
    children: bool,
    unit_kind: u8,
) -> (Vec<u8>, Vec<u8>) {
    let width = if wide { 8 } else { 4 };
    let mut body = Vec::new();
    word(&mut body, u64::from(version), 2, endian);
    if version == 5 {
        body.extend([unit_kind, 8]);
        word(&mut body, 0, width, endian);
        if unit_kind == 4 || unit_kind == 5 {
            word(&mut body, 123, 8, endian);
        }
    } else {
        word(&mut body, 0, width, endian);
        body.push(8);
    }
    body.push(1);
    word(&mut body, u64::from(language), 2, endian);
    body.push(2);
    body.extend_from_slice(b"assembly_label\0");
    word(&mut body, 0x1234, 8, endian);
    body.push(0);
    let mut info = Vec::new();
    if wide {
        word(&mut info, u64::from(u32::MAX), 4, endian);
    }
    word(&mut info, body.len() as u64, width, endian);
    info.extend(body);
    let abbrev = vec![
        1,
        0x11,
        1,
        0x13,
        5,
        0,
        0,
        2,
        tag,
        u8::from(children),
        3,
        8,
        0x11,
        1,
        0,
        0,
        0,
    ];
    (info, abbrev)
}

fn proof(info: &[u8], abbrev: &[u8], endian: Endian) -> bool {
    let parsed = units(info, false, endian).unwrap();
    assert_eq!(parsed.len(), 1);
    let sections = DebugSections {
        endian,
        info,
        abbrev,
        ..DebugSections::default()
    };
    label_only_assembler(&sections, &parsed[0])
}

#[test]
fn flat_assembler_labels_are_proven_for_both_widths_and_byte_orders() {
    for version in [2, 4, 5] {
        for wide in [false, true] {
            for endian in [Endian::Little, Endian::Big] {
                let (info, abbrev) = fixture(version, wide, endian, 0x8001, 0x0a, false, 1);
                assert!(proof(&info, &abbrev, endian));
            }
        }
    }
}

#[test]
fn unknown_unit_shapes_do_not_relax_the_coverage_requirement() {
    let endian = Endian::Little;
    for (language, tag, children, kind) in [
        (4, 0x0a, false, 1),      // C++ with labels is outside this proof.
        (0x8001, 0x13, false, 1), // An assembler CU containing a named type.
        (0x8001, 0x2e, false, 1), // Subprograms require name-index entries.
        (0x8001, 0x3d, false, 1), // Imported units can bring in names.
        (0x8001, 0x0a, true, 1),  // Nested DIEs are not proved empty.
        (0x8001, 0x0a, false, 4), // A skeleton may have external DIEs.
        (0x8001, 0x0a, false, 5), // Split compile units are conservative too.
    ] {
        let (info, abbrev) = fixture(5, false, endian, language, tag, children, kind);
        assert!(!proof(&info, &abbrev, endian));
    }
}

#[test]
fn malformed_or_indirect_metadata_fails_closed() {
    let endian = Endian::Little;
    let (info, abbrev) = fixture(4, false, endian, 0x8001, 0x0a, false, 1);
    let mut missing_terminator = abbrev.clone();
    missing_terminator.pop();
    assert!(!proof(&info, &missing_terminator, endian));
    let mut duplicate = abbrev[..abbrev.len() - 1].to_vec();
    duplicate.extend_from_slice(&abbrev);
    assert!(!proof(&info, &duplicate, endian));
    let mut indirect = abbrev.clone();
    indirect[4] = 0x16;
    assert!(!proof(&info, &indirect, endian));
    let mut split_name = abbrev.clone();
    split_name.splice(3..4, [0xb0, 0x42]); // DW_AT_GNU_dwo_name.
    assert!(!proof(&info, &split_name, endian));
    let parsed = units(&info, false, endian).unwrap();
    let short = DebugSections {
        info: &info[..info.len() - 1],
        abbrev: &abbrev,
        ..DebugSections::default()
    };
    assert!(!label_only_assembler(&short, &parsed[0]));
}
