use bald_macho_input::{archive::scan_archive_symbols, parse_bytes};
use bald_macho_types::{
    CPU_TYPE_ARM64, LC_DATA_IN_CODE, LC_SEGMENT_64, LC_SYMTAB, MH_MAGIC_64, MH_OBJECT, MachHeader64, N_ABS, N_EXT,
    Nlist64, SegmentCommand64, SymtabCommand,
};

fn header(ncmds: u32, sizeofcmds: u32) -> Vec<u8> {
    bytemuck::bytes_of(&MachHeader64 {
        magic: MH_MAGIC_64,
        cputype: CPU_TYPE_ARM64,
        cpusubtype: 0,
        filetype: MH_OBJECT,
        ncmds,
        sizeofcmds,
        flags: 0,
        reserved: 0,
    })
    .to_vec()
}

fn object_with_symbol() -> Vec<u8> {
    let mut bytes = header(1, 24);
    bytes.extend_from_slice(bytemuck::bytes_of(&SymtabCommand {
        cmd: LC_SYMTAB,
        cmdsize: 24,
        symoff: 56,
        nsyms: 1,
        stroff: 72,
        strsize: 7,
    }));
    bytes.extend_from_slice(bytemuck::bytes_of(&Nlist64 {
        n_strx: 1,
        n_type: N_ABS | N_EXT,
        n_sect: 0,
        n_desc: 0,
        n_value: 42,
    }));
    bytes.extend_from_slice(b"\0value\0");
    bytes
}

#[test]
fn both_readers_check_the_declared_load_command_region() {
    let bytes = object_with_symbol();
    assert!(parse_bytes("valid".into(), &bytes).is_ok());
    assert!(scan_archive_symbols("valid", &bytes).unwrap().is_some());
    for (ncmds, sizeofcmds) in [(1u32, 0), (1, 8), (1, u32::MAX)] {
        let mut bytes = object_with_symbol();
        bytes[16..20].copy_from_slice(&ncmds.to_le_bytes());
        bytes[20..24].copy_from_slice(&sizeofcmds.to_le_bytes());
        assert!(parse_bytes("bad".into(), &bytes).is_err(), "ncmds={ncmds}, sizeofcmds={sizeofcmds}");
        assert!(scan_archive_symbols("bad", &bytes).is_err(), "ncmds={ncmds}, sizeofcmds={sizeofcmds}");
    }
}

#[test]
fn a_symbol_table_command_cannot_borrow_fields_from_following_data() {
    let mut bytes = object_with_symbol();
    bytes[20..24].copy_from_slice(&8u32.to_le_bytes());
    bytes[36..40].copy_from_slice(&8u32.to_le_bytes());
    assert!(parse_bytes("short-symtab".into(), &bytes).is_err());
}

#[test]
fn section_headers_must_fit_inside_their_segment_command() {
    let mut bytes = header(1, 72);
    bytes.extend_from_slice(bytemuck::bytes_of(&SegmentCommand64 {
        cmd: LC_SEGMENT_64,
        cmdsize: 72,
        segname: [0; 16],
        vmaddr: 0,
        vmsize: 0,
        fileoff: 0,
        filesize: 0,
        maxprot: 0,
        initprot: 0,
        nsects: 1,
        flags: 0,
    }));
    // A complete section record outside the declared command region.
    bytes.extend_from_slice(&[0; 80]);
    assert!(parse_bytes("short-segment".into(), &bytes).is_err());
}

#[test]
fn partial_data_in_code_entries_are_rejected() {
    let mut bytes = header(1, 16);
    for word in [LC_DATA_IN_CODE, 16, 48, 7] {
        bytes.extend_from_slice(&word.to_le_bytes());
    }
    bytes.extend_from_slice(&[0; 7]);
    assert!(parse_bytes("partial-data-in-code".into(), &bytes).is_err());
}

#[test]
fn zippered_objects_accept_each_declared_platform_in_either_order() {
    for platforms in [[1u32, 6], [6, 1], [2, 6]] {
        let mut bytes = header(2, 48);
        for platform in platforms {
            for word in [bald_macho_types::LC_BUILD_VERSION, 24, platform, 0, 0, 0] {
                bytes.extend_from_slice(&word.to_le_bytes());
            }
        }
        let object = parse_bytes("zippered.o".into(), &bytes).unwrap();
        for expected in [1, 2, 3, 6, 7] {
            assert_eq!(
                object.validate_platform(expected).is_ok(),
                platforms.contains(&expected),
                "{platforms:?} for target {expected}"
            );
        }
    }
}

#[test]
fn declared_command_area_may_have_unused_trailing_padding() {
    for (count, size) in [(0u32, 24u32), (1, 32)] {
        let mut bytes = object_with_symbol();
        bytes[16..20].copy_from_slice(&count.to_le_bytes());
        bytes[20..24].copy_from_slice(&size.to_le_bytes());
        assert!(parse_bytes("padded".into(), &bytes).is_ok());
        assert!(scan_archive_symbols("padded", &bytes).is_ok());
    }
}

#[test]
fn zippered_minimum_versions_follow_the_requested_platform() {
    let mut bytes = header(2, 48);
    for (platform, version) in [(1u32, 13 << 16), (6, 14 << 16 | 2 << 8)] {
        for word in [bald_macho_types::LC_BUILD_VERSION, 24, platform, version, 0, 0] {
            bytes.extend_from_slice(&word.to_le_bytes());
        }
    }
    let object = parse_bytes("zippered.o".into(), &bytes).unwrap();
    assert_eq!(object.minimum_os(1).unwrap(), 13 << 16);
    assert_eq!(object.minimum_os(6).unwrap(), 14 << 16 | 2 << 8);
    assert_eq!(object.minimum_os(2).unwrap(), 0);
}
