use bald_macho_input::{archive::scan_archive_symbols, parse_bytes};
use bald_macho_types::{
    CPU_TYPE_ARM64, LC_LINKER_OPTION, LC_SYMTAB, MH_MAGIC_64, MH_OBJECT, MachHeader64, N_ABS,
    N_EXT, N_UNDF, N_WEAK_REF, Nlist64, SymtabCommand,
};

fn object() -> Vec<u8> {
    let header = MachHeader64 {
        magic: MH_MAGIC_64,
        cputype: CPU_TYPE_ARM64,
        cpusubtype: 0,
        filetype: MH_OBJECT,
        ncmds: 1,
        sizeofcmds: 24,
        flags: 0,
        reserved: 0,
    };
    let strings = b"\0_common\0_undefined\0_weak\0_local\0_absolute\0";
    let symbols = [
        Nlist64 {
            n_strx: 1,
            n_type: N_UNDF | N_EXT,
            n_sect: 0,
            n_desc: 0,
            n_value: 8,
        },
        Nlist64 {
            n_strx: 9,
            n_type: N_UNDF | N_EXT,
            n_sect: 0,
            n_desc: 0,
            n_value: 0,
        },
        Nlist64 {
            n_strx: 20,
            n_type: N_UNDF | N_EXT,
            n_sect: 0,
            n_desc: N_WEAK_REF,
            n_value: 0,
        },
        Nlist64 {
            n_strx: 26,
            n_type: N_UNDF,
            n_sect: 0,
            n_desc: 0,
            n_value: 0,
        },
        Nlist64 {
            n_strx: 33,
            n_type: N_ABS | N_EXT,
            n_sect: 0,
            n_desc: 0,
            n_value: 42,
        },
    ];
    let table = SymtabCommand {
        cmd: LC_SYMTAB,
        cmdsize: 24,
        symoff: 56,
        nsyms: symbols.len() as u32,
        stroff: 56 + 16 * symbols.len() as u32,
        strsize: strings.len() as u32,
    };
    let mut data = bytemuck::bytes_of(&header).to_vec();
    data.extend_from_slice(bytemuck::bytes_of(&table));
    data.extend_from_slice(bytemuck::cast_slice(&symbols));
    data.extend_from_slice(strings);
    data
}

#[test]
fn summary_matches_full_parser_and_borrows_names() {
    let data = object();
    let parsed = parse_bytes("test".into(), &data).unwrap();
    let summary = scan_archive_symbols("test", &data).unwrap().unwrap();
    let defined: Vec<_> = parsed
        .symbols
        .iter()
        .filter(|s| s.is_ext() && (s.is_defined_sect() || s.is_common() || s.is_absolute()))
        .map(|s| parsed.sym_name(s))
        .collect();
    let undefined: Vec<_> = parsed
        .symbols
        .iter()
        .filter(|s| s.is_ext() && s.is_undef() && !s.is_common())
        .map(|s| parsed.sym_name(s))
        .collect();
    assert_eq!(summary.defined, defined);
    assert_eq!(summary.undefined, undefined);
    assert_eq!(summary.defined, [b"_common".as_slice(), b"_absolute"]);
    assert_eq!(
        summary.undefined,
        [b"_undefined".as_slice(), b"_weak".as_slice()]
    );
    assert!(data.as_ptr_range().contains(&summary.defined[0].as_ptr()));
}

#[test]
fn summary_checks_untrusted_counts_offsets_and_terminators() {
    for offset in [40, 44, 48, 52, 56] {
        let mut data = object();
        data[offset..offset + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(
            scan_archive_symbols("bad", &data).is_err(),
            "offset {offset}"
        );
    }
    let mut data = object();
    *data.last_mut().unwrap() = b'x';
    assert!(scan_archive_symbols("bad", &data).is_err());
}

#[test]
fn autolink_uses_the_full_parser() {
    let mut data = object();
    data[32..36].copy_from_slice(&LC_LINKER_OPTION.to_le_bytes());
    assert!(scan_archive_symbols("options", &data).unwrap().is_none());
}
