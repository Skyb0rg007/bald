use bald_macho::{
    ARM64_RELOC_BRANCH26, ARM64_RELOC_SUBTRACTOR, ARM64_RELOC_UNSIGNED, CPU_SUBTYPE_ARM64_ALL,
    CPU_TYPE_ARM64, LC_SEGMENT_64, LC_SYMTAB, MH_DYLIB, MH_MAGIC_64, MH_OBJECT, MachHeader64,
    N_ABS, N_EXT, N_INDR, N_SECT, Nlist64, RelocationInfo, S_REGULAR, S_ZEROFILL, Section64,
    SegmentCommand64, SymtabCommand,
};
use bald_macho_dylib::parse_dylib_bytes;
use bald_macho_input::parse_bytes;

fn object_with_relocation(address: i32, section_type: u32) -> Vec<u8> {
    const COMMAND_SIZE: u32 = 72 + 80;
    const CONTENT_OFFSET: u32 = 32 + COMMAND_SIZE;
    const CONTENT_SIZE: u32 = 8;
    const RELOCATION_OFFSET: u32 = CONTENT_OFFSET + CONTENT_SIZE;

    let header = MachHeader64 {
        magic: MH_MAGIC_64,
        cputype: CPU_TYPE_ARM64,
        cpusubtype: CPU_SUBTYPE_ARM64_ALL,
        filetype: MH_OBJECT,
        ncmds: 1,
        sizeofcmds: COMMAND_SIZE,
        flags: 0,
        reserved: 0,
    };
    let segment = SegmentCommand64 {
        cmd: LC_SEGMENT_64,
        cmdsize: COMMAND_SIZE,
        segname: [0; 16],
        vmaddr: 0,
        vmsize: u64::from(CONTENT_SIZE),
        fileoff: u64::from(CONTENT_OFFSET),
        filesize: u64::from(CONTENT_SIZE),
        maxprot: 0,
        initprot: 0,
        nsects: 1,
        flags: 0,
    };
    let mut sectname = [0; 16];
    sectname[..6].copy_from_slice(b"__data");
    let mut segname = [0; 16];
    segname[..6].copy_from_slice(b"__DATA");
    let section = Section64 {
        sectname,
        segname,
        addr: 0,
        size: u64::from(CONTENT_SIZE),
        offset: CONTENT_OFFSET,
        align: 3,
        reloff: RELOCATION_OFFSET,
        nreloc: 1,
        flags: section_type,
        reserved1: 0,
        reserved2: 0,
        reserved3: 0,
    };
    let relocation = RelocationInfo {
        r_address: address,
        r_info: 1 | (3 << 25) | (u32::from(ARM64_RELOC_UNSIGNED) << 28),
    };

    let mut bytes = Vec::new();
    bytes.extend_from_slice(bytemuck::bytes_of(&header));
    bytes.extend_from_slice(bytemuck::bytes_of(&segment));
    bytes.extend_from_slice(bytemuck::bytes_of(&section));
    bytes.extend_from_slice(&[0; CONTENT_SIZE as usize]);
    bytes.extend_from_slice(bytemuck::bytes_of(&relocation));
    bytes
}

fn object_with_symbol(symbol: Nlist64, strings: &[u8]) -> Vec<u8> {
    const COMMAND_SIZE: u32 = std::mem::size_of::<SymtabCommand>() as u32;
    const SYMBOL_OFFSET: u32 = 32 + COMMAND_SIZE;
    const STRING_OFFSET: u32 = SYMBOL_OFFSET + std::mem::size_of::<Nlist64>() as u32;
    let header = MachHeader64 {
        magic: MH_MAGIC_64,
        cputype: CPU_TYPE_ARM64,
        cpusubtype: CPU_SUBTYPE_ARM64_ALL,
        filetype: MH_OBJECT,
        ncmds: 1,
        sizeofcmds: COMMAND_SIZE,
        flags: 0,
        reserved: 0,
    };
    let command = SymtabCommand {
        cmd: LC_SYMTAB,
        cmdsize: COMMAND_SIZE,
        symoff: SYMBOL_OFFSET,
        nsyms: 1,
        stroff: STRING_OFFSET,
        strsize: strings.len() as u32,
    };
    let mut bytes = Vec::new();
    bytes.extend_from_slice(bytemuck::bytes_of(&header));
    bytes.extend_from_slice(bytemuck::bytes_of(&command));
    bytes.extend_from_slice(bytemuck::bytes_of(&symbol));
    bytes.extend_from_slice(strings);
    bytes
}

#[test]
fn complete_relocation_field_must_fit_in_section() {
    let valid = object_with_relocation(0, S_REGULAR);
    parse_bytes("valid.o".into(), &valid).unwrap();

    let truncated = object_with_relocation(1, S_REGULAR);
    let error = parse_bytes("truncated.o".into(), &truncated)
        .err()
        .expect("truncated relocation must be rejected");
    assert!(error.to_string().contains("relocation field"));
}

#[test]
fn zerofill_sections_cannot_carry_relocations() {
    let bytes = object_with_relocation(0, S_ZEROFILL);
    let error = parse_bytes("zerofill.o".into(), &bytes)
        .err()
        .expect("zerofill relocation must be rejected");
    assert!(error.to_string().contains("zerofill section"));
}

#[test]
fn local_relocation_section_ordinals_are_one_based() {
    let mut bytes = object_with_relocation(0, S_REGULAR);
    let info = bytes.len() - 4;
    let r_info = u32::from_le_bytes(bytes[info..].try_into().unwrap());
    bytes[info..].copy_from_slice(&(r_info & !0x00ff_ffff).to_le_bytes());
    let error = parse_bytes("section-zero.o".into(), &bytes)
        .err()
        .expect("section ordinal zero must be rejected");
    assert!(error.to_string().contains("section index 0 out of range"));
}

#[test]
fn instruction_relocation_width_is_validated() {
    let mut bytes = object_with_relocation(4, S_REGULAR);
    let info = bytes.len() - 4;
    let r_info = u32::from_le_bytes(bytes[info..].try_into().unwrap());
    bytes[info..].copy_from_slice(
        &((r_info & 0x0fff_ffff) | (u32::from(ARM64_RELOC_BRANCH26) << 28)).to_le_bytes(),
    );
    let error = parse_bytes("wide-branch.o".into(), &bytes)
        .err()
        .expect("wrong instruction width must be rejected");
    assert!(format!("{error:#}").contains("requires 4 bytes"));
}

#[test]
fn paired_relocation_must_have_its_second_record() {
    let mut bytes = object_with_relocation(0, S_REGULAR);
    let info = bytes.len() - 4;
    let r_info = u32::from_le_bytes(bytes[info..].try_into().unwrap());
    bytes[info..].copy_from_slice(
        &((r_info & 0x0fff_ffff) | (u32::from(ARM64_RELOC_SUBTRACTOR) << 28)).to_le_bytes(),
    );
    let error = parse_bytes("unpaired.o".into(), &bytes)
        .err()
        .expect("unpaired relocation must be rejected");
    assert!(error.to_string().contains("no following relocation"));
}

#[test]
fn symbol_name_offsets_must_fit_the_string_table() {
    let symbol = Nlist64 {
        n_strx: 6,
        n_type: N_EXT | N_ABS,
        n_sect: 0,
        n_desc: 0,
        n_value: 0,
    };
    let bytes = object_with_symbol(symbol, b"\0name\0");
    let error = parse_bytes("bad-name.o".into(), &bytes)
        .err()
        .expect("bad name offset must be rejected");
    assert!(error.to_string().contains("name offset 6"));
}

#[test]
fn symbol_string_table_must_be_terminated() {
    let symbol = Nlist64 {
        n_strx: 1,
        n_type: N_EXT | N_ABS,
        n_sect: 0,
        n_desc: 0,
        n_value: 0,
    };
    let bytes = object_with_symbol(symbol, b"\0name");
    let error = parse_bytes("unterminated.o".into(), &bytes)
        .err()
        .expect("unterminated string table must be rejected");
    assert!(error.to_string().contains("must end with a NUL byte"));
}

#[test]
fn symbol_string_table_byte_zero_need_not_be_nul() {
    let symbol = Nlist64 {
        n_strx: 2,
        n_type: N_EXT | N_ABS,
        n_sect: 0,
        n_desc: 0,
        n_value: 0,
    };
    let bytes = object_with_symbol(symbol, b" \0name\0");
    let object = parse_bytes("padded-first-byte.o".into(), &bytes).unwrap();
    assert_eq!(object.sym_name(&object.symbols[0]), b"name");
}

#[test]
fn dylib_string_table_byte_zero_need_not_be_nul() {
    const COMMAND_SIZE: u32 = std::mem::size_of::<SymtabCommand>() as u32;
    const SYMBOL_OFFSET: u32 = 32 + COMMAND_SIZE;
    const STRING_OFFSET: u32 = SYMBOL_OFFSET + std::mem::size_of::<Nlist64>() as u32;
    let strings = b" \0_export\0";
    let header = MachHeader64 {
        magic: MH_MAGIC_64,
        cputype: CPU_TYPE_ARM64,
        cpusubtype: CPU_SUBTYPE_ARM64_ALL,
        filetype: MH_DYLIB,
        ncmds: 1,
        sizeofcmds: COMMAND_SIZE,
        flags: 0,
        reserved: 0,
    };
    let command = SymtabCommand {
        cmd: LC_SYMTAB,
        cmdsize: COMMAND_SIZE,
        symoff: SYMBOL_OFFSET,
        nsyms: 1,
        stroff: STRING_OFFSET,
        strsize: strings.len() as u32,
    };
    let symbol = Nlist64 {
        n_strx: 2,
        n_type: N_EXT | N_SECT,
        n_sect: 1,
        n_desc: 0,
        n_value: 0,
    };
    let mut bytes = Vec::new();
    bytes.extend_from_slice(bytemuck::bytes_of(&header));
    bytes.extend_from_slice(bytemuck::bytes_of(&command));
    bytes.extend_from_slice(bytemuck::bytes_of(&symbol));
    bytes.extend_from_slice(strings);

    let dylib = parse_dylib_bytes("padded-first-byte.dylib", &bytes, CPU_TYPE_ARM64).unwrap();
    assert_eq!(dylib.exports, vec![b"_export".to_vec()]);
}

#[test]
fn indirect_symbol_targets_must_fit_the_string_table() {
    let symbol = Nlist64 {
        n_strx: 1,
        n_type: N_EXT | N_INDR,
        n_sect: 0,
        n_desc: 0,
        n_value: 14,
    };
    let bytes = object_with_symbol(symbol, b"\0alias\0target\0");
    let error = parse_bytes("bad-indirect.o".into(), &bytes)
        .err()
        .expect("bad indirect target must be rejected");
    assert!(error.to_string().contains("target offset 14"));
}
