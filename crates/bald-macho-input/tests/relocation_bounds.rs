use std::mem::size_of;

use bald_macho_dylib::parse_dylib_bytes;
use bald_macho_input::parse_bytes;
use bald_macho_types::{
    ARM64_RELOC_BRANCH26, ARM64_RELOC_SUBTRACTOR, ARM64_RELOC_UNSIGNED, CPU_SUBTYPE_ARM64_ALL, CPU_TYPE_ARM64,
    LC_ID_DYLIB, LC_SEGMENT_64, LC_SYMTAB, MH_DYLIB, MH_MAGIC_64, MH_OBJECT, MachHeader64, N_ABS, N_EXT, N_INDR,
    N_SECT, Nlist64, RelocationInfo, S_REGULAR, S_ZEROFILL, Section64, SegmentCommand64, SymtabCommand,
};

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
    let relocation =
        RelocationInfo { r_address: address, r_info: 1 | (3 << 25) | (u32::from(ARM64_RELOC_UNSIGNED) << 28) };

    let mut bytes = Vec::new();
    bytes.extend_from_slice(bytemuck::bytes_of(&header));
    bytes.extend_from_slice(bytemuck::bytes_of(&segment));
    bytes.extend_from_slice(bytemuck::bytes_of(&section));
    bytes.extend_from_slice(&[0; CONTENT_SIZE as usize]);
    bytes.extend_from_slice(bytemuck::bytes_of(&relocation));
    bytes
}

/// Rewrites the `r_info` word of the object's single relocation record.
fn edit_relocation_info(bytes: &mut [u8], edit: impl FnOnce(u32) -> u32) {
    let info = bytes.len() - 4;
    let r_info = u32::from_le_bytes(bytes[info..].try_into().unwrap());
    bytes[info..].copy_from_slice(&edit(r_info).to_le_bytes());
}

fn set_relocation_type(bytes: &mut [u8], kind: u8) {
    edit_relocation_info(bytes, |r_info| (r_info & 0x0fff_ffff) | (u32::from(kind) << 28));
}

/// A one-symbol image, with an identity command for dylibs.
fn image_with_symbol(filetype: u32, symbol: Nlist64, strings: &[u8]) -> Vec<u8> {
    let identity = (filetype == MH_DYLIB).then_some([LC_ID_DYLIB, 32, 24, 0, 0x1_0000, 0x1_0000]);
    let command_size = size_of::<SymtabCommand>() as u32 + if identity.is_some() { 32 } else { 0 };
    let symbol_offset = 32 + command_size;
    let string_offset = symbol_offset + size_of::<Nlist64>() as u32;
    let header = MachHeader64 {
        magic: MH_MAGIC_64,
        cputype: CPU_TYPE_ARM64,
        cpusubtype: CPU_SUBTYPE_ARM64_ALL,
        filetype,
        ncmds: 1 + u32::from(identity.is_some()),
        sizeofcmds: command_size,
        flags: 0,
        reserved: 0,
    };
    let command = SymtabCommand {
        cmd: LC_SYMTAB,
        cmdsize: size_of::<SymtabCommand>() as u32,
        symoff: symbol_offset,
        nsyms: 1,
        stroff: string_offset,
        strsize: strings.len() as u32,
    };
    let mut bytes = Vec::new();
    bytes.extend_from_slice(bytemuck::bytes_of(&header));
    // A valid identity is independent of the string-table payload under test.
    if let Some(words) = identity {
        for word in words {
            bytes.extend_from_slice(&word.to_le_bytes());
        }
        bytes.extend_from_slice(b"fixture\0");
    }
    bytes.extend_from_slice(bytemuck::bytes_of(&command));
    bytes.extend_from_slice(bytemuck::bytes_of(&symbol));
    bytes.extend_from_slice(strings);
    bytes
}

fn object_with_symbol(symbol: Nlist64, strings: &[u8]) -> Vec<u8> {
    image_with_symbol(MH_OBJECT, symbol, strings)
}

fn symbol(n_strx: u32, n_type: u8, n_sect: u8, n_value: u64) -> Nlist64 {
    Nlist64 { n_strx, n_type, n_sect, n_desc: 0, n_value }
}

/// The error parsing `bytes` as object `name` must produce.
fn rejection(name: &str, bytes: &[u8], expectation: &str) -> impl std::fmt::Display {
    parse_bytes(name.into(), bytes).err().expect(expectation)
}

#[test]
fn complete_relocation_field_must_fit_in_section() {
    let valid = object_with_relocation(0, S_REGULAR);
    parse_bytes("valid.o".into(), &valid).unwrap();

    let truncated = object_with_relocation(1, S_REGULAR);
    let error = rejection("truncated.o", &truncated, "truncated relocation must be rejected");
    assert!(error.to_string().contains("relocation field"));
}

#[test]
fn zerofill_sections_cannot_carry_relocations() {
    let bytes = object_with_relocation(0, S_ZEROFILL);
    let error = rejection("zerofill.o", &bytes, "zerofill relocation must be rejected");
    assert!(error.to_string().contains("zerofill section"));
}

#[test]
fn local_relocation_section_ordinals_are_one_based() {
    let mut bytes = object_with_relocation(0, S_REGULAR);
    edit_relocation_info(&mut bytes, |r_info| r_info & !0x00ff_ffff);
    let error = rejection("section-zero.o", &bytes, "section ordinal zero must be rejected");
    assert!(error.to_string().contains("section index 0 out of range"));
}

/// An external, PC-relative branch with a real symbol table, so width and
/// extent controls cannot accidentally fail on another relocation attribute.
fn object_with_branch(address: i32, length: u32) -> Vec<u8> {
    let mut bytes = object_with_relocation(address, S_REGULAR);
    let header_end = size_of::<MachHeader64>();
    let segment_end = header_end + size_of::<SegmentCommand64>();
    let commands_end = segment_end + size_of::<Section64>();
    let mut header: MachHeader64 = bytemuck::pod_read_unaligned(&bytes[..header_end]);
    let mut segment: SegmentCommand64 = bytemuck::pod_read_unaligned(&bytes[header_end..segment_end]);
    let mut section: Section64 = bytemuck::pod_read_unaligned(&bytes[segment_end..commands_end]);
    let extra = size_of::<SymtabCommand>() as u32;
    header.ncmds += 1;
    header.sizeofcmds += extra;
    segment.fileoff += u64::from(extra);
    section.offset += extra;
    section.reloff += extra;
    section.sectname = [0; 16];
    section.sectname[..6].copy_from_slice(b"__text");
    section.segname = [0; 16];
    section.segname[..6].copy_from_slice(b"__TEXT");
    let command = SymtabCommand {
        cmd: LC_SYMTAB,
        cmdsize: extra,
        symoff: bytes.len() as u32 + extra,
        nsyms: 1,
        stroff: bytes.len() as u32 + extra + size_of::<Nlist64>() as u32,
        strsize: 9,
    };
    bytes[..header_end].copy_from_slice(bytemuck::bytes_of(&header));
    bytes[header_end..segment_end].copy_from_slice(bytemuck::bytes_of(&segment));
    bytes[segment_end..commands_end].copy_from_slice(bytemuck::bytes_of(&section));
    bytes.splice(commands_end..commands_end, bytemuck::bytes_of(&command).iter().copied());
    edit_relocation_info(&mut bytes, |_| {
        (1 << 24) | (length << 25) | (1 << 27) | (u32::from(ARM64_RELOC_BRANCH26) << 28)
    });
    bytes.extend_from_slice(bytemuck::bytes_of(&symbol(1, N_EXT | N_SECT, 1, 0)));
    bytes.extend_from_slice(b"\0_target\0");
    bytes
}

#[test]
fn instruction_relocation_width_is_validated() {
    for length in [0, 1, 3] {
        let bytes = object_with_branch(0, length);
        let error = rejection("wrong-width.o", &bytes, "wrong instruction width must be rejected");
        let diagnostic = format!("{error:#}");
        assert!(diagnostic.contains("requires 4 bytes"), "{diagnostic}");
        assert!(!diagnostic.contains("must be PC-relative"), "{diagnostic}");
        assert!(!diagnostic.contains("must be extern"), "{diagnostic}");
    }
}

#[test]
fn four_byte_instruction_may_end_at_section_boundary() {
    let valid = object_with_branch(4, 2);
    parse_bytes("valid-branch.o".into(), &valid).unwrap();
    let crossing = object_with_branch(5, 2);
    let error = rejection("crossing-branch.o", &crossing, "instruction must fit in its section");
    assert!(error.to_string().contains("relocation field"), "{error:#}");
}

#[test]
fn paired_relocation_must_have_its_second_record() {
    let mut bytes = object_with_relocation(0, S_REGULAR);
    set_relocation_type(&mut bytes, ARM64_RELOC_SUBTRACTOR);
    let error = rejection("unpaired.o", &bytes, "unpaired relocation must be rejected");
    assert!(error.to_string().contains("no following relocation"));
}

#[test]
fn symbol_name_offsets_must_fit_the_string_table() {
    let bytes = object_with_symbol(symbol(6, N_EXT | N_ABS, 0, 0), b"\0name\0");
    let error = rejection("bad-name.o", &bytes, "bad name offset must be rejected");
    assert!(error.to_string().contains("name offset 6"));
}

#[test]
fn symbol_string_table_must_be_terminated() {
    let bytes = object_with_symbol(symbol(1, N_EXT | N_ABS, 0, 0), b"\0name");
    let error = rejection("unterminated.o", &bytes, "unterminated string table must be rejected");
    assert!(error.to_string().contains("must end with a NUL byte"));
}

#[test]
fn symbol_string_table_byte_zero_need_not_be_nul() {
    let bytes = object_with_symbol(symbol(2, N_EXT | N_ABS, 0, 0), b" \0name\0");
    let object = parse_bytes("padded-first-byte.o".into(), &bytes).unwrap();
    assert_eq!(object.sym_name(&object.symbols[0]), b"name");
}

#[test]
fn dylib_string_table_byte_zero_need_not_be_nul() {
    let bytes = image_with_symbol(MH_DYLIB, symbol(2, N_EXT | N_SECT, 1, 0), b" \0_export\0");
    let dylib = parse_dylib_bytes("padded-first-byte.dylib", &bytes, CPU_TYPE_ARM64, None).unwrap();
    assert_eq!(dylib.exports, vec![b"_export".to_vec()]);
}

#[test]
fn indirect_symbol_targets_must_fit_the_string_table() {
    let bytes = object_with_symbol(symbol(1, N_EXT | N_INDR, 0, 14), b"\0alias\0target\0");
    let error = rejection("bad-indirect.o", &bytes, "bad indirect target must be rejected");
    assert!(error.to_string().contains("target offset 14"));
}
