//! Original native-member validation and extended-index regression tests.

use bald_binary_read::endian::{ByteOrder, Le};
use bald_elf_types::{SHF_GROUP, SHN_XINDEX, SHT_PROGBITS, SHT_STRTAB, SHT_SYMTAB, SHT_SYMTAB_SHNDX, STB_WEAK};
use bald_input_scan::scan_member_retained;
use bald_input_storage::LinkStorage;
use bald_input_types::{GsymMeta, LazySym};

fn error_message(data: &[u8]) -> String {
    let storage = LinkStorage::new();
    match scan_member_retained(&storage, "bad.o", data) {
        Ok(_) => panic!("malformed object was accepted"),
        Err(error) => error.to_string(),
    }
}

fn elf_with_symtab(first_global: u32, sym_size: u64, sym_entsize: u64) -> Vec<u8> {
    const SHOFF: usize = 64;
    const SHNUM: usize = 3;
    const SYMOFF: usize = SHOFF + SHNUM * 64;
    let mut data = vec![0; SYMOFF + sym_size as usize + 1];
    data[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    Le::put_at(&mut data, 20, 1u32);
    Le::put_at(&mut data, 52, 64u16);
    data[0x28..0x30].copy_from_slice(&(SHOFF as u64).to_le_bytes());
    data[0x3a..0x3c].copy_from_slice(&(64u16).to_le_bytes());
    data[0x3c..0x3e].copy_from_slice(&(SHNUM as u16).to_le_bytes());
    data[0x3e..0x40].copy_from_slice(&(2u16).to_le_bytes());

    let sym = SHOFF + 64;
    Le::put_at::<u32>(&mut data, sym + 4, SHT_SYMTAB);
    Le::put_at(&mut data, sym + 24, SYMOFF as u64);
    Le::put_at::<u64>(&mut data, sym + 32, sym_size);
    Le::put_at(&mut data, sym + 40, 2u32);
    Le::put_at::<u32>(&mut data, sym + 44, first_global);
    Le::put_at::<u64>(&mut data, sym + 56, sym_entsize);

    let strtab = SHOFF + 128;
    Le::put_at::<u32>(&mut data, strtab + 4, SHT_STRTAB);
    Le::put_at(&mut data, strtab + 24, (SYMOFF + sym_size as usize) as u64);
    Le::put_at(&mut data, strtab + 32, 1u64);
    data
}

fn elf_with_extended_shstrndx() -> Vec<u8> {
    const SHOFF: usize = 64;
    const SHNUM: usize = 3;
    const STROFF: usize = SHOFF + SHNUM * 64;
    const NAMES: &[u8] = b"\0.gnu.lto_.opts\0";
    let mut data = vec![0; STROFF + NAMES.len()];
    data[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    Le::put_at(&mut data, 20, 1u32);
    Le::put_at(&mut data, 52, 64u16);
    data[0x28..0x30].copy_from_slice(&(SHOFF as u64).to_le_bytes());
    data[0x3a..0x3c].copy_from_slice(&(64u16).to_le_bytes());
    data[0x3c..0x3e].copy_from_slice(&(SHNUM as u16).to_le_bytes());
    data[0x3e..0x40].copy_from_slice(&SHN_XINDEX.to_le_bytes());

    // Extended e_shstrndx stores the real index in section zero's sh_link.
    Le::put_at(&mut data, SHOFF + 40, 2u32);
    let lto = SHOFF + 64;
    Le::put_at(&mut data, lto, 1u32);
    Le::put_at::<u32>(&mut data, lto + 4, SHT_PROGBITS);
    let strtab = SHOFF + 128;
    Le::put_at::<u32>(&mut data, strtab + 4, SHT_STRTAB);
    Le::put_at(&mut data, strtab + 24, STROFF as u64);
    Le::put_at(&mut data, strtab + 32, NAMES.len() as u64);
    data[STROFF..].copy_from_slice(NAMES);
    data
}

#[test]
fn accepts_well_formed_empty_global_symbol_table() {
    let storage = LinkStorage::new();
    let data = elf_with_symtab(1, 24, 24);
    let scan = scan_member_retained(&storage, "valid.o", &data).unwrap();
    assert!(scan.symbols.is_empty());
}

#[test]
fn rejects_first_global_past_symbol_table() {
    let data = elf_with_symtab(2, 24, 24);
    assert!(error_message(&data).contains("first-global index out of range"));
}

#[test]
fn rejects_partial_symbol_entry() {
    let data = elf_with_symtab(1, 25, 24);
    assert!(error_message(&data).contains("whole number of entries"));
}

#[test]
fn rejects_wrong_symbol_entry_size() {
    let data = elf_with_symtab(1, 24, 16);
    assert!(error_message(&data).contains("invalid symbol table entry size"));
}

#[test]
fn rejects_section_name_offset_outside_string_table() {
    let mut data = elf_with_symtab(1, 24, 24);
    let section = 64 + 64;
    Le::put_at(&mut data, section, 1u32);
    assert!(error_message(&data).contains("section 1 name offset 1"));
}

#[test]
fn rejects_global_symbol_name_offset_outside_string_table() {
    let mut data = elf_with_symtab(0, 24, 24);
    let symbol = 64 + 3 * 64;
    Le::put_at(&mut data, symbol, 1u32);
    assert!(error_message(&data).contains("global symbol 0 name offset 1"));
}

#[test]
fn rejects_unterminated_elf_string_table() {
    let mut data = elf_with_symtab(1, 24, 24);
    *data.last_mut().unwrap() = b'x';
    assert!(error_message(&data).contains("must begin and end with a NUL byte"));
}

/// One weak global defined in grouped section 1, named through the
/// extended index table when `xindex`.
fn elf_with_grouped_weak_definition(xindex: bool) -> Vec<u8> {
    const SHOFF: usize = 64;
    const SYMOFF: usize = SHOFF + 5 * 64;
    const STROFF: usize = SYMOFF + 48;
    const SHNDX: usize = STROFF + 3;
    let mut data = vec![0; SHNDX + 8];
    data[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    Le::put_at(&mut data, 20, 1u32);
    Le::put_at(&mut data, 52, 64u16);
    data[0x28..0x30].copy_from_slice(&(SHOFF as u64).to_le_bytes());
    data[0x3a..0x3c].copy_from_slice(&(64u16).to_le_bytes());
    data[0x3c..0x3e].copy_from_slice(&(5u16).to_le_bytes());
    data[0x3e..0x40].copy_from_slice(&(3u16).to_le_bytes());
    let mut header = |i: usize, kind: u32, flags: u64, at: usize, size: usize, link: u32| {
        let h = SHOFF + i * 64;
        Le::put_at::<u32>(&mut data, h + 4, kind);
        Le::put_at::<u64>(&mut data, h + 8, flags);
        Le::put_at(&mut data, h + 24, at as u64);
        Le::put_at(&mut data, h + 32, size as u64);
        Le::put_at::<u32>(&mut data, h + 40, link);
        Le::put_at(&mut data, h + 44, 1u32);
        Le::put_at(&mut data, h + 56, 24u64);
    };
    header(1, SHT_PROGBITS, SHF_GROUP | 2, 0, 0, 0);
    header(2, SHT_SYMTAB, 0, SYMOFF, 48, 3);
    header(3, SHT_STRTAB, 0, STROFF, 3, 0);
    header(4, SHT_SYMTAB_SHNDX, 0, SHNDX, 8, 2);
    let symbol = SYMOFF + 24;
    Le::put_at(&mut data, symbol, 1u32);
    data[symbol + 4] = (STB_WEAK << 4) | 1;
    let shndx = if xindex { SHN_XINDEX } else { 1 };
    Le::put_at::<u16>(&mut data, symbol + 6, shndx);
    data[STROFF..STROFF + 3].copy_from_slice(b"\0w\0");
    Le::put_at(&mut data, SHNDX + 4, 1u32);
    data
}

#[test]
fn extended_section_indices_mark_grouped_definitions() {
    for xindex in [false, true] {
        let storage = LinkStorage::new();
        let data = elf_with_grouped_weak_definition(xindex);
        let scan = scan_member_retained(&storage, "grouped.o", &data).unwrap();
        assert!(matches!(scan.symbols, [LazySym::Def(b"w")]));
        assert_ne!(scan.metadata[0].flags & GsymMeta::GROUPED_DEFINITION, 0);
    }
}

#[test]
fn follows_extended_section_name_index_for_lto_detection() {
    let storage = LinkStorage::new();
    let data = elf_with_extended_shstrndx();
    let scan = scan_member_retained(&storage, "extended.o", &data).unwrap();
    assert!(scan.is_lto);
}
