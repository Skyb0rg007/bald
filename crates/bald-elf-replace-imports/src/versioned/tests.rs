use super::retained;
use bald_elf_replace_elf::{SECTION_SIZE, SYMBOL_SIZE, Section, Symbol};
use bald_elf_replace_object::Object;
use bald_elf_types::{EM_X86_64, ET_REL, SHT_STRTAB, SHT_SYMTAB, STB_GLOBAL, STB_LOCAL, STB_WEAK};

fn object(name: &[u8], binding: u8, section: u32) -> Vec<u8> {
    let mut bytes = vec![0; 64 + 3 * SECTION_SIZE];
    bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    bytes[16..18].copy_from_slice(&ET_REL.to_le_bytes());
    bytes[18..20].copy_from_slice(&EM_X86_64.to_le_bytes());
    bytes[40..48].copy_from_slice(&64u64.to_le_bytes());
    bytes[60..62].copy_from_slice(&3u16.to_le_bytes());
    bytes[62..64].copy_from_slice(&1u16.to_le_bytes());
    let mut symbols = vec![0; SYMBOL_SIZE];
    symbols.extend(Symbol { name: 1, info: binding << 4, shndx: section, ..Symbol::default() }.encode());
    let strings = [b"\0", name, b"\0"].concat();
    for (index, kind, data, link) in [(1, SHT_STRTAB, strings, 0), (2, SHT_SYMTAB, symbols, 1)] {
        let header = Section { kind, offset: bytes.len() as u64, size: data.len() as u64, link, ..Section::default() };
        bytes[64 + index * SECTION_SIZE..64 + (index + 1) * SECTION_SIZE].copy_from_slice(&header.encode());
        bytes.extend(data);
    }
    bytes
}

#[test]
fn only_the_same_global_undefined_version_reference_keeps_the_requirement() {
    for (name, binding, section, keeps) in [
        (b"new_fn@V2".as_slice(), STB_GLOBAL, 0, true),
        (b"new_fn@V2", STB_WEAK, 0, true),
        (b"new_fn@V1", STB_GLOBAL, 0, false),
        (b"new_fn", STB_GLOBAL, 0, false),
        (b"new_fn@V2", STB_LOCAL, 0, false),
        (b"new_fn@V2", STB_GLOBAL, 1, false),
    ] {
        let bytes = object(name, binding, section);
        assert_eq!(retained(&Object::parse(&bytes).unwrap(), b"new_fn@V2"), keeps);
    }
    assert!(!retained(&Object::parse(bald_elf_replace_object::empty()).unwrap(), b"new_fn@V2"));
}
