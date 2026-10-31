use bald_elf_replace_elf::{Elf, RELA_SIZE, Rela, SECTION_SIZE, SYMBOL_SIZE, Section, Symbol};
use bald_elf_replace_image::Image;
use bald_elf_types::{
    R_X86_64_COPY, SHF_ALLOC, SHF_WRITE, SHT_DYNSYM, SHT_NOBITS, SHT_RELA, SHT_STRTAB, SHT_SYMTAB,
    STB_GLOBAL, STT_OBJECT,
};
use rustc_hash::FxHashSet;

fn fixture() -> Vec<u8> {
    let names = [
        "",
        ".shstrtab",
        ".dynstr",
        ".dynsym",
        ".strtab",
        ".symtab",
        ".rela.dyn",
        ".bss",
        ".gnu.version",
        ".gnu.version_r",
    ];
    let mut strings = vec![0];
    let offsets: Vec<_> = names
        .iter()
        .map(|name| {
            let at = strings.len() as u32;
            strings.extend(name.bytes());
            strings.push(0);
            at
        })
        .collect();
    let symbol = Symbol {
        name: 1,
        info: STB_GLOBAL << 4 | STT_OBJECT,
        shndx: 7,
        value: 0x4008,
        size: 8,
        ..Symbol::default()
    };
    let mut symbols = vec![0; SYMBOL_SIZE];
    symbols.extend(symbol.encode());
    let mut versions = vec![0; 32];
    versions[..2].copy_from_slice(&1u16.to_le_bytes());
    versions[2..4].copy_from_slice(&1u16.to_le_bytes());
    versions[8..12].copy_from_slice(&16u32.to_le_bytes());
    versions[22..24].copy_from_slice(&2u16.to_le_bytes());
    versions[24..28].copy_from_slice(&7u32.to_le_bytes());
    let sections = [
        (SHT_STRTAB, strings, 0, 0, 0, 0),
        (SHT_STRTAB, b"\0datum\0V1\0".to_vec(), 0, 0, 0, 0),
        (SHT_DYNSYM, symbols.clone(), 2, 0, 0, SYMBOL_SIZE),
        (SHT_STRTAB, b"\0datum@V1\0".to_vec(), 0, 0, 0, 0),
        (SHT_SYMTAB, symbols, 4, 0, 0, SYMBOL_SIZE),
        (
            SHT_RELA,
            Rela {
                offset: 0x4008,
                sym: 1,
                kind: R_X86_64_COPY,
                addend: 0,
            }
            .encode()
            .to_vec(),
            3,
            SHF_ALLOC,
            0,
            RELA_SIZE,
        ),
        (SHT_NOBITS, vec![0; 16], 0, SHF_ALLOC | SHF_WRITE, 0x4000, 0),
        (
            0x6fff_ffff,
            [0u16, 2].into_iter().flat_map(u16::to_le_bytes).collect(),
            3,
            0,
            0,
            2,
        ),
        (0x6fff_fffe, versions, 2, 0, 0, 0),
    ];
    let mut bytes = vec![0; 64 + names.len() * SECTION_SIZE];
    bytes[..6].copy_from_slice(b"\x7fELF\x02\x01");
    bytes[16..18].copy_from_slice(&2u16.to_le_bytes());
    bytes[40..48].copy_from_slice(&64u64.to_le_bytes());
    bytes[60..62].copy_from_slice(&(names.len() as u16).to_le_bytes());
    bytes[62..64].copy_from_slice(&1u16.to_le_bytes());
    for (index, (kind, payload, link, flags, addr, entsize)) in sections.into_iter().enumerate() {
        let section = Section {
            name: offsets[index + 1],
            kind,
            offset: bytes.len() as u64,
            size: payload.len() as u64,
            link,
            flags,
            addr,
            entsize: entsize as u64,
            ..Section::default()
        };
        let at = 64 + (index + 1) * SECTION_SIZE;
        bytes[at..at + SECTION_SIZE].copy_from_slice(&section.encode());
        bytes.extend(payload);
    }
    bytes
}

fn names() -> FxHashSet<&'static [u8]> {
    [b"datum".as_slice()].into_iter().collect()
}

#[test]
fn copied_data_is_a_definition_with_an_imported_version() {
    let bytes = fixture();
    let image = Image::parse(&bytes).unwrap();
    let symbol = image.globals(&names())[b"datum".as_slice()].unwrap();
    assert_eq!((symbol.value, symbol.size), (0x4008, 8));
    assert_eq!(
        image
            .import_version(image.copied_imports(&names()).unwrap()[b"datum".as_slice()].index)
            .unwrap(),
        Some(b"V1".as_slice())
    );
    assert!(image.import_names().contains(b"datum".as_slice()));
    assert_eq!(image.imports(&names())[b"datum".as_slice()].address, 0x4008);
    assert_eq!(image.globals(&names())[b"datum".as_slice()], Some(symbol));
}

#[test]
fn unproved_decorated_symbols_do_not_become_aliases() {
    for (section, offset, replacement) in [
        (".gnu.version_r", 24, 0u64),
        (".symtab", SYMBOL_SIZE + 8, 0x4009),
        (".symtab", SYMBOL_SIZE + 16, 9),
    ] {
        let mut bytes = fixture();
        let elf = Elf::parse(&bytes).unwrap();
        let start = elf.sections[elf.find(section.as_bytes()).unwrap()].offset as usize + offset;
        if section == ".gnu.version_r" {
            bytes[start..start + 4].copy_from_slice(&(replacement as u32).to_le_bytes());
        } else {
            bytes[start..start + 8].copy_from_slice(&replacement.to_le_bytes());
        }
        assert!(
            Image::parse(&bytes)
                .unwrap()
                .globals(&names())
                .get(b"datum".as_slice())
                .is_none_or(Option::is_none)
        );
    }
}

#[test]
fn invalid_copy_destination_declines_instead_of_exposing_a_definition() {
    let mut bytes = fixture();
    let elf = Elf::parse(&bytes).unwrap();
    let at = elf.sections[elf.find(b".rela.dyn").unwrap()].offset as usize;
    bytes[at..at + 8].copy_from_slice(&0x4010u64.to_le_bytes());
    let image = Image::parse(&bytes).unwrap();
    assert!(image.copied_imports(&names()).is_err());
    assert!(image.globals(&names()).is_empty());
}

#[test]
fn required_version_must_match_the_decorated_definition() {
    let mut bytes = fixture();
    let elf = Elf::parse(&bytes).unwrap();
    let at = elf.sections[elf.find(b".dynstr").unwrap()].offset as usize + 8;
    bytes[at] = b'2';
    let image = Image::parse(&bytes).unwrap();
    assert_eq!(image.import_version(1).unwrap(), Some(b"V2".as_slice()));
    assert!(image.globals(&names()).is_empty());
}

#[test]
fn duplicate_decorated_definitions_remain_ambiguous() {
    let mut bytes = fixture();
    let elf = Elf::parse(&bytes).unwrap();
    let index = elf.find(b".symtab").unwrap();
    let mut section = elf.sections[index];
    let mut symbols = elf.bytes(index).unwrap().to_vec();
    symbols.extend_from_within(SYMBOL_SIZE..SYMBOL_SIZE * 2);
    section.offset = bytes.len() as u64;
    section.size = symbols.len() as u64;
    let at = 64 + index * SECTION_SIZE;
    bytes[at..at + SECTION_SIZE].copy_from_slice(&section.encode());
    bytes.extend(symbols);
    assert_eq!(
        Image::parse(&bytes).unwrap().globals(&names())[b"datum".as_slice()],
        None
    );
}
