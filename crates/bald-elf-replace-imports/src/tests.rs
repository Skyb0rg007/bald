use super::{strong_names, strong_reference, with_spellings};
use bald_elf_replace_elf::{SECTION_SIZE, SYMBOL_SIZE, Section, Symbol};
use bald_elf_replace_object::Object;
use bald_elf_types::{EM_X86_64, ET_REL, SHT_STRTAB, SHT_SYMTAB, STB_GLOBAL, STB_LOCAL, STB_WEAK};
use rustc_hash::{FxHashMap, FxHashSet};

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
fn version_pinned_references_retain_their_exact_spelling_and_strength() {
    for (name, binding, section, keeps) in [
        (b"new_fn@V2".as_slice(), STB_GLOBAL, 0, true),
        (b"new_fn@V2", STB_WEAK, 0, false),
        (b"new_fn@V1", STB_GLOBAL, 0, false),
        (b"new_fn", STB_GLOBAL, 0, false),
        (b"new_fn@V2", STB_LOCAL, 0, false),
        (b"new_fn@V2", STB_GLOBAL, 1, false),
    ] {
        let bytes = object(name, binding, section);
        let object = Object::parse(&bytes).unwrap();
        let strong: FxHashSet<&[u8]> = strong_names(&object).collect();
        assert_eq!(strong.contains(b"new_fn@V2".as_slice()), keeps);
        assert_eq!(
            strong_reference(&strong, b"new_fn", Some(b"new_fn@V2")),
            keeps || name == b"new_fn" && binding == STB_GLOBAL && section == 0
        );
    }
    assert_eq!(strong_names(&Object::parse(bald_elf_replace_object::empty()).unwrap()).count(), 0);
}

#[test]
fn unchanged_reference_queries_include_both_plain_and_exact_version_names() {
    let names: FxHashSet<Vec<u8>> = [b"new_fn".to_vec(), b"plain".to_vec()].into_iter().collect();
    let aliases: FxHashMap<Vec<u8>, Vec<u8>> = [(b"new_fn".to_vec(), b"new_fn@V2".to_vec())].into_iter().collect();
    let queries = with_spellings(&names, &aliases);
    assert_eq!(queries.len(), 3);
    assert!(queries.contains(b"new_fn".as_slice()) && queries.contains(b"new_fn@V2".as_slice()));
    assert!(queries.contains(b"plain".as_slice()) && !queries.contains(b"new_fn@V1".as_slice()));
}
