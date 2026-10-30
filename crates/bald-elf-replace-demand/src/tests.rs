use super::lost;
use bald_elf_replace_elf::{SECTION_SIZE, SYMBOL_SIZE, Section, Symbol};
use bald_elf_replace_state::{Name, Object};
use bald_elf_types::{SHT_STRTAB, SHT_SYMTAB, STB_GLOBAL, STB_LOCAL, STB_WEAK};
use bald_input_fingerprint::probe_hash;
use bald_input_name::{NameHashContext, name_confirm};
use rustc_hash::FxHashSet;

fn object(binding: u8, section: u32) -> Vec<u8> {
    let mut bytes = vec![0; 64 + 3 * SECTION_SIZE];
    bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    bytes[40..48].copy_from_slice(&64u64.to_le_bytes());
    bytes[60..62].copy_from_slice(&3u16.to_le_bytes());
    bytes[62..64].copy_from_slice(&1u16.to_le_bytes());
    let mut symbols = vec![0; SYMBOL_SIZE];
    symbols.extend(
        Symbol {
            name: 1,
            info: binding << 4,
            other: 0,
            shndx: section,
            value: 0,
            size: 0,
        }
        .encode(),
    );
    for (index, kind, data, link) in [
        (1, SHT_STRTAB, b"\0needed\0".to_vec(), 0),
        (2, SHT_SYMTAB, symbols, 1),
    ] {
        let header = Section {
            kind,
            offset: bytes.len() as u64,
            size: data.len() as u64,
            link,
            info: 1,
            ..Default::default()
        };
        let start = 64 + index * SECTION_SIZE;
        bytes[start..start + SECTION_SIZE].copy_from_slice(&header.encode());
        bytes.extend(data);
    }
    bytes
}

#[test]
fn only_a_changed_revision_that_lost_an_undefined_name_is_risky() {
    let context = NameHashContext::default();
    let keys = context.keys();
    let old = Object {
        undefined: vec![b"needed".to_vec()],
        ..Default::default()
    };
    for (binding, section, expected) in [
        (STB_GLOBAL, 0, false),
        (STB_WEAK, 0, false),
        (STB_LOCAL, 0, true),
        (STB_GLOBAL, 1, true),
    ] {
        let bytes = object(binding, section);
        let mut risky = FxHashSet::default();
        lost(&old, &bytes, keys, &mut risky);
        assert_eq!(risky.contains(&name_confirm(keys, b"needed")), expected);
        let same = Object {
            hash: probe_hash(&bytes),
            ..old.clone()
        };
        risky.clear();
        lost(&same, &bytes, keys, &mut risky);
        assert!(risky.is_empty(), "unchanged members keep their null proof");
    }
}

#[test]
fn owned_definitions_and_unreadable_symbols_do_not_trigger_the_probe() {
    let context = NameHashContext::default();
    let old = Object {
        undefined: vec![b"needed".to_vec()],
        names: vec![Name {
            name: b"needed".to_vec(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let bytes = object(STB_GLOBAL, 1);
    for data in [b"not ELF".as_slice(), bytes.as_slice()] {
        let mut risky = FxHashSet::default();
        lost(&old, data, context.keys(), &mut risky);
        assert!(risky.is_empty());
    }
}
