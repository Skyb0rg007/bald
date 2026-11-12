use super::{archive_may_lose_demand, demanded_archives, lost};
use bald_elf_replace_elf::{SECTION_SIZE, SYMBOL_SIZE, Section, Symbol};
use bald_elf_replace_state::{Name, Object, State};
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
    symbols.extend(Symbol { name: 1, info: binding << 4, other: 0, shndx: section, value: 0, size: 0 }.encode());
    for (index, kind, data, link) in [(1, SHT_STRTAB, b"\0needed\0".to_vec(), 0), (2, SHT_SYMTAB, symbols, 1)] {
        let header =
            Section { kind, offset: bytes.len() as u64, size: data.len() as u64, link, info: 1, ..Default::default() };
        let start = 64 + index * SECTION_SIZE;
        bytes[start..start + SECTION_SIZE].copy_from_slice(&header.encode());
        bytes.extend(data);
    }
    bytes
}

#[test]
fn losing_a_strong_undefined_demand_includes_weakening_it() {
    let context = NameHashContext::default();
    let keys = context.keys();
    let old = Object { undefined: vec![b"needed".to_vec()], ..Default::default() };
    for (binding, section, expected) in
        [(STB_GLOBAL, 0, false), (STB_WEAK, 0, true), (STB_LOCAL, 0, true), (STB_GLOBAL, 1, true)]
    {
        let bytes = object(binding, section);
        let mut risky = FxHashSet::default();
        lost(&old, &bytes, keys, &mut risky);
        assert_eq!(risky.contains(&name_confirm(keys, b"needed")), expected);
        let same = Object { hash: probe_hash(&bytes), ..old.clone() };
        risky.clear();
        lost(&same, &bytes, keys, &mut risky);
        assert!(risky.is_empty(), "unchanged members keep their null proof");
    }
}

#[test]
fn an_already_weak_reference_never_demands_archive_reselection() {
    let context = NameHashContext::default();
    let old =
        Object { undefined: vec![b"needed".to_vec()], weak_undefined: vec![b"needed".to_vec()], ..Default::default() };
    for (binding, section) in [(STB_WEAK, 0), (STB_GLOBAL, 0), (STB_LOCAL, 0), (STB_GLOBAL, 1)] {
        let bytes = object(binding, section);
        let mut risky = FxHashSet::default();
        lost(&old, &bytes, context.keys(), &mut risky);
        assert!(risky.is_empty(), "a weak reference selected no member before the edit");
    }
}

#[test]
fn owned_definitions_and_unreadable_symbols_do_not_trigger_the_probe() {
    let context = NameHashContext::default();
    let old = Object {
        undefined: vec![b"needed".to_vec()],
        names: vec![Name { name: b"needed".to_vec(), ..Default::default() }],
        ..Default::default()
    };
    let bytes = object(STB_GLOBAL, 1);
    for data in [b"not ELF".as_slice(), bytes.as_slice()] {
        let mut risky = FxHashSet::default();
        lost(&old, data, context.keys(), &mut risky);
        assert!(risky.is_empty());
    }
}

#[test]
fn archive_filter_preserves_risky_members_across_rustc_session_paths() {
    let state = State {
        objects: [
            ("root/rustcA1b2C3/lib.a(crate.unit.abcdefg.rcgu.o)", true),
            ("root/rustcA1b2C3/lib.a(other.o)", true),
            ("other.a(member.o)", false),
            ("loose.o", true),
        ]
        .into_iter()
        .map(|(key, undefined)| Object {
            key: bald_elf_replace_old::stable(key),
            undefined: if undefined { vec![b"needed".to_vec()] } else { Vec::new() },
            ..Default::default()
        })
        .collect(),
        ..Default::default()
    };
    let archives = demanded_archives(&state);
    assert_eq!(archives.len(), 1);
    for path in ["root/rustcA1b2C3/lib.a", "root/rustcZ9y8X7/lib.a", "root/rustc/lib.a"] {
        assert!(archive_may_lose_demand(&archives, path), "{path}");
    }
    for path in ["other.a", "loose.o", "root/rustcZ9y8X7/lib.a.extra", "root/else/lib.a"] {
        assert!(!archive_may_lose_demand(&archives, path), "{path}");
    }
}

#[test]
fn archive_filter_keeps_ambiguous_member_keys_on_the_ordinary_scan() {
    for state in [
        State::default(),
        State {
            objects: vec![Object {
                key: "dir(with-parens)/lib.a(member.o)".into(),
                undefined: vec![b"needed".to_vec()],
                ..Default::default()
            }],
            ..Default::default()
        },
    ] {
        let archives = demanded_archives(&state);
        assert!(archive_may_lose_demand(&archives, "dir(with-parens)/lib.a"));
        assert!(archive_may_lose_demand(&archives, "lib(with-parens).a"));
        assert!(!archive_may_lose_demand(&archives, "unrelated.a"));
    }
}
