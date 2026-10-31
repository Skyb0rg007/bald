use super::{Member, SYMBOL_SIZE, Table, Tables, name_hash};
use bald_elf_types::{SHN_ABS, STB_GLOBAL, STB_LOCAL, STB_WEAK};
use rustc_hash::FxHashSet;
use std::cell::OnceCell;
fn symbols() -> (Vec<u8>, Vec<u8>) {
    let mut symbols = vec![0; SYMBOL_SIZE];
    let mut strings = vec![0];
    for (name, binding, section) in [
        ("wanted", STB_GLOBAL, 0),
        ("weak", STB_WEAK, 0),
        ("local", STB_LOCAL, 0),
        ("defined", STB_GLOBAL, 1),
        ("absolute", STB_GLOBAL, SHN_ABS),
    ] {
        let at = symbols.len();
        symbols.resize(at + SYMBOL_SIZE, 0);
        symbols[at..at + 4].copy_from_slice(&(strings.len() as u32).to_le_bytes());
        symbols[at + 4] = binding << 4;
        symbols[at + 6..at + 8].copy_from_slice(&section.to_le_bytes());
        strings.extend_from_slice(name.as_bytes());
        strings.push(0);
    }
    (symbols, strings)
}
fn fixture<'a>(symbols: &'a [u8], strings: &'a [u8]) -> Tables<'a> {
    let tables = [
        (b"selected".as_slice(), true),
        (b"unselected".as_slice(), false),
    ]
    .into_iter()
    .enumerate()
    .map(|(input, (data, selected))| Table {
        member: Member {
            input,
            name: Some("member.o"),
            data,
            recorded: selected.then(|| "archive(member.o)".into()),
        },
        symtab: symbols,
        strtab: strings,
        first_global: 1,
    })
    .collect();
    Tables {
        tables,
        incomplete: None,
        lookup: OnceCell::new(),
    }
}
#[test]
fn reference_queries_keep_weak_uses_and_ignore_definitions_without_building_the_index() {
    let (symbols, strings) = symbols();
    let tables = fixture(&symbols, &strings);
    let names: FxHashSet<Vec<u8>> = ["wanted", "weak", "local", "defined", "absolute", "want"]
        .into_iter()
        .map(|name| name.as_bytes().to_vec())
        .collect();
    let expected: FxHashSet<Vec<u8>> = [b"wanted".to_vec(), b"weak".to_vec()].into_iter().collect();
    let used = tables.references(&names, &FxHashSet::default()).unwrap();
    assert_eq!(used, expected);
    assert!(tables.lookup.get().is_none());
    let strong = [b"wanted".to_vec()].into_iter().collect();
    assert_eq!(
        tables
            .reference_strength(&names, &FxHashSet::default(), true)
            .unwrap(),
        strong
    );
    // Definition/selection consumers can still request every global later.
    assert_eq!(tables.named(name_hash(b"defined")).count(), 2);
    assert!(tables.lookup.get().is_some());
    assert_eq!(
        tables
            .reference_strength(&names, &FxHashSet::default(), true)
            .unwrap(),
        strong
    );
    assert_eq!(
        tables.references(&names, &FxHashSet::default()).unwrap(),
        expected
    );
}
#[test]
fn unselected_members_cannot_supply_uses_when_the_changed_object_is_skipped() {
    let (symbols, strings) = symbols();
    let tables = fixture(&symbols, &strings);
    let names = [b"wanted".to_vec()].into_iter().collect();
    let skip = [tables.tables[0].member.data.as_ptr() as usize]
        .into_iter()
        .collect();
    assert!(tables.references(&names, &skip).unwrap().is_empty());
    tables.lookup();
    assert!(tables.references(&names, &skip).unwrap().is_empty());
}
#[test]
fn an_unreadable_input_cannot_prove_a_reference_absent() {
    let (symbols, strings) = symbols();
    let mut tables = fixture(&symbols, &strings);
    tables.incomplete = Some("unreadable.o".into());
    let names = [b"wanted".to_vec()].into_iter().collect();
    assert!(tables.references(&names, &FxHashSet::default()).is_none());
    assert!(tables.lookup.get().is_none());
    tables.lookup();
    assert!(tables.references(&names, &FxHashSet::default()).is_none());
}
#[test]
fn bounded_reference_names_require_exact_termination_and_match_the_full_index() {
    for query in [b"wanted".as_slice(), b"wanted_import_with_a_long_name", b""] {
        let names = [query.to_vec(), query[..query.len() / 2].to_vec()]
            .into_iter()
            .collect();
        for suffix in [b"\0".as_slice(), b"_suffix\0", b""] {
            let mut strings = vec![0];
            strings.extend(query);
            strings.extend(suffix);
            for offset in [1u32, u32::MAX] {
                let (mut symbols, _) = symbols();
                symbols.truncate(2 * SYMBOL_SIZE);
                symbols[SYMBOL_SIZE..SYMBOL_SIZE + 4].copy_from_slice(&offset.to_le_bytes());
                let tables = fixture(&symbols, &strings);
                let expected = if offset == 1 && suffix == b"\0" {
                    [query.to_vec()].into_iter().collect()
                } else {
                    FxHashSet::default()
                };
                let skip = FxHashSet::default();
                assert_eq!(tables.references(&names, &skip), Some(expected.clone()));
                assert!(tables.lookup.get().is_none());
                tables.lookup();
                assert_eq!(tables.references(&names, &skip), Some(expected));
            }
        }
    }
}

#[test]
fn unresolved_names_do_not_stop_archive_provider_selection() {
    let (mut symbols, strings) = symbols();
    symbols.truncate(3 * SYMBOL_SIZE);
    symbols[2 * SYMBOL_SIZE + 4] = STB_GLOBAL << 4;
    let mut provider = symbols.clone();
    provider[SYMBOL_SIZE + 6] = 1;
    let mut tables = fixture(&symbols, &strings);
    tables.tables[0].member.name = None;
    tables.tables[1].symtab = &provider;
    tables.tables.push(Table {
        member: Member {
            input: 2,
            name: Some("competitor.o"),
            data: b"another provider",
            recorded: None,
        },
        symtab: &provider,
        strtab: &strings,
        first_global: 1,
    });
    let selected = super::selection::selected(&tables, &[], true).unwrap();
    assert_eq!(selected, [1].into_iter().collect());
    tables.named(name_hash(b"wanted")).count();
    assert_eq!(
        super::selection::selected(&tables, &[], false).unwrap(),
        selected
    );
}
