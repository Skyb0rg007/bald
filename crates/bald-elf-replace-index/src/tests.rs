use super::{Global, Lookup, Symbols, name_hash};
use bald_elf_replace_elf::Symbol;
use bald_elf_types::{STB_GLOBAL, STB_LOCAL, STB_WEAK};
use rayon::prelude::*;
use std::cell::OnceCell;

fn global(hash: u64, symbol: u32, defined: bool, weak: bool) -> Global {
    Global {
        hash,
        symbol,
        defined,
        weak,
    }
}

fn fixture() -> Lookup {
    Lookup {
        globals: vec![
            vec![global(7, 0, true, false)],
            vec![
                global(7, 1, false, false),
                global(9, 2, true, true),
                global(7, 3, true, true),
            ],
            vec![
                global(7, 4, true, false),
                global(9, 5, true, false),
                global(11, 6, true, false),
            ],
        ],
        archives: vec![false, true, true],
        unreadable: Vec::new(),
        index: OnceCell::new(),
        providers: OnceCell::new(),
    }
}

#[test]
fn first_archive_provider_keeps_weak_definitions_and_hash_collision_order() {
    let lookup = fixture();
    assert_eq!(lookup.provider(7), Some(1));
    assert_eq!(lookup.provider(9), Some(1));
    assert_eq!(lookup.provider(11), Some(2));
    assert_eq!(lookup.provider(99), None);
    assert!(lookup.index.get().is_none());
}

#[test]
fn selection_reuses_a_full_index_and_later_name_queries_keep_every_global() {
    let cold = fixture();
    let warm = fixture();
    let expected: Vec<_> = warm
        .named(7)
        .map(|(k, g)| (k, g.symbol, g.defined, g.weak))
        .collect();
    assert_eq!(
        expected,
        vec![
            (0, 0, true, false),
            (1, 1, false, false),
            (1, 3, true, true),
            (2, 4, true, false)
        ]
    );
    for hash in [7, 9, 11, 99] {
        assert_eq!(cold.provider(hash), warm.provider(hash));
    }
    assert!(cold.index.get().is_none());
    assert!(warm.providers.get().is_none());
    assert_eq!(
        cold.named(7)
            .map(|(k, g)| (k, g.symbol, g.defined, g.weak))
            .collect::<Vec<_>>(),
        expected
    );
    assert_eq!(cold.provider(7), Some(1));
}

#[test]
fn compact_providers_match_sorted_lookup_across_duplicates_and_missing_names() {
    for seed in 0..32 {
        let make = || {
            let globals = (0..18)
                .map(|k| {
                    (0..37)
                        .map(|at| {
                            global(
                                (k * 13 + at * 7 + seed) % 17,
                                at as u32,
                                (k + at + seed) % 3 != 0,
                                (at + seed) % 2 == 0,
                            )
                        })
                        .collect()
                })
                .collect();
            Lookup {
                globals,
                archives: (0..18).map(|k| (k + seed) % 4 != 0).collect(),
                unreadable: Vec::new(),
                index: OnceCell::new(),
                providers: OnceCell::new(),
            }
        };
        let compact = make();
        let sorted = make();
        sorted.named(0).count();
        for hash in 0..20 {
            assert_eq!(
                compact.provider(hash),
                sorted.provider(hash),
                "seed={seed}, hash={hash}"
            );
        }
        assert!(compact.index.get().is_none());
        assert!(sorted.providers.get().is_none());
    }
}

#[test]
fn reading_globals_keeps_symbol_positions_weak_uses_and_invalid_name_filtering() {
    let mut symbols = Vec::new();
    for (name, binding, section) in [
        (0, STB_LOCAL, 0),
        (1, STB_LOCAL, 1),
        (1, STB_WEAK, 0),
        (5, STB_GLOBAL, 1),
        (99, STB_GLOBAL, 1),
    ] {
        symbols.extend(
            Symbol {
                name,
                info: binding << 4,
                shndx: section,
                ..Default::default()
            }
            .encode(),
        );
    }
    let lookup = Lookup::new(
        [Symbols {
            symtab: &symbols,
            strtab: b"\0ref\0def\0",
            first_global: 1,
            archive: true,
        }]
        .into_par_iter(),
    );
    assert!(lookup.unreadable.is_empty());
    assert_eq!(
        lookup.globals[0]
            .iter()
            .map(|g| (g.symbol, g.defined, g.weak))
            .collect::<Vec<_>>(),
        vec![(2, false, true), (3, true, false)]
    );
    assert_eq!(lookup.provider(name_hash(b"ref")), None);
    assert_eq!(lookup.provider(name_hash(b"def")), Some(0));
    assert_eq!(lookup.named(name_hash(b"ref")).next().unwrap().1.symbol, 2);
}
