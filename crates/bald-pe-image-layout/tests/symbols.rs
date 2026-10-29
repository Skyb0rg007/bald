use bald_pe_image_layout::symbols::{Symbols, resolve_absolute_aliases};
use bald_pe_names::names::NameMap;
use bald_pe_write_plan::Def;
use rustc_hash::{FxHashMap, FxHashSet};

#[test]
fn absolute_alias_chains_keep_definition_strength_and_coff_precedence() {
    let out = bald_pe_write_plan::Placement::default().out;
    let section = Def::synthetic(0x1000, out);
    let mut definitions = NameMap::from_groups(
        &[vec![
            (b"section".as_slice(), section),
            (b"strong_section", section),
        ]],
        |_, _| {},
    );
    let mut absolutes: FxHashMap<&[u8], u64> =
        [(b"constant".as_slice(), 42), (b"strong_absolute", 7)]
            .into_iter()
            .collect();
    let weak = [
        (b"weak".as_slice(), b"constant".as_slice()),
        (b"strong_absolute", b"section"),
        (b"strong_section", b"constant"),
    ];
    let alternate = [
        (b"chain".as_slice(), b"middle".as_slice()),
        (b"middle", b"weak"),
        (b"weak", b"section"),
        (b"cycle_a", b"cycle_b"),
        (b"cycle_b", b"cycle_a"),
    ];
    resolve_absolute_aliases(
        &mut definitions,
        &mut absolutes,
        &weak,
        &alternate,
        &weak.into_iter().collect(),
    );
    for name in [b"weak".as_slice(), b"middle", b"chain"] {
        assert_eq!(absolutes.get(name), Some(&42));
        assert!(!definitions.contains_key(name));
    }
    assert_eq!(absolutes.get(b"strong_absolute".as_slice()), Some(&7));
    assert_eq!(definitions.get(b"strong_section").unwrap().rva, 0x1000);
    assert!(!absolutes.contains_key(b"cycle_a".as_slice()));
}

#[test]
fn replacing_an_input_definition_invalidates_cached_pdb_publics() {
    let out = bald_pe_write_plan::Placement::default().out;
    let mut symbols = Symbols {
        unresolved: FxHashSet::default(),
        local_import_publics: Vec::new(),
        absolutes: FxHashMap::default(),
        definitions: NameMap::from_groups(
            &[vec![(b"input".as_slice(), Def::from_input(1, out, 0, 1))]],
            |_, _| {},
        ),
        local_rvas: vec![],
        public_sources: Some(vec![vec![1]]),
        warnings: Vec::new(),
    };
    symbols.replace_definition(b"new", Def::synthetic(2, out));
    assert_eq!(symbols.public_sources, Some(vec![vec![1]]));
    symbols.replace_definition(b"input", Def::synthetic(3, out));
    assert!(symbols.public_sources.is_none());
    assert_eq!(symbols.definitions.get(b"input").unwrap().rva, 3);
}
