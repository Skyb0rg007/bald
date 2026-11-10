use bald_llvm_lto_types::ModuleMetadata;
use bald_pe_lto_support::symbols::bindings;

#[test]
fn native_weak_queries_bound_the_strong_ir_position_index() {
    let module = ModuleMetadata {
        adapter_symbols_ordered: true,
        triple: Vec::new(),
        linker_options: Vec::new(),
        symbols: (0..10_000).map(|index| (format!("strong_{index}").into_bytes(), 0x100)).collect(),
    };
    let empty = bindings([Ok(&module)].into_iter(), &[3], std::iter::empty()).unwrap();
    assert_eq!(empty.strong_positions.capacity(), 0);
    assert_eq!(empty.weak_winners.capacity(), 0);
    let queried = bindings([Ok(&module)].into_iter(), &[3], [b"strong_7".as_slice(), b"absent"].into_iter()).unwrap();
    assert_eq!(queried.strong_positions.len(), 1);
    assert_eq!(queried.strong_positions.get(b"strong_7".as_slice()), Some(&3));
}

#[test]
fn equal_ir_weak_defaults_keep_the_last_input_position_before_module_order() {
    let modules: Vec<_> = (0..3)
        .map(|_| ModuleMetadata {
            adapter_symbols_ordered: true,
            triple: Vec::new(),
            linker_options: Vec::new(),
            symbols: vec![(b"hook".to_vec(), 0x300), (b"inline".to_vec(), 0x4300)],
        })
        .collect();
    // Metadata enumeration may differ from input order, as with extracted
    // archive members. LLD replaces each earlier IR weak definition.
    for (positions, winner) in [([8, 2, 2], 0), ([2, 8, 8], 2), ([8, 8, 2], 1), ([2, 2, 2], 2)] {
        let chosen = bindings(modules.iter().map(Ok), &positions, std::iter::empty()).unwrap();
        assert_eq!(chosen.weak_winners.get(b"hook".as_slice()), Some(&winner));
        assert!(!chosen.weak_winners.contains_key(b"inline".as_slice()));
        assert!(chosen.weak.iter().all(|names| names.contains(b"hook".as_slice())));
    }
}
