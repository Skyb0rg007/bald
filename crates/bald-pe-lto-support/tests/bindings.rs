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
    assert_eq!(empty.definition_positions.capacity(), 0);
    let queried = bindings([Ok(&module)].into_iter(), &[3], [b"strong_7".as_slice(), b"absent"].into_iter()).unwrap();
    assert_eq!(queried.strong_positions.len(), 1);
    assert_eq!(queried.strong_positions.get(b"strong_7".as_slice()), Some(&3));
}

#[test]
fn native_weak_diagnostics_follow_the_first_ir_definition_not_combined_codegen() {
    let modules: Vec<_> = [0x100, 0x300, 0x400]
        .into_iter()
        .map(|flags| ModuleMetadata {
            adapter_symbols_ordered: true,
            triple: Vec::new(),
            linker_options: Vec::new(),
            symbols: vec![(b"hook".to_vec(), flags)],
        })
        .collect();
    let bindings = bindings(modules.iter().map(Ok), &[9, 3, 1], [b"hook".as_slice()].into_iter()).unwrap();
    assert_eq!(bindings.definition_positions.get(b"hook".as_slice()), Some(&3));
    assert_eq!(bindings.strong_positions.get(b"hook".as_slice()), Some(&9));
}

#[test]
fn equal_ir_weak_defaults_follow_input_position_before_module_order() {
    let modules: Vec<_> = (0..3)
        .map(|_| ModuleMetadata {
            adapter_symbols_ordered: true,
            triple: Vec::new(),
            linker_options: Vec::new(),
            symbols: vec![(b"hook".to_vec(), 0x300), (b"inline".to_vec(), 0x4300)],
        })
        .collect();
    let chosen = bindings(modules.iter().map(Ok), &[8, 2, 2], std::iter::empty()).unwrap();
    assert_eq!(chosen.weak_winners.get(b"hook".as_slice()), Some(&0));
    assert!(!chosen.weak_winners.contains_key(b"inline".as_slice()));
    assert!(chosen.weak.iter().all(|names| names.contains(b"hook".as_slice())));
    let equal_positions = bindings(modules.iter().map(Ok), &[2, 2, 2], std::iter::empty()).unwrap();
    assert_eq!(equal_positions.weak_winners.get(b"hook".as_slice()), Some(&2));
}
