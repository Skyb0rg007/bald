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
    let queried = bindings([Ok(&module)].into_iter(), &[3], [b"strong_7".as_slice(), b"absent"].into_iter()).unwrap();
    assert_eq!(queried.strong_positions.len(), 1);
    assert_eq!(queried.strong_positions.get(b"strong_7".as_slice()), Some(&3));
}
