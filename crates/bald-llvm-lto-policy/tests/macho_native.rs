use bald_llvm_lto_policy::native::{File, Symbol, plan};

#[test]
fn native_winners_make_weak_ir_aliases_nonprevailing_without_changing_coff() {
    let file = || File {
        groups: vec![],
        symbols: [(b"__ZTH11trace_depth".as_slice(), 2), (b"strong", 0), (b"uncontested", 2), (b"undefined", 1)]
            .into_iter()
            .map(|(name, flags)| Symbol { name: name.into(), flags, common_size: 0, comdat: -1 })
            .collect(),
    };
    let files = [file()];
    let native = [b"__ZTH11trace_depth".as_slice(), b"strong", b"undefined"];
    for (mode, expected) in [(1, vec![3, 3, 5, 2]), (2, vec![11, 11, 11, 10]), (3, vec![2, 3, 5, 2])] {
        let mut bits = Vec::new();
        plan(mode, &files, &native, &[], &[], false, |kind, module, bytes| {
            assert_eq!((kind, module), (2, 0));
            bits.extend_from_slice(bytes);
        })
        .unwrap();
        assert_eq!(bits, expected, "mode {mode}");
    }
    // An earlier weak IR definition makes the native weak body a loser, so
    // Mach-O excludes that name from its supplied native winner set.
    let mut bits = Vec::new();
    plan(3, &files, &[], &[], &[], false, |_, _, bytes| bits.extend_from_slice(bytes)).unwrap();
    assert_eq!(bits, [5, 5, 5, 0]);
}
