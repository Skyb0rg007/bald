use bald_lto_abi::{LDPK_DEF, LDPK_UNDEF, LDPK_WEAKUNDEF, PluginSym};
use bald_lto_comdat::Place;
use bald_lto_resolution::ClaimedFile;
use bald_lto_symbols::references::{script_positions, script_symbols, seed_script};
use bald_resolve_extract_types::expressions::{Plan, Provide};

#[test]
fn only_conditional_gnu_provide_names_retain_original_claimed_positions_and_binding_kinds() {
    let claim = ClaimedFile {
        handle: 0,
        probed: false,
        plugin: 0,
        name: "lib.a(ir.o)",
        position: Place { index: 7, extracted: 2 },
        excluded: false,
        symbols: [LDPK_DEF, LDPK_UNDEF, LDPK_WEAKUNDEF]
            .into_iter()
            .map(|kind| PluginSym { name: b"hook".to_vec(), kind, visibility: 0, size: 0, has_comdat: false })
            .chain(std::iter::once(PluginSym {
                name: b"unrelated".to_vec(),
                kind: LDPK_UNDEF,
                visibility: 0,
                size: 0,
                has_comdat: false,
            }))
            .collect(),
    };
    let mut plan = Plan {
        provides: vec![Provide { name: "hook".into(), position: 9, reads: Vec::new(), unconditional: false }],
        ..Default::default()
    };
    assert!(script_symbols(std::slice::from_ref(&claim), None, None).is_empty());
    assert_eq!(
        script_symbols(std::slice::from_ref(&claim), Some(&plan), None),
        [(b"hook".to_vec(), 7, false), (b"hook".to_vec(), 7, true), (b"hook".to_vec(), 7, true),]
    );
    let constants = [("hook".to_owned(), 42)];
    let mut native = bald_lto_resolution::NativeSymbols::default();
    seed_script(&mut native, (None, false), (&constants, &[]), (Some(&plan), None));
    assert!(native.redefined.contains(b"hook".as_slice()));
    // Linker assignments preempt IR through NativeSymbols, while the original
    // definition fact survives so ELF preparation can suppress the PROVIDE.
    let mentions = script_symbols(std::slice::from_ref(&claim), Some(&plan), None);
    assert_eq!(mentions, [(b"hook".to_vec(), 7, false), (b"hook".to_vec(), 7, true), (b"hook".to_vec(), 7, true)]);
    let mapping = script_positions(Some(&plan), &[Some(0), None, Some(1)]).unwrap();
    assert_eq!(mapping, [0, 2]);
    let shifted = ClaimedFile { position: Place::at(1), ..claim };
    let facts = script_symbols(std::slice::from_ref(&shifted), Some(&plan), Some(&mapping));
    assert!(facts.iter().all(|fact| fact.1 == 2));
    let claim = shifted;
    plan.lld = true;
    assert!(script_symbols(std::slice::from_ref(&claim), Some(&plan), None).is_empty());
    plan.lld = false;
    plan.provides[0].unconditional = true;
    assert!(script_symbols(&[claim], Some(&plan), None).is_empty());
}

#[test]
fn only_an_accepted_opening_at_the_matching_position_preempts_claimed_ir() {
    let plan = Plan {
        provides: vec![Provide { name: "hook".into(), position: 9, reads: Vec::new(), unconditional: false }],
        ..Default::default()
    };
    let mut native = bald_lto_resolution::NativeSymbols::default();
    seed_script(&mut native, (None, false), (&[], &[]), (Some(&plan), Some(&[(b"hook".to_vec(), 8)])));
    assert!(!native.redefined.contains(b"hook".as_slice()));
    seed_script(&mut native, (None, false), (&[], &[]), (Some(&plan), Some(&[(b"hook".to_vec(), 9)])));
    assert!(native.redefined.contains(b"hook".as_slice()));
}
