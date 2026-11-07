use bald_lto_abi::{LDPK_DEF, LDPK_UNDEF, LDPK_WEAKUNDEF, PluginSym};
use bald_lto_comdat::Place;
use bald_lto_resolution::ClaimedFile;
use bald_lto_symbols::references::{script_positions, script_symbols};
use bald_resolve_extract_types::expressions::{Plan, Provide};

#[test]
fn only_conditional_gnu_provide_names_retain_original_claimed_positions_and_binding_kinds() {
    let claim = ClaimedFile {
        handle: 0,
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
