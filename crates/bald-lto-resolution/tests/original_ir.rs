use bald_input_types::LazySym;
use bald_lto_abi::{LDPK_COMMON, LDPK_DEF, LDPK_UNDEF, LDPK_WEAKDEF, LDPK_WEAKUNDEF, PluginSym};
use bald_lto_comdat::Place;
use bald_lto_resolution::{ClaimedFile, NativeSymbols, strong_references};

fn symbol(name: &str, kind: u8, visibility: u8) -> PluginSym {
    PluginSym { name: name.as_bytes().to_vec(), kind, visibility, size: 0, has_comdat: false }
}

#[test]
fn original_ir_facts_preserve_definition_visibility_and_regular_binding_without_gnu_allocation() {
    let claims = [ClaimedFile {
        handle: 0,
        probed: false,
        plugin: 0,
        name: "original.bc",
        position: Place::at(2),
        excluded: false,
        symbols: vec![
            symbol("hidden", LDPK_DEF, 2),
            symbol("fallback", LDPK_WEAKDEF, 0),
            symbol("tentative", LDPK_COMMON, 0),
            symbol("optional", LDPK_WEAKUNDEF, 0),
            symbol("called", LDPK_UNDEF, 0),
            symbol("hidden", LDPK_UNDEF, 0),
        ],
    }];
    for lld in [false, true] {
        let (references, undefined, original) = strong_references(&claims, lld);
        assert_eq!(references, [b"called".as_slice(), b"hidden"]);
        assert_eq!(undefined, [b"called".as_slice()]);
        if lld {
            let original = original.unwrap();
            assert_eq!(
                original.definitions,
                [(b"hidden".to_vec(), 2), (b"fallback".to_vec(), 0), (b"tentative".to_vec(), 0)]
            );
            assert_eq!(original.weak_undefined, [b"optional".to_vec()]);
        } else {
            assert!(original.is_none());
        }
        let mut native = NativeSymbols::default();
        native.lld = lld;
        native.record(LazySym::WeakUndef(b"optional"), "native.o", Place::at(0), true);
        assert_eq!(native.weak_references.is_some(), lld);
        assert!(native.references.contains(b"optional".as_slice()));
    }
}

#[test]
fn gnu_rescan_barrier_uses_only_referenced_loaded_regular_definitions() {
    let mut native = NativeSymbols::default();
    for (index, symbol, loaded) in [
        (0, LazySym::StrongDef(b"strong"), true),
        (1, LazySym::Def(b"weak"), true),
        (2, LazySym::Common(b"tentative"), true),
        (3, LazySym::StrongDef(b"unloaded"), false),
        (4, LazySym::StrongDef(b"unmentioned"), true),
    ] {
        native.record(symbol, "input.o", Place::at(index), loaded);
    }
    native.dynamic.extend([b"shared".as_slice(), b"strong"]);
    let facts = native
        .settled_ir_references(
            [b"missing".as_slice(), b"weak", b"tentative", b"strong", b"unloaded", b"shared"].into_iter(),
        )
        .unwrap();
    assert_eq!(facts.definitions, [(b"weak".to_vec(), 0), (b"strong".to_vec(), 0)]);
    assert!(facts.weak_undefined.is_empty());
    assert_eq!(facts.shared_definitions, [b"shared".to_vec()]);
    assert!(native.settled_ir_references(std::iter::empty()).is_none());
    assert!(native.settled_ir_references([b"tentative".as_slice(), b"unloaded", b"missing"].into_iter()).is_none());
}

#[test]
fn a_strong_ir_declaration_prevents_a_weak_shared_library_exemption() {
    for kinds in [[LDPK_UNDEF, LDPK_WEAKUNDEF], [LDPK_WEAKUNDEF, LDPK_UNDEF]] {
        let claims: Vec<_> = kinds
            .into_iter()
            .enumerate()
            .map(|(index, kind)| ClaimedFile {
                handle: index,
                probed: false,
                plugin: 0,
                name: "input.bc",
                position: Place::at(index),
                excluded: false,
                symbols: vec![symbol("callback", kind, 0)],
            })
            .collect();
        let (_, undefined, facts) = strong_references(&claims, true);
        assert_eq!(undefined, [b"callback".as_slice()]);
        assert!(facts.unwrap().weak_undefined.is_empty());
    }
}
