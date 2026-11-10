use bald_input_types::LazySym;
use bald_lto_abi::{
    LDPK_DEF, LDPK_WEAKDEF, LDPR_PREEMPTED_REG, LDPR_PREVAILING_DEF, LDPR_PREVAILING_DEF_IRONLY_EXP, PluginSym,
};
use bald_lto_comdat::Place;
use bald_lto_resolution::{ClaimedFile, NativeSymbols, ResolutionOptions, build_resolutions};

fn options(lld: bool) -> ResolutionOptions<'static> {
    ResolutionOptions {
        exports_all: false,
        preserve_all: true,
        allow_multiple_definitions: false,
        duplicate_warnings: None,
        lld,
        comdats: None,
        demangle: false,
        version_script: None,
        dynamic_list: None,
    }
}
fn claims() -> [ClaimedFile<'static>; 1] {
    [ClaimedFile {
        handle: 0,
        probed: false,
        plugin: 0,
        name: "module.bc",
        position: Place::at(1),
        excluded: false,
        symbols: vec![
            PluginSym { name: b"inline_copy".to_vec(), kind: LDPK_WEAKDEF, visibility: 0, size: 0, has_comdat: false },
            PluginSym { name: b"ordinary".to_vec(), kind: LDPK_DEF, visibility: 0, size: 0, has_comdat: false },
        ],
    }]
}
#[test]
fn partial_gnu_ir_can_omit_inline_copies_but_native_references_preserve_them() {
    for lld in [false, true] {
        let claims = claims();
        let mut native = NativeSymbols::default();
        let answers = build_resolutions(&claims, &native, options(lld)).unwrap();
        assert_eq!(answers.values[0].1, [if lld { LDPR_PREVAILING_DEF } else { LDPR_PREVAILING_DEF_IRONLY_EXP }; 2]);
        native.record(LazySym::StrongUndef(b"inline_copy"), "native.o", Place::at(0), true);
        let answers = build_resolutions(&claims, &native, options(lld)).unwrap();
        assert_eq!(answers.values[0].1[0], LDPR_PREVAILING_DEF);
    }
}
#[test]
fn gnu_tls_placeholder_provenance_excludes_native_winners() {
    let claims = claims();
    let mut native = NativeSymbols::default();
    native.record(LazySym::StrongDef(b"inline_copy"), "native.o", Place::at(0), true);
    let answers = build_resolutions(&claims, &native, options(false)).unwrap();
    assert_eq!(answers.values[0].1[0], LDPR_PREEMPTED_REG);
    assert_eq!(answers.plugin_definitions, [b"ordinary".to_vec()]);
    assert!(build_resolutions(&claims, &native, options(true)).unwrap().plugin_definitions.is_empty());
}
