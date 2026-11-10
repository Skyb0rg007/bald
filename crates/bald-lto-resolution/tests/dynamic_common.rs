use bald_input_types::LazySym;
use bald_lto_abi::{
    LDPK_COMMON, LDPK_DEF, LDPK_UNDEF, LDPR_PREEMPTED_REG, LDPR_PREVAILING_DEF, LDPR_PREVAILING_DEF_IRONLY,
    LDPR_PREVAILING_DEF_IRONLY_EXP, LDPR_RESOLVED_DYN, LDPR_RESOLVED_EXEC, LDPR_RESOLVED_IR, PluginSym,
};
use bald_lto_comdat::Place;
use bald_lto_resolution::{ClaimedFile, NativeSymbols, ResolutionOptions, build_resolutions};

fn options(lld: bool) -> ResolutionOptions<'static> {
    ResolutionOptions {
        exports_all: false,
        preserve_all: false,
        allow_multiple_definitions: false,
        duplicate_warnings: None,
        lld,
        comdats: None,
        demangle: false,
        version_script: None,
        dynamic_list: None,
    }
}
fn claim(kind: u8, visibility: u8) -> [ClaimedFile<'static>; 1] {
    [ClaimedFile {
        handle: 0,
        probed: false,
        plugin: 0,
        name: "common.o",
        position: Place::at(1),
        excluded: false,
        symbols: [kind, LDPK_UNDEF]
            .into_iter()
            .map(|kind| PluginSym { name: b"cm".to_vec(), kind, visibility, size: 64, has_comdat: false })
            .collect(),
    }]
}

#[test]
fn initialized_shared_data_preempts_gnu_ir_common_and_its_references() {
    let mut native = NativeSymbols::default();
    native.dynamic.insert(b"cm");
    native.dynamic_commons.insert(b"cm");
    let result = build_resolutions(&claim(LDPK_COMMON, 0), &native, options(false)).unwrap();
    assert_eq!(result.values[0].1, [LDPR_RESOLVED_DYN, LDPR_RESOLVED_DYN]);
    assert!(result.plugin_definitions.is_empty(), "codegen must not publish an IR storage definition");
    // An initialized regular definition outranks both COMMON and shared data.
    native.record(LazySym::StrongDef(b"cm"), "native.o", Place::at(0), true);
    let result = build_resolutions(&claim(LDPK_COMMON, 0), &native, options(false)).unwrap();
    assert_eq!(result.values[0].1, [LDPR_PREEMPTED_REG, LDPR_RESOLVED_EXEC]);
}

#[test]
fn shared_bss_strong_ir_and_hidden_common_preserve_their_regular_winners() {
    let mut native = NativeSymbols::default();
    // BSS/weak/function/TLS library definitions do not publish dynamic_commons.
    native.dynamic.insert(b"cm");
    let result = build_resolutions(&claim(LDPK_COMMON, 0), &native, options(false)).unwrap();
    assert_eq!(result.values[0].1, [LDPR_PREVAILING_DEF_IRONLY_EXP, LDPR_RESOLVED_IR]);
    native.dynamic_commons.insert(b"cm");
    let strong = build_resolutions(&claim(LDPK_DEF, 0), &native, options(false)).unwrap();
    assert_eq!(strong.values[0].1, [LDPR_PREVAILING_DEF_IRONLY_EXP, LDPR_RESOLVED_IR]);
    let hidden = build_resolutions(&claim(LDPK_COMMON, 2), &native, options(false)).unwrap();
    assert_eq!(hidden.values[0].1, [LDPR_PREVAILING_DEF_IRONLY, LDPR_RESOLVED_IR]);
    let lld = build_resolutions(&claim(LDPK_COMMON, 0), &native, options(true)).unwrap();
    assert_eq!(lld.values[0].1, [LDPR_PREVAILING_DEF, LDPR_RESOLVED_IR]);
}

#[test]
fn another_ir_copy_or_native_reference_limits_common_library_preemption() {
    for visibility in [1, 2, 3] {
        let [common] = claim(LDPK_COMMON, 0);
        let mut hidden = claim(bald_lto_abi::LDPK_WEAKDEF, visibility).into_iter().next().unwrap();
        hidden.handle = 1;
        hidden.position = Place::at(0);
        let mut native = NativeSymbols::default();
        native.dynamic.insert(b"cm");
        native.dynamic_commons.insert(b"cm");
        let answers = build_resolutions(&[common, hidden], &native, options(false)).unwrap();
        assert_ne!(answers.values[0].1[0], LDPR_RESOLVED_DYN, "IR visibility {visibility}");
        native.nondefault_visibility.insert(b"cm");
        native.record(LazySym::StrongUndef(b"cm"), "hidden.o", Place::at(0), true);
        let answers = build_resolutions(&claim(LDPK_COMMON, 0), &native, options(false)).unwrap();
        assert_eq!(answers.values[0].1[0], LDPR_PREVAILING_DEF, "native visibility {visibility}");
    }
}
