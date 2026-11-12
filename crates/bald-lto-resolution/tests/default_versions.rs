use bald_input_types::LazySym;
use bald_lto_abi::{
    LDPK_DEF, LDPK_WEAKDEF, LDPR_PREEMPTED_IR, LDPR_PREEMPTED_REG, LDPR_PREVAILING_DEF_IRONLY, PluginSym,
};
use bald_lto_comdat::Place;
use bald_lto_resolution::{ClaimedFile, NativeSymbols, ResolutionOptions, build_resolutions, strong_references};

fn options() -> ResolutionOptions<'static> {
    ResolutionOptions {
        exports_all: false,
        preserve_all: false,
        allow_multiple_definitions: false,
        duplicate_warnings: None,
        lld: false,
        comdats: None,
        demangle: false,
        version_script: None,
        dynamic_list: None,
    }
}
fn file(handle: usize, name: &str, kind: u8) -> ClaimedFile<'_> {
    ClaimedFile {
        handle,
        probed: false,
        plugin: 0,
        name: "IR",
        position: Place::at(handle),
        excluded: false,
        symbols: vec![PluginSym { name: name.as_bytes().to_vec(), kind, visibility: 0, size: 0, has_comdat: false }],
    }
}

#[test]
fn default_version_and_plain_ir_names_share_strength_in_both_orders() {
    for reverse in [false, true] {
        let mut files = [file(0, "f", LDPK_WEAKDEF), file(1, "f@@V2", LDPK_DEF)];
        if reverse {
            files.swap(0, 1);
        }
        let answers = build_resolutions(&files, &NativeSymbols::default(), options()).unwrap();
        assert_eq!(answers.plugin_definitions, [b"f@@V2".to_vec()], "preserve the winning original spelling");
        for (file, (_, answers)) in files.iter().zip(answers.values) {
            assert_eq!(
                answers,
                [if file.symbols[0].kind == LDPK_DEF { LDPR_PREVAILING_DEF_IRONLY } else { LDPR_PREEMPTED_IR }]
            );
        }
    }
}

#[test]
fn nondefault_versions_stay_independent_and_native_plain_definitions_preempt_default_ir() {
    let files = [file(0, "f@V1", LDPK_DEF), file(1, "f@@V2", LDPK_WEAKDEF)];
    let mut native = NativeSymbols::default();
    native.record(LazySym::StrongDef(b"f"), "native.o", Place::at(2), true);
    let answers = build_resolutions(&files, &native, options()).unwrap();
    assert_eq!(answers.values[0].1, [LDPR_PREVAILING_DEF_IRONLY]);
    assert_eq!(answers.values[1].1, [LDPR_PREEMPTED_REG]);
    assert_eq!(answers.plugin_definitions, [b"f@V1".to_vec()], "native default-version winners leave no IR provenance");
}

#[test]
fn default_ir_definition_satisfies_a_plain_ir_reference() {
    let files = [file(0, "f@@V2", LDPK_DEF), file(1, "f", bald_lto_abi::LDPK_UNDEF)];
    assert!(strong_references(&files, false).1.is_empty());
}

#[test]
fn gnu_common_references_the_same_plugin_default_version_definition() {
    for reverse in [false, true] {
        for visibility in [0, 2] {
            let mut common = file(0, "f", bald_lto_abi::LDPK_COMMON);
            common.symbols[0].visibility = visibility;
            let mut files = [common, file(1, "f@@V2", LDPK_DEF)];
            if reverse {
                files.swap(0, 1);
            }
            let resolutions = build_resolutions(&files, &NativeSymbols::default(), options()).unwrap();
            let common = files.iter().position(|file| file.symbols[0].kind == bald_lto_abi::LDPK_COMMON).unwrap();
            assert_eq!(resolutions.values[common].1, [bald_lto_abi::LDPR_RESOLVED_IR]);
        }
    }
}

#[test]
fn common_default_alias_resolution_preserves_plugin_and_personality_boundaries() {
    for (name, lld, other_plugin, expected) in [
        ("f", false, false, LDPR_PREEMPTED_IR),
        ("f@@V2", true, false, LDPR_PREEMPTED_IR),
        ("f@@V2", false, true, LDPR_PREEMPTED_REG),
    ] {
        let mut files = [file(0, "f", bald_lto_abi::LDPK_COMMON), file(1, name, LDPK_DEF)];
        files[1].plugin = usize::from(other_plugin);
        let mut settings = options();
        settings.lld = lld;
        let resolutions = build_resolutions(&files, &NativeSymbols::default(), settings).unwrap();
        assert_eq!(resolutions.values[0].1, [expected]);
    }
}
