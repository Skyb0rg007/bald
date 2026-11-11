//! Original archive ownership must survive the IR resolution boundary.
use bald_input_types::LazySym;
use bald_lto_abi::{
    LDPK_COMMON, LDPK_WEAKDEF, LDPR_PREEMPTED_IR, LDPR_PREEMPTED_REG, LDPR_PREVAILING_DEF, LDPR_PREVAILING_DEF_IRONLY,
    PluginSym,
};
use bald_lto_comdat::Place;
use bald_lto_resolution::{ClaimedFile, NativeSymbols, ResolutionOptions, build_resolutions};

fn symbol(name: &str, kind: u8) -> PluginSym {
    PluginSym { name: name.as_bytes().to_vec(), kind, visibility: 0, size: 0, has_comdat: false }
}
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

#[test]
fn equal_archive_definitions_go_to_the_first_extracted_member() {
    let member = |index, extracted| Place { index, extracted };
    let claimed = [
        ClaimedFile {
            handle: 0,
            probed: false,
            plugin: 0,
            name: "lib.a(f0.o)",
            position: member(1, 2),
            symbols: vec![symbol("x", LDPK_WEAKDEF)],
            excluded: false,
        },
        ClaimedFile {
            handle: 1,
            probed: false,
            plugin: 0,
            name: "lib.a(f1.o)",
            position: member(2, 1),
            symbols: vec![symbol("x", LDPK_WEAKDEF)],
            excluded: false,
        },
    ];
    let resolutions = build_resolutions(&claimed, &NativeSymbols::default(), options());
    let values = resolutions.unwrap().values;
    assert_eq!(values[0].1, [LDPR_PREEMPTED_IR]);
    assert_eq!(values[1].1, [LDPR_PREVAILING_DEF_IRONLY]);

    let mut native = NativeSymbols::default();
    native.record(LazySym::Def(b"x"), "lib.a(n.o)", member(0, 3), true);
    let values = build_resolutions(&claimed[..1], &native, options()).unwrap().values;
    assert_eq!(values[0].1, [LDPR_PREVAILING_DEF]);
    native.record(LazySym::Def(b"x"), "lib.a(m.o)", member(3, 1), true);
    let values = build_resolutions(&claimed[..1], &native, options()).unwrap().values;
    assert_eq!(values[0].1, [LDPR_PREEMPTED_REG]);
}

#[test]
fn original_common_owner_controls_exportability_before_codegen() {
    let mut claimed = [ClaimedFile {
        handle: 0,
        probed: false,
        plugin: 0,
        name: "lib.a(large.bc)",
        position: Place::at(3),
        symbols: vec![symbol("x", LDPK_COMMON)],
        excluded: true,
    }];
    let mut native = NativeSymbols::default();
    native.dynamic.insert(b"x");
    let opts = ResolutionOptions { lld: true, ..options() };
    assert_eq!(build_resolutions(&claimed, &native, opts).unwrap().values[0].1, [LDPR_PREVAILING_DEF_IRONLY]);
    native.common_exclusions = Some(Box::new([(b"x".to_vec(), false)].into_iter().collect()));
    assert_eq!(build_resolutions(&claimed, &native, opts).unwrap().values[0].1, [LDPR_PREVAILING_DEF]);
    native.common_exclusions.as_deref_mut().unwrap().insert(b"x".to_vec(), true);
    claimed[0].excluded = false;
    assert_eq!(build_resolutions(&claimed, &native, opts).unwrap().values[0].1, [LDPR_PREVAILING_DEF_IRONLY]);
}
