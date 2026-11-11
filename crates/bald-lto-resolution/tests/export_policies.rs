use bald_lto_abi::{
    LDPK_DEF, LDPK_WEAKDEF, LDPR_PREVAILING_DEF, LDPR_PREVAILING_DEF_IRONLY, LDPR_PREVAILING_DEF_IRONLY_EXP, PluginSym,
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
fn lld_explicit_exports_require_regular_visibility_but_default_exports_do_not() {
    let mut claimed = [ClaimedFile {
        handle: 0,
        probed: false,
        plugin: 0,
        name: "ir.o",
        position: Place::at(0),
        symbols: vec![symbol("x", LDPK_WEAKDEF)],
        excluded: false,
    }];
    let native = NativeSymbols::default();
    let mut list = bald_version_script::DynamicList::default();
    list.add_str("x");
    for lld in [false, true] {
        let opts = ResolutionOptions { lld, exports_all: true, ..options() };
        let default = build_resolutions(&claimed, &native, opts).unwrap();
        assert_eq!(default.values[0].1, [LDPR_PREVAILING_DEF_IRONLY_EXP]);
        let explicit =
            build_resolutions(&claimed, &native, ResolutionOptions { dynamic_list: Some(&list), ..opts }).unwrap();
        assert_eq!(explicit.values[0].1, [if lld { LDPR_PREVAILING_DEF } else { LDPR_PREVAILING_DEF_IRONLY_EXP }]);
    }
    claimed[0].excluded = true;
    let opts = ResolutionOptions { lld: true, dynamic_list: Some(&list), ..options() };
    assert_eq!(build_resolutions(&claimed, &native, opts).unwrap().values[0].1, [LDPR_PREVAILING_DEF_IRONLY]);
    claimed[0].excluded = false;
    claimed[0].symbols[0].visibility = 2;
    assert_eq!(build_resolutions(&claimed, &native, opts).unwrap().values[0].1, [LDPR_PREVAILING_DEF_IRONLY]);
}

#[test]
fn excluded_archive_definitions_are_not_exported() {
    let mut claimed = [ClaimedFile {
        handle: 0,
        probed: false,
        plugin: 0,
        name: "lib.a(x.o)",
        position: Place::at(0),
        symbols: vec![symbol("x", LDPK_DEF)],
        excluded: true,
    }];
    let exports_all = ResolutionOptions { exports_all: true, ..options() };
    let mut native = NativeSymbols::default();
    native.dynamic.insert(b"x");
    let values = build_resolutions(&claimed, &native, exports_all).unwrap().values;
    assert_eq!(values[0].1, [LDPR_PREVAILING_DEF_IRONLY]);
    native.references.insert(b"x");
    let values = build_resolutions(&claimed, &native, exports_all).unwrap().values;
    assert_eq!(values[0].1, [LDPR_PREVAILING_DEF]);
    native.references.clear();
    claimed[0].excluded = false;
    let values = build_resolutions(&claimed, &native, exports_all).unwrap().values;
    assert_eq!(values[0].1, [LDPR_PREVAILING_DEF_IRONLY_EXP]);
}

#[test]
fn matching_version_globals_release_excluded_ir_for_each_export_request() {
    for lld in [false, true] {
        for text in ["V1 { global: x; local: *; };", "{ global: x; local: *; };"] {
            let script = bald_version_script::VersionScript::parse_with(text, lld).unwrap();
            for kind in [LDPK_DEF, bald_lto_abi::LDPK_COMMON] {
                let claimed = [ClaimedFile {
                    handle: 0,
                    probed: false,
                    plugin: 0,
                    name: "lib.a(x.o)",
                    position: Place::at(0),
                    symbols: vec![symbol("x", kind)],
                    excluded: true,
                }];
                let native = NativeSymbols::default();
                let mut list = bald_version_script::DynamicList::default();
                list.add_str("x");
                for exports_all in [false, true] {
                    for dynamic_list in [None, Some(&list)] {
                        let opts = ResolutionOptions {
                            lld,
                            exports_all,
                            dynamic_list,
                            version_script: Some(&script),
                            ..options()
                        };
                        let expected = if lld && dynamic_list.is_some() {
                            LDPR_PREVAILING_DEF
                        } else if lld && exports_all {
                            LDPR_PREVAILING_DEF_IRONLY_EXP
                        } else {
                            LDPR_PREVAILING_DEF_IRONLY
                        };
                        assert_eq!(build_resolutions(&claimed, &native, opts).unwrap().values[0].1, [expected]);
                    }
                }
            }
        }
    }
}
