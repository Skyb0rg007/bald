use bald_input_types::LazySym;
use bald_lto_abi::{
    LDPK_COMMON, LDPK_WEAKDEF, LDPR_PREEMPTED_IR, LDPR_PREEMPTED_REG, LDPR_PREVAILING_DEF, LDPR_PREVAILING_DEF_IRONLY,
    LDPR_PREVAILING_DEF_IRONLY_EXP, LDPR_RESOLVED_DYN, PluginSym,
};
use bald_lto_comdat::Place;
use bald_lto_resolution::{ClaimedFile, NativeSymbols, ResolutionOptions, build_resolutions};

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
fn claim(handle: usize, kind: u8, visibility: u8) -> ClaimedFile<'static> {
    ClaimedFile {
        handle,
        probed: false,
        plugin: 0,
        name: "ir.o",
        position: Place::at(handle),
        symbols: vec![PluginSym { name: b"x".to_vec(), kind, visibility, size: 16, has_comdat: false }],
        excluded: false,
    }
}

#[test]
fn all_loaded_ir_copies_constrain_common_library_preemption() {
    let mut native = NativeSymbols::default();
    native.dynamic.insert(b"x");
    native.dynamic_commons.insert(b"x");
    for visibility in [0, 1, 2, 3] {
        let claimed = [claim(0, LDPK_WEAKDEF, visibility), claim(1, LDPK_COMMON, 0)];
        let result = build_resolutions(&claimed, &native, options()).unwrap();
        assert_eq!(
            result.values[1].1,
            [match visibility {
                0 => LDPR_RESOLVED_DYN,
                // Protected keeps the COMMON local while remaining exportable.
                3 => LDPR_PREVAILING_DEF_IRONLY_EXP,
                _ => LDPR_PREVAILING_DEF_IRONLY,
            }]
        );
        if visibility != 0 {
            assert_eq!(result.values[0].1, [LDPR_PREEMPTED_IR]);
        }
    }
}

#[test]
fn native_hidden_reference_keeps_common_defined_for_regular_code() {
    let mut native = NativeSymbols::default();
    native.references.insert(b"x");
    native.local_references.insert(b"x");
    native.dynamic.insert(b"x");
    native.dynamic_commons.insert(b"x");
    let result = build_resolutions(&[claim(0, LDPK_COMMON, 0)], &native, options()).unwrap();
    assert_eq!(result.values[0].1, [LDPR_PREVAILING_DEF]);
}

#[test]
fn native_member_discovered_after_codegen_does_not_preempt_ir_common_early() {
    for late in [false, true] {
        let mut native = NativeSymbols::default();
        if late {
            native.after_plugin.insert(1);
        }
        native.record(LazySym::StrongDef(b"x"), "lib.a(member.o)", Place::at(1), true);
        let result = build_resolutions(&[claim(0, LDPK_COMMON, 0)], &native, options()).unwrap();
        assert_eq!(result.values[0].1, [if late { LDPR_PREVAILING_DEF_IRONLY } else { LDPR_PREEMPTED_REG }]);
    }
}
