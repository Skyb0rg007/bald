//! A34-GCCLTORES-01: GNU ld only lets the plugin see an IR archive member it
//! claims while checking a COMMON upgrade; a loaded IR definition prevails
//! over the probed member's definitions.
use bald_input_types::LazySym;
use bald_lto_abi::{
    LDPK_COMMON, LDPK_DEF, LDPK_WEAKDEF, LDPR_PREEMPTED_IR, LDPR_PREVAILING_DEF, LDPR_PREVAILING_DEF_IRONLY, PluginSym,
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

fn symbol(name: &str, kind: u8) -> PluginSym {
    PluginSym { name: name.as_bytes().to_vec(), kind, visibility: 0, size: 8, has_comdat: false }
}

/// `m.o` (weak `s1`), native `n1.o` (COMMON `s0`), then the probed archive
/// member `ai.o` (COMMON `s0`, strong `s1`).
fn claimed() -> [ClaimedFile<'static>; 2] {
    [
        ClaimedFile {
            handle: 0,
            probed: false,
            plugin: 0,
            name: "m.o",
            position: Place::at(0),
            symbols: vec![symbol("s1", LDPK_WEAKDEF)],
            excluded: false,
        },
        ClaimedFile {
            handle: 1,
            probed: true,
            plugin: 0,
            name: "libA.a(ai.o)",
            position: Place::at(2),
            symbols: vec![symbol("s0", LDPK_COMMON), symbol("s1", LDPK_DEF)],
            excluded: false,
        },
    ]
}

#[test]
fn a_probed_members_strong_definition_does_not_displace_a_loaded_weak_ir_one() {
    let mut native = NativeSymbols::default();
    native.record(LazySym::Common(b"s0"), "n1.o", Place::at(1), true);
    let result = build_resolutions(&claimed(), &native, options()).unwrap();
    // GNU ld 2.44: PREVAILING_DEF_IRONLY s1 (m.o); RESOLVED_EXEC s0, PREEMPTED_IR s1 (ai.o).
    assert_eq!(result.values[0].1, [LDPR_PREVAILING_DEF_IRONLY]);
    assert_eq!(result.values[1].1[1], LDPR_PREEMPTED_IR);
    // A later native weak definition (an extracted `an.o`) still loses to m.o's earlier one.
    native.record(LazySym::Def(b"s1"), "libA.a(an.o)", Place::at(3), true);
    let result = build_resolutions(&claimed(), &native, options()).unwrap();
    assert!(matches!(result.values[0].1[0], LDPR_PREVAILING_DEF | LDPR_PREVAILING_DEF_IRONLY), "{:?}", result.values);
    assert_eq!(result.values[1].1[1], LDPR_PREEMPTED_IR);
}

#[test]
fn hidden_common_inspection_does_not_hide_the_loaded_symbol() {
    let mut files = claimed();
    files[0].symbols = vec![symbol("s0", LDPK_COMMON)];
    files[1].symbols[0].visibility = 2;
    let mut native = NativeSymbols::default();
    native.dynamic_commons.insert(b"s0");
    let result = build_resolutions(&files, &native, options()).unwrap();
    assert!(!result.visibility.contains_key(b"s0".as_slice()));
    assert_eq!(result.values[0].1[0], bald_lto_abi::LDPR_RESOLVED_DYN);
    assert_eq!(result.values[1].1[0], bald_lto_abi::LDPR_RESOLVED_DYN);
}

#[test]
fn llvm_inspection_does_not_supply_optional_definitions_but_ordinary_demand_does() {
    let mut files = claimed();
    files[1].symbols.push(symbol("optional", LDPK_DEF));
    let mut native = NativeSymbols::default();
    native.record(LazySym::Common(b"s0"), "native.o", Place::at(1), true);
    assert!(!native.ordinary_claim(files[1].handle, true, false));
    let result = build_resolutions(&files, &native, options()).unwrap();
    assert_eq!(result.values[1].1[2], bald_lto_abi::LDPR_PREEMPTED_REG);
    assert!(!result.plugin_definitions.iter().any(|name| name == b"optional"));
    files[1].probed = false;
    let result = build_resolutions(&files, &native, options()).unwrap();
    assert_eq!(result.values[1].1[2], LDPR_PREVAILING_DEF_IRONLY);
    assert!(result.plugin_definitions.iter().any(|name| name == b"optional"));
}

#[test]
fn gcc_inspection_leaves_optional_definitions_unresolved_for_codegen() {
    let mut files = claimed();
    files[1].symbols.push(symbol("optional", LDPK_DEF));
    files[0].symbols.push(symbol("optional", bald_lto_abi::LDPK_WEAKUNDEF));
    let mut native = NativeSymbols::default();
    native.record(LazySym::Common(b"s0"), "native.o", Place::at(1), true);
    native.record(LazySym::WeakUndef(b"optional"), "native.o", Place::at(1), true);
    assert!(!native.ordinary_claim(files[1].handle, true, true));
    let result = build_resolutions(&files, &native, options()).unwrap();
    assert_eq!(result.values[0].1[1], bald_lto_abi::LDPR_UNDEF);
    assert_eq!(result.values[1].1[2], bald_lto_abi::LDPR_UNDEF);
    assert!(!result.plugin_definitions.iter().any(|name| name == b"optional"));
    assert!(native.nonprevailing_probes.is_none());
    native.record(LazySym::Def(b"optional"), "weak.o", Place::at(3), true);
    let result = build_resolutions(&files, &native, options()).unwrap();
    assert_eq!(result.values[1].1[2], bald_lto_abi::LDPR_RESOLVED_EXEC);
}

#[test]
fn llvm_inspection_does_not_finalize_an_ordinary_weak_reference() {
    let mut files = claimed();
    files[0].symbols.push(symbol("optional", bald_lto_abi::LDPK_WEAKUNDEF));
    files[1].symbols.push(symbol("optional", LDPK_DEF));
    let mut native = NativeSymbols::default();
    native.record(LazySym::Common(b"s0"), "native.o", Place::at(1), true);
    native.ordinary_claim(files[1].handle, true, false);
    let result = build_resolutions(&files, &native, options()).unwrap();
    assert_eq!(result.values[0].1[1], bald_lto_abi::LDPR_UNDEF);
    assert_eq!(result.values[1].1[2], bald_lto_abi::LDPR_PREEMPTED_REG);
    assert!(!result.plugin_definitions.iter().any(|name| name == b"optional"));
}

#[test]
fn gcc_inspected_weak_definition_is_preempted_by_a_retained_shared_provider() {
    let mut files = claimed();
    files[0].symbols.push(symbol("optional", bald_lto_abi::LDPK_UNDEF));
    files[1].symbols.push(symbol("optional", LDPK_WEAKDEF));
    let mut native = NativeSymbols::default();
    native.record(LazySym::Common(b"s0"), "native.o", Place::at(1), true);
    native.dynamic.insert(b"optional");
    native.ordinary_claim(files[1].handle, true, true);
    let result = build_resolutions(&files, &native, options()).unwrap();
    assert_eq!(result.values[0].1[1], bald_lto_abi::LDPR_RESOLVED_DYN);
    assert_eq!(result.values[1].1[2], bald_lto_abi::LDPR_PREEMPTED_REG);
    assert!(!result.plugin_definitions.iter().any(|name| name == b"optional"));
}

#[test]
fn gnu_probe_references_and_definitions_do_not_change_ordinary_strong_demand() {
    let mut files = claimed();
    files[0].symbols = vec![symbol("optional", bald_lto_abi::LDPK_UNDEF)];
    files[1].symbols = vec![symbol("optional", LDPK_DEF), symbol("probe_only", bald_lto_abi::LDPK_UNDEF)];
    let (references, undefined, facts) = strong_references(&files, false);
    assert_eq!(references, [b"optional".as_slice()]);
    assert_eq!(undefined, references, "a probe definition cannot settle ordinary demand");
    assert!(facts.is_none());
    let (references, undefined, facts) = strong_references(&files, true);
    assert_eq!(references, [b"optional".as_slice(), b"probe_only"]);
    assert_eq!(undefined, [b"probe_only".as_slice()]);
    assert!(facts.is_some(), "LLD's ordinary original-IR accounting is unchanged");
}
