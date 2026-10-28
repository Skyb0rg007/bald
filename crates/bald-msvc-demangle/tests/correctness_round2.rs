use bald_msvc_demangle::{Demangler, demangle};

#[test]
fn llvm_23_missing_grammar_and_rendering_contracts() {
    // Generated independently by linking the exact decorated symbols with pinned
    // lld-link23 and reading /lldmap; includes all F772/F773 witness families.
    let mut state = Demangler::new();
    for line in include_str!("data/correctness-round2.tsv").lines() {
        let (mangled, expected) = line.split_once('\t').unwrap();
        assert_eq!(
            demangle(mangled.as_bytes()).unwrap(),
            expected.as_bytes(),
            "{mangled}"
        );
        let mut output = b"prefix".to_vec();
        assert!(state.demangle(mangled.as_bytes(), &mut output), "{mangled}");
        assert_eq!(&output[6..], expected.as_bytes(), "{mangled}");
    }
}

#[test]
fn signed_number_limits_and_malformed_function_types_are_rejected() {
    for name in [
        "??0?$T@$0IAAAAAAAAAAAAAAA@@@QAE@XZ",  // positive 2^63
        "??0?$T@$0?IAAAAAAAAAAAAAAB@@@QAE@XZ", // below i64::MIN
        "??$foo@$$A8@BAHXZ@@YAXXZ",            // missing second @
    ] {
        assert!(demangle(name.as_bytes()).is_none(), "{name}");
    }
}
