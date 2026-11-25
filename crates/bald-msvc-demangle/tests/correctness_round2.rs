use bald_msvc_demangle::{Demangler, demangle};

#[test]
fn llvm_23_missing_grammar_and_rendering_contracts() {
    // Expectations come from linking the decorated symbols with pinned
    // lld-link 23 and reading /lldmap.
    let mut state = Demangler::new();
    for line in include_str!("data/correctness-round2.tsv").lines() {
        let (mangled, expected) = line.split_once('\t').unwrap();
        assert_eq!(demangle(mangled.as_bytes()).unwrap(), expected.as_bytes(), "{mangled}");
        let mut output = b"prefix".to_vec();
        assert!(state.demangle(mangled.as_bytes(), &mut output), "{mangled}");
        assert_eq!(&output[6..], expected.as_bytes(), "{mangled}");
    }
}

#[test]
fn full_unsigned_magnitudes_and_malformed_function_types() {
    // LLVM keeps a separate sign and u64 magnitude.
    for name in ["??0?$T@$0IAAAAAAAAAAAAAAA@@@QAE@XZ", "??0?$T@$0?IAAAAAAAAAAAAAAB@@@QAE@XZ"] {
        assert!(demangle(name.as_bytes()).is_some(), "{name}");
    }
    assert!(demangle(b"??$foo@$$A8@BAHXZ@@YAXXZ").is_none()); // missing second @
}
