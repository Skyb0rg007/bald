use bald_native_dispatch::is_wasm_invocation;
use std::ffi::OsStr;

#[test]
fn flavor_flags_respect_the_positional_boundary() {
    for arguments in [
        vec!["--wasm"],
        vec!["-mwasm32"],
        vec!["-mwasm64"],
        vec!["-m", "wasm32"],
        vec!["-m", "wasm64"],
        vec!["-flavor", "wasm"],
        vec!["input.o", "-m", "wasm32", "--"],
    ] {
        assert!(is_wasm_invocation(&arguments, None), "{arguments:?}");
    }
    for arguments in [
        vec![],
        vec!["input.o"],
        vec!["-m", "elf_x86_64"],
        vec!["--", "--wasm"],
        vec!["-m", "--", "wasm32"],
        vec!["-flavor", "--", "wasm"],
        vec!["-m", "wasm"],
        vec!["-flavor", "wasm32"],
    ] {
        assert!(!is_wasm_invocation(&arguments, None), "{arguments:?}");
    }
}

#[test]
fn program_flavor_is_independent_of_positional_arguments() {
    for program in ["/tools/wasm-ld", "bald-wasm", "wasm-ld.exe"] {
        assert!(is_wasm_invocation(
            &["--", "native.o"],
            Some(OsStr::new(program))
        ));
    }
    assert!(!is_wasm_invocation(&[], Some(OsStr::new("ld.lld"))));
}
