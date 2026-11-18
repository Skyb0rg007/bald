//! wasm-ld hands every `-mllvm` value to LLVM's option parser, even in a
//! link with no LTO input, so a value that is not an option (`-mllvm foo`)
//! fails as "Unknown command line argument". bald's ELF front end already
//! said so; its wasm one accepted the value.
use std::process::Command;

#[test]
fn a_non_option_mllvm_value_fails() {
    for args in [&["-mllvm", "foo"][..], &["-mllvm=foo"][..]] {
        let output = Command::new(bald_test_support_base::bald_executable())
            .args(["-flavor", "wasm", "--no-entry", "-o", "/dev/null"])
            .args(args)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{args:?}");
        assert!(stderr.contains("Unknown command line argument 'foo'"), "{args:?}: {stderr}");
    }
}
