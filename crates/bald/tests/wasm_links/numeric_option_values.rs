//! wasm-ld's numeric option values in complete links: bald accepts the
//! radix prefixes and signs the reference wasm-ld accepts, and no others.

use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::have;
use bald_test_support_lld::Flavor;

#[test]
fn numeric_option_values_are_accepted_as_wasm_ld_accepts_them() {
    if !have(&["clang"]) {
        return;
    }
    let t = AsmLinks::new();
    let object = t.compile("clang", "w.c", &["--target=wasm32-unknown-unknown"], "void entry(void) {}\n");
    let [reference, bald] = t.lld_pair(Flavor::WasmLd);
    for (flags, valid) in [
        (&["-z", "stack-size=0O20"][..], false),
        (&["-z", "stack-size=0b10000000000000000"], true),
        (&["--error-limit=-5"], true),
        (&["--error-limit=+5"], false),
        (&["--threads=0x2"], false),
        (&["--threads=0x2", "--thinlto-jobs=1"], true),
    ] {
        let args = [&["--no-entry"][..], flags, &[&object, "-o", "out.wasm"]].concat();
        let accepted = [&bald, &reference].map(|linker| t.run(linker, &args).status.success());
        assert_eq!(accepted, [valid; 2], "{flags:?}");
    }
}
