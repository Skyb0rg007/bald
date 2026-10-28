use bald_args_diagnostics::{Diagnostics, symbol_name};
use std::borrow::Cow;

#[test]
fn diagnostics_preserve_vtables_empty_packs_and_literal_fallbacks() {
    for lld in [false, true] {
        for (name, expected) in [
            ("_ZTVN4llvm4PassE", "vtable for llvm::Pass"),
            ("_ZTTN4llvm4PassE", "VTT for llvm::Pass"),
            (
                "_ZN4llvm15AnalysisManagerINS_6ModuleEJEE3fooEv",
                "llvm::AnalysisManager<llvm::Module>::foo()",
            ),
        ] {
            assert_eq!(symbol_name(name.as_bytes(), true, lld), expected);
            assert_eq!(symbol_name(name.as_bytes(), false, lld), name);
        }
        for literal in [b"ordinary".as_slice(), b"_Znot_a_mangling"] {
            assert!(matches!(symbol_name(literal, true, lld), Cow::Borrowed(_)));
        }
        assert_eq!(symbol_name(b"_Z\xff", true, lld), "_Z\u{fffd}");
    }
}

#[test]
fn changing_demangle_state_preserves_the_frontends_rust_policy() {
    let name = b"_ZN7mycrate3foo17h0123456789abcdefE";
    let diagnostics = Diagnostics::default();
    assert_eq!(diagnostics.symbol(name), "mycrate::foo");
    diagnostics.set_lld(true);
    diagnostics.set_demangle(false);
    assert_eq!(diagnostics.symbol(name), String::from_utf8_lossy(name));
    diagnostics.set_demangle(true);
    assert_eq!(diagnostics.symbol(name), "mycrate::foo::h0123456789abcdef");
    diagnostics.set_lld(false);
    assert_eq!(diagnostics.symbol(name), "mycrate::foo");
}
