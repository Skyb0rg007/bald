use bald_demangle::{gnu, llvm};
#[test]
fn frontend_dispatch_preserves_languages_and_prefixes() {
    for (name, expected) in [
        ("_RNvCs1234_7mycrate3foo", "mycrate::foo"),
        ("__ZN3foo3barEv", "foo::bar()"),
        ("._Z3foov", ".foo()"),
        ("__Z3foov", "foo()"),
        (
            "___Z3foov_block_invoke",
            "invocation function for block in foo()",
        ),
        (
            "____Z3foov_block_invoke_12.cold",
            "invocation function for block in foo()",
        ),
        (
            "__alloc_token_12__Znwm",
            "operator new(unsigned long) (.alloc_token)",
        ),
        (
            "__alloc_token__Znwm",
            "operator new(unsigned long) (.alloc_token)",
        ),
        ("_Dmain", "D main"),
        ("_D3foo3bari", "foo.bar"),
        ("_D3foo6__vtblZ", "vtable for foo"),
        ("?bar@foo@@YAXXZ", "void __cdecl foo::bar(void)"),
    ] {
        assert_eq!(llvm(name.as_bytes()).as_deref(), Some(expected), "{name}");
    }
    for name in [
        "f",
        "St",
        "____Z3foov",
        "___Z3foov_block_invoke_",
        "__alloc_token_x__Znwm",
        "_D3foo3barv",
    ] {
        assert_eq!(llvm(name.as_bytes()), None, "{name}");
    }
    for (name, expected) in [
        ("_ZN7mycrate3foo17h0123456789abcdefE", "mycrate::foo"),
        ("_RNvCs1234_7mycrate3bar", "mycrate::bar"),
        ("._Z3foov", ".foo()"),
        ("$_Z3barv", "$bar()"),
        ("..$._Z3foov", "..$.foo()"),
    ] {
        assert_eq!(gnu(name.as_bytes()).as_deref(), Some(expected), "{name}");
    }
    assert_eq!(
        llvm(b"_ZN7mycrate3foo17h0123456789abcdefE").as_deref(),
        Some("mycrate::foo::h0123456789abcdef")
    );
}
