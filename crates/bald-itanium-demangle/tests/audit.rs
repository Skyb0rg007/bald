use bald_itanium_demangle::{demangle, demangle_llvm};
#[test]
fn llvm_parser_and_printer_follow_their_own_policies() {
    for (name, expected) in [
        (
            "_Z1fIiEvDTqufp_fp_fp_E",
            "void f<int>(decltype(fp ? fp : fp))",
        ),
        ("_Z1fIiEvDTszfp_E", "void f<int>(decltype(sizeof (fp)))"),
        ("_Z1fIiEvDTcvlfp_E", "void f<int>(decltype((long)(fp)))"),
        (
            "_Z1fIiEvDTcldtfp_3fooLi1ELi2EEE",
            "void f<int>(decltype(fp.foo(1, 2)))",
        ),
        (
            "_Z1fIiEvDTgsnwcvPvLi0E_1TEE",
            "void f<int>(decltype(::new((void*)(0)) T))",
        ),
        (
            "_Z1fIiEvDTaantL_Z1aEL_Z1bEE",
            "void f<int>(decltype(!a && b))",
        ),
        ("_Z1fILe00008000000000000000EEvv", "void f<0x8p-16385L>()"),
        ("_Z1fILebfff0000000000000000EEvv", "void f<-nanL>()"),
        ("_Z3foov.HOT.foo", "foo() (.HOT.foo)"),
        ("_Z3foov.", "foo() (.)"),
        ("_Z1fIcTk1DIlEiEvT_T0_", "void f<char, int>(char, int)"),
        ("_Z6myfuncRDB8_S0_", "myfunc(_BitInt(8)&, _BitInt(8)&)"),
        ("_ZN1DCI21CIiEET_", "D::D(int)"),
        (
            "_Z6foldl1IJLi1ELi2ELi3EEEv1AIXfLplLi1ET_EE",
            "void foldl1<1, 2, 3>(A<(1 + ... + (1, 2, 3))>)",
        ),
        ("_Z1fIXfLpm1x1yEEvv", "void f<(x ->* ... ->* (y...))>()"),
        (
            "_ZZ11inline_funcvENKUlTyTyT_T0_E_clIiiEEDaS_S0_",
            "auto inline_func()::'lambda'<typename $T, typename $T0>($T, $T0)::operator()<int, int>($T, $T0) const",
        ),
        (
            "_ZNK1xMUlTyTtTyTnT_TpTnPA3_TL0__ETpTyvE_clIi1XJfEEEDav",
            "auto x::'lambda'<typename $T, template<typename $T0, $T $N, $T0 (*...$N0) [3]> typename $TT, typename ...$T1>()::operator()<int, X, float>() const",
        ),
        (
            "_Z1fILd0000000000000001EEvv",
            "void f<0x0.0000000000001p-1022>()",
        ),
        ("_Z1fILf00000001EEvv", "void f<0x1p-149f>()"),
        ("_Z1fILd8000000000000000EEvv", "void f<-0x0p+0>()"),
        ("_Z1fILf7f800000EEvv", "void f<inff>()"),
        ("_Z1fILf7fc00000EEvv", "void f<nanf>()"),
        (
            "_Z1fILe00000000000000000001EEvv",
            "void f<0x0.000000000000001p-16385L>()",
        ),
        ("_ZN1DCI21BEi", "D::D(int)"),
        (
            "_Z1fIiEvT_PDTplfp_fp_E",
            "void f<int>(int, decltype(fp + fp)*)",
        ),
        (
            "_Z2dvI1QEDTclclsr3stdE7declvalIT_EELi1EEES1_",
            "decltype(std::declval<Q>()(1)) dv<Q>(Q)",
        ),
        (
            "_Z3cstIdEDTplsclfp_cvifp_ET_",
            "decltype(static_cast<long>(fp) + (int)(fp)) cst<double>(double)",
        ),
        ("_Z1fIXtl1AdxLi0ELi1EEEEvv", "void f<A{[0] = 1}>()"),
        (
            "_ZZ5outerIiEvT_ENKUlS0_T0_E_clIidEEDaS0_S1_",
            "auto void outer<int>(int)::'lambda'(int, auto)::operator()<int, double>(int, auto) const",
        ),
        (
            "_ZZ1fvENKUlTyT_E_clIiEEDaS_",
            "auto f()::'lambda'<typename $T>($T)::operator()<int>($T) const",
        ),
        (
            "_ZZN1S1mIiEEvT_iEd_NKUlS1_E_clIiEEDaS1_",
            "auto void S::m<int>(int, int)::'lambda'(int)::operator()<int>(int) const",
        ),
        ("_Z1fILDn0EEvv", "void f<nullptr>()"),
        ("_Z1fILDnEEvv", "void f<nullptr>()"),
        ("_Z1fILd4000000000000000EEvv", "void f<0x1p+1>()"),
        ("_Z1fILf40400000EEvv", "void f<0x1.8p+1f>()"),
        ("_Z2ldILe3fffc000000000000000EEvv", "void ld<0xcp-3L>()"),
        ("_Z1fCd", "f(double complex)"),
        ("_Z1fGd", "f(double imaginary)"),
        ("_Z2rqIlQgtstT_Li1EEvS0_", "void rq<long>(T)"),
        ("_Z1fIiEvT_QsrT_1x", "void f<int>(int) requires T::x"),
        ("_Z3conITkNS_5SmallEiEvT_", "void con<int>(int)"),
        ("_Z1gDB12_DU3_", "g(_BitInt(12), unsigned _BitInt(3))"),
        ("_Z3foov.isra.0.cold", "foo() (.isra.0.cold)"),
    ] {
        assert_eq!(
            demangle_llvm(name.as_bytes()).as_deref(),
            Some(expected),
            "{name}"
        );
    }
    for name in [
        "_ZNK4llvm8ArrayRefImEcvSt6vectorImSaImEEEv",
        "_ZZ3usevENK3$_1clIJiiiEEEDaDpT_",
        "_Z2ldILe3fffc0000000000000EEvv",
        "_Z1fILDn1EEvv",
    ] {
        assert!(demangle_llvm(name.as_bytes()).is_none(), "{name}");
    }
    assert_eq!(demangle(b"_ZN1DCI21BEi").as_deref(), Some("D::B(int)"));
    assert_eq!(
        demangle(b"_Z3foov.isra.0.cold").as_deref(),
        Some("foo() [clone .isra.0] [clone .cold]")
    );
    for name in ["_Z3conITkNS_5SmallEiEvT_", "_Z1gDB12_DU3_"] {
        assert!(demangle(name.as_bytes()).is_none());
    }
}

#[test]
fn empty_function_parameters_preserve_nested_qualifiers_and_constraints() {
    for (name, expected) in [
        ("_Z1fFvvE", "f(void ())"),
        ("_Z1fPFvvRE", "f(void (*)() &)"),
        ("_Z1fPFvvOE", "f(void (*)() &&)"),
    ] {
        assert_eq!(demangle(name.as_bytes()).as_deref(), Some(expected));
        assert_eq!(demangle_llvm(name.as_bytes()).as_deref(), Some(expected));
    }
    assert_eq!(
        demangle_llvm(b"_Z1fIiEvvQsrT_1x").as_deref(),
        Some("void f<int>() requires T::x")
    );
    assert!(demangle(b"_Z1fvR").is_none());
    assert!(demangle_llvm(b"_Z1fvR").is_none());
}
