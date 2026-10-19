//! Every name of the corpus demangles exactly as libiberty (GNU ld's
//! demangler, through libstdc++'s `__cxa_demangle`) spells it: all of
//! libstdc++'s names and a sample of LLVM's, Clang's, Boost's and Qt's.
//! Lines whose two columns match are names libiberty rejects.
//! `scripts/itanium-demangle-corpus.py` regenerates or rechecks it.

use std::io::Read;

fn corpus() -> String {
    let compressed: &[u8] = include_bytes!("data/libiberty.tsv.zst");
    let mut decoder = ruzstd::decoding::StreamingDecoder::new(compressed).unwrap();
    let mut text = String::new();
    decoder.read_to_string(&mut text).unwrap();
    text
}

fn demangle(name: &str) -> String {
    bald_itanium_demangle::demangle(name.as_bytes()).unwrap_or_else(|| name.to_owned())
}

#[test]
fn corpus_matches_libiberty() {
    let text = corpus();
    let mut lines = 0;
    let mut mismatches = Vec::new();
    for line in text.lines() {
        let (mangled, expected) = line.split_once('\t').unwrap();
        let ours = demangle(mangled);
        if ours != expected {
            mismatches.push(format!(
                "{mangled}\n  libiberty: {expected}\n  bald:      {ours}"
            ));
        }
        lines += 1;
    }
    assert!(lines > 14_000, "{lines} lines");
    assert!(
        mismatches.is_empty(),
        "{} of {lines} differ:\n{}",
        mismatches.len(),
        mismatches[..mismatches.len().min(20)].join("\n")
    );
}

/// The special names version scripts select by prefix (`vtable for ns::*`).
#[test]
fn special_names_use_libiberty_prefixes() {
    for (mangled, expected) in [
        ("_ZTVN2ns1AE", "vtable for ns::A"),
        ("_ZTTN2ns1AE", "VTT for ns::A"),
        ("_ZTIN2ns1AE", "typeinfo for ns::A"),
        ("_ZTSN2ns1AE", "typeinfo name for ns::A"),
        ("_ZTFN2ns1AE", "typeinfo fn for ns::A"),
        (
            "_ZTCN2ns1BE0_NS_1AE",
            "construction vtable for ns::A-in-ns::B",
        ),
        ("_ZThn8_N2ns1B1fEv", "non-virtual thunk to ns::B::f()"),
        ("_ZTv0_n24_N2ns1B1fEv", "virtual thunk to ns::B::f()"),
        (
            "_ZTch0_h16_N2ns1B5cloneEv",
            "covariant return thunk to ns::B::clone()",
        ),
        ("_ZGVZN2ns1fEvE1x", "guard variable for ns::f()::x"),
        ("_ZGRN2ns1xE0", "reference temporary #0 for ns::x"),
        ("_ZTHN2ns1tE", "TLS init function for ns::t"),
        ("_ZTWN2ns1tE", "TLS wrapper function for ns::t"),
        ("_ZGTtN2ns1fEv", "transaction clone for ns::f()"),
        ("_ZN2ns1fEv.cold", "ns::f() [clone .cold]"),
        ("_ZNKSs4sizeEv", "std::string::size() const"),
        (
            "_ZNSsC1Ev",
            "std::basic_string<char, std::char_traits<char>, std::allocator<char> >::basic_string()",
        ),
    ] {
        assert_eq!(demangle(mangled), expected, "{mangled}");
    }
}

/// An inheriting constructor is named after the base class it inherits
/// from, as libiberty names it. libiberty also skips over a base type that
/// fails to parse; such names are refused.
#[test]
fn inheriting_constructors_name_the_base() {
    for (mangled, expected) in [
        ("_ZN1BCI21AEi", "B::A(int)"),
        ("_ZN2ns7DerivedCI1NS_4BaseEEi", "ns::Derived::Base(int)"),
        ("_ZN1BCI2N2ns1AEEi", "B::A(int)"),
        ("_ZN1BCI1St6vectorIiSaIiEEEi", "B::vector(int)"),
        ("_ZN1BIiECI21AIiEEi", "B<int>::A(int)"),
        ("_Z1fN1ACI11BEi", "f(A::B, int)"),
    ] {
        assert_eq!(demangle(mangled), expected, "{mangled}");
    }
    for garbage in ["_ZN1ACI2NS1BrEi", "_ZN1ACI11xBEi", "_ZN1ACI141Ei"] {
        assert_eq!(demangle(garbage), garbage);
    }
}

/// A template parameter outside any template, even under `sizeof...`,
/// fails the name as in libiberty; in a generic lambda's parameters a
/// pack expansion stays unexpanded.
#[test]
fn template_parameters_need_a_template() {
    for garbage in [
        "_Z1fDTsZT_E",
        "_ZN1AIDTsZT_EE1fEv",
        "_ZN1AIiE1fEDTsZT_E",
        "_ZN5Outer5InnerIiDTsZT_EE1fIcEEvS1_IT_E",
    ] {
        assert_eq!(demangle(garbage), garbage);
    }
    for (mangled, expected) in [
        ("_Z1fIJiiEEvDTsZT_E", "void f<int, int>(decltype (2))"),
        ("_ZN1AIDTsZfp_EE1fEv", "A<decltype (0)>::f()"),
        (
            "_ZZ1fvENKUlDpT_E_clIJiEEEDaS0_",
            "auto f()::{lambda((auto:1)...)#1}::operator()<int>(int) const",
        ),
    ] {
        assert_eq!(demangle(mangled), expected, "{mangled}");
    }
}

/// C++20 manglings GCC 14 emits: module attachment, requires-clauses,
/// explicit object parameters and generic lambdas' template heads.
#[test]
fn cxx20_manglings_match_libiberty() {
    for (mangled, expected) in [
        ("_ZW1A1fv", "f@A()"),
        ("_ZN1BW1A1fEv", "B::f@A()"),
        ("_ZGIW1A", "initializer for module A"),
        ("_ZGIW3FooWP3BarW3Baz", "initializer for module Foo:Bar.Baz"),
        ("_ZWP1A1f", "f@:A"),
        ("_ZW1AW1B1fv", "f@A.B()"),
        ("_ZW1AWP1B1fv", "f@A:B()"),
        ("_ZN1BW1AF1fB3tagEv", "B::f@A[abi:tag][friend]()"),
        ("_ZNW1AdlEPv", "operator delete@A(void*)"),
        ("_ZNW1A1BD2Ev", "B@A::~B()"),
        ("_ZTVNW1A1B1CE", "vtable for B@A::C"),
        ("_ZW1A1fIiEvS0_", "void f@A<int>(f@A)"),
        ("_ZW1A1fS_", "_ZW1A1fS_"),
        (
            "_ZW3FOOW3BAZ3BarPS_W3BAR1APN3BobS1_1BE",
            "Bar@FOO.BAZ(A@FOO.BAR*, Bob::B@FOO.BAR*)",
        ),
        (
            "_ZNW3FOO3TPLIS_3OneE1NIS_3TwoEEvPS1_PT_",
            "void TPL@FOO<One@FOO>::N<Two@FOO>(One@FOO*, Two@FOO*)",
        ),
        (
            "_ZNStW3STD9allocatorIiE1MEPi",
            "std::allocator@STD<int>::M(int*)",
        ),
        ("_Z1fIiEvvQ1CIT_E", "void f<int>() requires C<int>"),
        ("_Z1fIiQ1CIT_EEvv", "void f<int>() requires C<int>"),
        (
            "_Z1fIiQ1CIT_EEvvQ1DIT_E",
            "void f<int>() requires D<int> requires C<int>",
        ),
        ("_ZN1A1fIiQ1CIT_EEEvv", "void A::f<int>() requires C<int>"),
        (
            "_Z1fIiQaa1CIT_E1DIT_EEvv",
            "void f<int>() requires (C<int>)&&(D<int>)",
        ),
        ("_ZN1AIiQ1CIT_EE1fEv", "_ZN1AIiQ1CIT_EE1fEv"),
        ("_ZNH1A1fEv", "A::f(this )"),
        (
            "_ZNH1S3barILi5EiEEvS_T0_",
            "void S::bar<5, int>(this S, int)",
        ),
        ("_ZNH1S3bazERKS_", "S::baz(this S const&)"),
        ("_ZTv0_n24_NH1A1fEv", "virtual thunk to A::f(this )"),
        (
            "_ZZ1gvENKUlTyT_E_clIiEEDaS_",
            "auto g()::{lambda<typename $T0>($T0)#1}::operator()<int>(int) const",
        ),
        (
            "_ZZ1gvENKUlTnivE_clILi1EEEDav",
            "auto g()::{lambda<int $N0>()#1}::operator()<1>() const",
        ),
        (
            "_ZZ1gvENKUlTtTyEvE_clI1XEEDav",
            "auto g()::{lambda<template<typename> class $TT0>()#1}::operator()<X>() const",
        ),
        (
            "_ZZ1gvENKUlTpTyDpT_E_clIJicEEEDaS0_",
            "auto g()::{lambda<typename... $T0>(($T0)...)#1}::operator()<int, char>(int, char) const",
        ),
        (
            "_ZZ1gvENKUlTyT_T0_E_clIicEEDaS_S0_",
            "auto g()::{lambda<typename $T0>($T0, auto:2)#1}::operator()<int, char>(int, char) const",
        ),
        (
            "_ZZ1gvENKUlTyTnT_vE_clIiLi1EEEDav",
            "auto g()::{lambda<typename $T0, $T0 $N1>()#1}::operator()<int, 1>() const",
        ),
        (
            "_ZNK5l_OvarMUlTpTyTyDpT_E_clIJiiiEEEDaS1_",
            "auto l_Ova::operator%=::{lambda<typename... $T0>(($T0)...)#1}::operator()<int, int, int>(int) const",
        ),
        (
            "_ZNK13l_tpl_tpl_tplMUlTtTtTyTnjEER6TPLTPLIT_EE_clI3TPLEEDaS3_",
            "auto l_tpl_tpl_tpl::{lambda<template<template<typename, unsigned int> class> class $TT0>(TPLTPL<$TT0>&)#1}::operator()<TPL>(TPLTPL<TPL>&) const",
        ),
    ] {
        assert_eq!(demangle(mangled), expected, "{mangled}");
    }
}

/// libiberty leaves the pack index at an expansion's last element, so
/// later uses of the pack name it, and prints a fold's packs whole.
#[test]
fn pack_index_follows_libiberty() {
    for (mangled, expected) in [
        (
            "_Z1fIJicEEvDpT_1AIT_E",
            "void f<int, char>(int, char, A<char>)",
        ),
        (
            "_Z1fIJicEEvDpT_Q1CIT_E",
            "void f<int, char>(int, char) requires C<char>",
        ),
        (
            "_Z10unary_leftIJLi1ELi2ELi3EEEv1AIXflplT_EE",
            "void unary_left<1, 2, 3>(A<(...+(1, 2, 3))>)",
        ),
        (
            "_Z12binary_rightIJLi1ELi2ELi3EEEv1AIXfRplT_Li42EEE",
            "void binary_right<1, 2, 3>(A<((1, 2, 3)+...+(42))>)",
        ),
    ] {
        assert_eq!(demangle(mangled), expected, "{mangled}");
    }
}

/// Designated initializers print in libiberty's `.x=(1)` form, chained
/// designators without `=`.
#[test]
fn designated_initializers_match_libiberty() {
    for (mangled, expected) in [
        ("_Z1f1AIXtl1Udi1iLi0EEEE", "f(A<U{.i=(0)}>)"),
        ("_Z1f1AIXtl1Xdi1adi1bdxLi3ELi1EEEE", "f(A<X{.a.b[3]=(1)}>)"),
        (
            "_Z1f1AIXtl1Xdi1adi1bdXLi3ELi4ELi1EEEE",
            "f(A<X{.a.b[3 ... 4]=(1)}>)",
        ),
        (
            "_Z1fIXtl1AdXLi0ELi2ELi1EEEEvv",
            "void f<A{[0 ... 2]=(1)}>()",
        ),
        ("_Z1fIXtl1Adi1xtl1BLi1EEEEEvv", "void f<A{.x=B{1}}>()"),
        (
            "_Z1fIiEvDTtl1Adi1xfp_EE",
            "void f<int>(decltype (A{.x={parm#1}}))",
        ),
    ] {
        assert_eq!(demangle(mangled), expected, "{mangled}");
    }
}

/// Vendor extended expressions (`u <source-name> <template-args>`) print
/// as a call, as libiberty prints them.
#[test]
fn vendor_expressions_match_libiberty() {
    for (mangled, expected) in [
        (
            "_Z1fIiEvDTu11__alignof__T_EE",
            "void f<int>(decltype (__alignof__(int)))",
        ),
        (
            "_Z1fIiEvDTu11__alignof__XtlT_EEEE",
            "void f<int>(decltype (__alignof__(int{})))",
        ),
        (
            "_Z1fIiEvDTu9__builtinEE",
            "void f<int>(decltype (__builtin()))",
        ),
        (
            "_Z1fIiEvDTu3fooiLi1EXfp_EEE",
            "void f<int>(decltype (foo(int, 1, {parm#1})))",
        ),
        ("_Z1fIiE1AIXu3fooT_EEEv", "A<foo(int)> f<int>()"),
    ] {
        assert_eq!(demangle(mangled), expected, "{mangled}");
    }
}

/// Mutations of real names never panic or hang, and pathologically deep or
/// self-referencing names fail on a small stack instead of overflowing it.
#[test]
fn mutated_and_deep_names_are_refused_safely() {
    let text = corpus();
    let names: Vec<&[u8]> = text
        .lines()
        .map(|line| line.split_once('\t').unwrap().0.as_bytes())
        .collect();
    let alphabet = b"_0123456789ABCDEFGIJKLMNOPRSTUVXZabcdefghijlmnopqrstuvwxyz";
    let mut random = bald_test_support_codecs::fixtures::xorshift(0x9E37_79B9_7F4A_7C15);
    let mut inputs = Vec::new();
    for _ in 0..100_000 {
        let mut name = names[random() as usize % names.len()].to_vec();
        for _ in 0..1 + random() % 3 {
            let at = 2 + random() as usize % (name.len() - 1);
            match random() % 4 {
                0 if at < name.len() => {
                    name.remove(at);
                }
                1 => name.insert(at, alphabet[random() as usize % alphabet.len()]),
                2 if at < name.len() => name[at] = alphabet[random() as usize % alphabet.len()],
                _ => name.truncate(at),
            }
        }
        inputs.push(name);
    }
    for depth in [100, 10_000, 100_000] {
        for (open, close) in [
            ("P", ""),
            ("N1aI", "EE"),
            ("PFv", "E"),
            ("J", "E"),
            ("Z", ""),
        ] {
            inputs.push(
                format!("_Z1fI{}i{}Evv", open.repeat(depth), close.repeat(depth)).into_bytes(),
            );
        }
        inputs.push(format!("_Z1fIX{}Li1EEEvv", "ng".repeat(depth)).into_bytes());
        inputs.push(format!("_Z1fZ1gvEUl{}TyvE_", "Tp".repeat(depth)).into_bytes());
        let (tt, e) = ("Tt".repeat(depth), "E".repeat(depth));
        inputs.push(format!("_Z1fZ1gvEUl{tt}Ty{e}vE_").into_bytes());
    }
    // Each substitution names the previous one twice: 2^60 characters.
    let mut doubling = String::from("_Z1fIN1aIiiEE");
    for i in 0..60 {
        let id = if i == 0 {
            String::new()
        } else {
            format!("{:X}", i - 1)
        };
        doubling += &format!("N1aIS{id}_S{id}_EE");
    }
    inputs.push((doubling + "Evv").into_bytes());
    std::thread::Builder::new()
        .stack_size(1 << 20)
        .spawn(move || {
            for input in &inputs {
                let _ = bald_itanium_demangle::demangle(input);
            }
        })
        .unwrap()
        .join()
        .unwrap();
}

/// A vector's `Dv <number> _` dimension is a number, printed by value; only
/// `Dv _` introduces an expression.
#[test]
fn vector_dimensions_are_numbers() {
    for (mangled, expected) in [
        ("_Z1fDv007_i", "f(int __vector(7))"),
        ("_Z1fDvn4_i", "f(int __vector(-4))"),
        ("_Z1fDv_Li4E_i", "f(int __vector(4))"),
        ("_Z1fDvLi16E_i", "_Z1fDvLi16E_i"),
    ] {
        assert_eq!(demangle(mangled), expected);
    }
}
