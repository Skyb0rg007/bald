//! Audit 34 regressions. Expected spellings are what the pinned lld-link
//! 23.1.1 prints in a `/lldmap` (the oracle of
//! scripts/msvc-demangle-corpus.py); `None` means lld-link leaves the name
//! mangled.
use bald_msvc_demangle::demangle;

fn check(cases: &[(&str, Option<&str>)]) {
    for &(name, expected) in cases {
        let got = demangle(name.as_bytes()).map(|v| String::from_utf8(v).unwrap());
        assert_eq!(got.as_deref(), expected, "{name}");
    }
}

/// Severity: wrong-output (lld-link maps and diagnostics).
/// Reference: LLVM 23 spells the compiler-generated iterators
/// `??__C`/`??__D` with an upper-case `EH`, and `??__H`/`??__I` as
/// `vector vbase copy constructor iterator` /
/// `managed vector vbase copy constructor iterator`.
/// Repro: bald printed undname's `eh vector copy ctor iterator`,
/// `vector vbase copy ctor iterator` and (for `__I`) the wrong entry
/// `managed vector copy ctor iterator`.
/// Offending table: crates/bald-msvc-syntax/src/tables/operators.tsv.
#[test]
fn intrinsic_function_spellings_follow_llvm() {
    check(&[
        ("??__COps@@QEAAXH@Z", Some("public: void __cdecl Ops::`EH vector copy ctor iterator'(int)")),
        ("??__DOps@@QEAAXH@Z", Some("public: void __cdecl Ops::`EH vector vbase copy ctor iterator'(int)")),
        ("??__HOps@@QEAAXH@Z", Some("public: void __cdecl Ops::`vector vbase copy constructor iterator'(int)")),
        ("??__IOps@@QEAAXH@Z", Some("public: void __cdecl Ops::`managed vector vbase copy constructor iterator'(int)")),
    ]);
}

/// Severity: wrong-output.
/// Reference: LLVM 23 maps `??_9` and `??_A` to no intrinsic (the name is
/// rejected), and gives the codes it has no spelling for (`??_Q`, `??_R`
/// outside RTTI, `??_W`, `??_X`, `??_Y`, `??_Z`, `??__0`..`??__9`,
/// `??__N`..`??__Z` but `__J`/`__K`/`__L`/`__M`) an empty name:
/// `public: void __cdecl Ops::(int)`.
/// Repro: bald prints `` `vcall' `` / `` `typeof' ``, spells `??_X` as
/// `` `placement delete closure' ``, and rejects the others.
/// Offending function: `operator` (crates/bald-msvc-syntax/src/lib.rs) and
/// its caller in crates/bald-msvc-reader/src/lib.rs.
#[test]
fn intrinsic_function_codes_follow_llvm() {
    let empty = Some("public: void __cdecl Ops::(int)");
    check(&[
        ("??_9Ops@@QEAAXH@Z", None),
        ("??_AOps@@QEAAXH@Z", None),
        ("??_QOps@@QEAAXH@Z", empty),
        ("??_ROps@@QEAAXH@Z", empty),
        ("??_WOps@@QEAAXH@Z", empty),
        ("??_XOps@@QEAAXH@Z", empty),
        ("??_YOps@@QEAAXH@Z", empty),
        ("??_ZOps@@QEAAXH@Z", empty),
        ("??__0Ops@@QEAAXH@Z", empty),
        ("??__9Ops@@QEAAXH@Z", empty),
        ("??__NOps@@QEAAXH@Z", empty),
        ("??__ZOps@@QEAAXH@Z", empty),
    ]);
}

/// Severity: wrong-output.
/// Reference: LLVM reads an encoded number as an unsigned 64-bit magnitude
/// (wrapping past 16 hex digits) with a separate sign, so `$0?@` is `-0`,
/// `$0PPPPPPPPPPPPPPPP@` is `18446744073709551615` and
/// `$0?IAAAAAAAAAAAAAAB@` is `-9223372036854775809`.
/// Repro: bald stores an `i64`, printing `0` for `-0` and rejecting
/// magnitudes above `i64::MAX` (+1 for negatives).
/// Offending function: `encoded_number` (crates/bald-msvc-syntax/src/lib.rs)
/// and `Reader::number` (crates/bald-msvc-reader/src/lib.rs).
#[test]
fn template_integers_keep_sign_and_u64_magnitude() {
    check(&[
        ("??$f@$0?@@@YAXXZ", Some("void __cdecl f<-0>(void)")),
        ("??$f@$0?A@@@YAXXZ", Some("void __cdecl f<-0>(void)")),
        ("??$f@$0PPPPPPPPPPPPPPPP@@@YAXXZ", Some("void __cdecl f<18446744073709551615>(void)")),
        ("??$f@$0?PPPPPPPPPPPPPPPP@@@YAXXZ", Some("void __cdecl f<-18446744073709551615>(void)")),
        ("??$f@$0IAAAAAAAAAAAAAAB@@@YAXXZ", Some("void __cdecl f<9223372036854775809>(void)")),
        ("??$f@$0?IAAAAAAAAAAAAAAB@@@YAXXZ", Some("void __cdecl f<-9223372036854775809>(void)")),
        ("??$f@$0BAAAAAAAAAAAAAAAA@@@YAXXZ", Some("void __cdecl f<0>(void)")),
    ]);
}

/// Severity: wrong-output.
/// Reference: LLVM rejects a conversion operator (`??B`, `??$?B...`) whose
/// symbol is a variable rather than a function.
/// Repro: bald prints `int Ops::{conversion}`.
/// Offending function: variable-symbol handling in crates/bald-msvc-reader/src/lib.rs.
#[test]
fn conversion_operator_variables_are_rejected() {
    check(&[("??BOps@@3HA", None), ("??$?BJ@?$Conv@H@@3HA", None)]);
}

/// Severity: wrong-output.
/// Reference: LLVM rejects `__restrict` / `__ptr64` modifiers before a
/// function-pointer's `6` (`PI6AXXZ`, `PE6AXXZ`) and a member-function
/// pointer variable without its `Q`/`R`/`S`/`T` class storage
/// (`?x@@3P8S@@EAAXXZA`).
/// Repro: bald demangles all of them.
/// Offending function: pointer parsing in crates/bald-msvc-reader/src/lib.rs.
#[test]
fn malformed_function_pointers_are_rejected() {
    check(&[("?f@@YAXPI6AXXZ@Z", None), ("?f@@YAXPE6AXXZ@Z", None), ("?x@@3P8S@@EAAXXZA", None)]);
}

/// Severity: wrong-output.
/// Reference: LLVM only separates a variable's name from a type that ends
/// in an alphanumeric character or `>`: `class ab$x`, `class <lambda_0>.x`.
/// Repro: bald prints `class ab$ x`.
/// Offending function: variable printing in crates/bald-msvc-reader/src/lib.rs.
#[test]
fn variable_name_space_follows_llvm() {
    check(&[("?x@@3Vab$@@A", Some("class ab$x")), ("?x@@3V<lambda_0>.@@A", Some("class <lambda_0>.x"))]);
}

/// Severity: wrong-output.
/// Reference: LLVM prints a function-pointer variable's storage class
/// qualifiers after the signature: `?x@@3P6AXXZB` is
/// `void (__cdecl *x)(void) const`.
/// Repro: bald drops them.
/// Offending function: variable printing in crates/bald-msvc-reader/src/lib.rs.
#[test]
fn function_pointer_variable_storage_qualifiers() {
    check(&[
        ("?x@@3P6AXXZB", Some("void (__cdecl *x)(void) const")),
        ("?x@@3P6AXXZC", Some("void (__cdecl *x)(void) volatile")),
    ]);
}
