//! Audit 34 regressions for the frontend demangling dispatch. GNU spellings
//! come from binutils 2.42's `bfd_demangle (NULL, name, DMGL_PARAMS |
//! DMGL_ANSI)` (what GNU ld's diagnostics, `--cref` and version scripts use);
//! LLVM spellings come from the pinned LLD 23 (`llvm::demangle`).
use bald_demangle::{gnu, llvm};

/// Severity: wrong-output (diagnostics, `--cref`, `extern "C++"` matching).
/// Reference: `bfd_demangle` cuts the name at its first `@`, demangles the
/// rest and appends the `@VERSION` / `@@VERSION` suffix again, so GNU ld's
/// cross reference table lists `foo(int)@@V1`.
/// Repro: `bald -o a m.o libl.so --cref` where libl.so versions `foo(int)`
/// prints `_Z3fooi@@V1` and `_Z3fooi@V1` raw.
/// Offending function: `bald_demangle::gnu` (crates/bald-demangle/src/lib.rs).
#[test]
fn gnu_demangles_before_a_symbol_version_suffix() {
    for (name, expected) in [
        ("_Z3fooi@@V1", "foo(int)@@V1"),
        ("_Z3fooi@V1", "foo(int)@V1"),
        ("._Z3fooi@V1", ".foo(int)@V1"),
        ("_RNvCs1234_7mycrate3foo@V1", "mycrate::foo@V1"),
    ] {
        assert_eq!(gnu(name.as_bytes()).as_deref(), Some(expected), "{name}");
    }
}

/// Severity: wrong-output.
/// Reference: libiberty's rust_demangle stops a v0 (`_R`) symbol at its first
/// `.`, so LLVM's `.llvm.<n>`, `.cold` and similar suffixes vanish from
/// GNU ld's spelling (`rustc_parse::unwrap_or_emit_fatal::<...>`).
/// Repro: `_RNvCs1234_7mycrate3foo.cold` is spelled `mycrate::foo.cold`
/// (rustc-demangle keeps the suffix); 15,204 of the 133,841 v0 names in the
/// Rust 1.99 sysroot and bald's own rlibs differ this way.
/// Offending function: `bald_demangle::gnu` / `rust` (crates/bald-demangle/src/lib.rs).
#[test]
fn gnu_drops_rust_v0_dot_suffixes() {
    for name in
        ["_RNvCs1234_7mycrate3foo.cold", "_RNvCs1234_7mycrate3foo.llvm.xyz", "_RNvCs1234_7mycrate3foo.llvm.1234.cold"]
    {
        assert_eq!(gnu(name.as_bytes()).as_deref(), Some("mycrate::foo"), "{name}");
    }
}

/// Severity: wrong-output.
/// Reference: libiberty's legacy Rust demangler trims a trailing
/// `.suffix` back to the closing `E`, so ThinLTO-promoted
/// `_ZN...17h<hash>E.llvm.1234` symbols still demangle (`mycrate::foo`).
/// Repro: bald's `legacy_rust` requires the name to end in `17h<hash>E`, so
/// the name falls through to Itanium, which rejects a suffixed data name,
/// and the symbol stays mangled.
/// Offending function: `bald_demangle::legacy_rust` (crates/bald-demangle/src/lib.rs).
#[test]
fn gnu_demangles_legacy_rust_with_dot_suffixes() {
    for name in [
        "_ZN7mycrate3foo17h0123456789abcdefE.llvm.1234",
        "_ZN7mycrate3foo17h0123456789abcdefE.cold.1",
        "_ZN7mycrate3foo17h0123456789abcdefE.cold",
    ] {
        assert_eq!(gnu(name.as_bytes()).as_deref(), Some("mycrate::foo"), "{name}");
    }
}

/// Severity: wrong-output.
/// Reference: libiberty only treats `17h<hash>` as a legacy Rust hash when
/// all 16 digits are lowercase hex and at least 5 distinct digits occur;
/// otherwise the name is C++ and keeps its last component.
/// Repro: `_ZN7mycrate3foo17h0000000000000000E` is `mycrate::foo::h0000000000000000`
/// to GNU ld but `mycrate::foo` to bald (rustc-demangle accepts any hex).
/// Offending function: `bald_demangle::legacy_rust` / `rust` (crates/bald-demangle/src/lib.rs).
#[test]
fn gnu_legacy_rust_hash_needs_lowercase_varied_digits() {
    for (name, expected) in [
        ("_ZN7mycrate3foo17h0000000000000000E", "mycrate::foo::h0000000000000000"),
        ("_ZN7mycrate3foo17h0123456789ABCDEFE", "mycrate::foo::h0123456789ABCDEF"),
        ("_ZN7mycrate3foo17h012aaaaaaaaaaaaaE", "mycrate::foo::h012aaaaaaaaaaaaa"),
        ("_ZN17h0123456789abcdefE", "h0123456789abcdef"),
    ] {
        assert_eq!(gnu(name.as_bytes()).as_deref(), Some(expected), "{name}");
    }
    assert_eq!(gnu(b"_ZN7mycrate3foo17h0123aaaaaaaaaaaaE").as_deref(), Some("mycrate::foo"));
}

/// Severity: wrong-output (LLD diagnostics, wasm name section).
/// Reference: LLVM's Rust demangler demangles a v0 symbol up to its first `.`
/// and prints the rest as ` (.suffix)`: `mycrate::foo (.llvm.1234ABCD)`.
/// Repro: bald drops all-hex `.llvm.` suffixes and glues others on raw
/// (`mycrate::foo.cold`); 17,077 of 133,841 real v0 names differ.
/// Offending function: `bald_demangle::non_microsoft` / `rust` (crates/bald-demangle/src/lib.rs).
#[test]
fn llvm_prints_rust_v0_dot_suffixes_in_parentheses() {
    for (name, expected) in [
        ("_RNvCs1234_7mycrate3foo.cold", "mycrate::foo (.cold)"),
        ("_RNvCs1234_7mycrate3foo.llvm.1234ABCD", "mycrate::foo (.llvm.1234ABCD)"),
        ("_RNvCs1234_7mycrate3foo.llvm.xyz", "mycrate::foo (.llvm.xyz)"),
    ] {
        assert_eq!(llvm(name.as_bytes()).as_deref(), Some(expected), "{name}");
    }
}

/// Severity: wrong-output (LLD diagnostics, wasm name section).
/// Reference: LLVM 23's D demangler prints a variable's basic type before
/// its name (`_D3foo3bari` is `int foo.bar`; `b`, `h`, `s`, `t`, `v`, `f`,
/// `e`, `w`, `u`, `g`, `a`, `k`, `l`, `m`, `d` are accepted too, and `n`
/// prints no type). `ld.lld` 23 reports `undefined symbol: int foo.bar`.
/// Repro: bald follows LLVM 18 (`foo.bar`) and rejects the other types.
/// Offending function: `dlang::demangle` (crates/bald-demangle/src/dlang.rs).
#[test]
fn llvm_d_variables_print_their_basic_type() {
    for (name, expected) in [
        ("_D3foo3bari", "int foo.bar"),
        ("_D3foo3barQei", "int foo.bar.bar"),
        ("_D3foo3barb", "bool foo.bar"),
        ("_D3foo3barh", "ubyte foo.bar"),
        ("_D3foo3bara", "char foo.bar"),
        ("_D3foo3barg", "byte foo.bar"),
        ("_D3foo3bars", "short foo.bar"),
        ("_D3foo3bart", "ushort foo.bar"),
        ("_D3foo3bark", "uint foo.bar"),
        ("_D3foo3barl", "long foo.bar"),
        ("_D3foo3barm", "ulong foo.bar"),
        ("_D3foo3barf", "float foo.bar"),
        ("_D3foo3bard", "double foo.bar"),
        ("_D3foo3baru", "wchar foo.bar"),
        ("_D3foo3baro", "ifloat foo.bar"),
        ("_D3foo3barp", "idouble foo.bar"),
        ("_D3foo3barj", "ireal foo.bar"),
        ("_D3foo3barq", "cfloat foo.bar"),
        ("_D3foo3barr", "cdouble foo.bar"),
        ("_D3foo3barc", "creal foo.bar"),
        ("_D3foo3barv", "void foo.bar"),
        ("_D3foo3bare", "real foo.bar"),
        ("_D3foo3barw", "dchar foo.bar"),
        ("_D3foo3barn", "foo.bar"),
        ("_D3foo3barZ", "foo.bar"),
    ] {
        assert_eq!(llvm(name.as_bytes()).as_deref(), Some(expected), "{name}");
    }
}

/// Severity: wrong-output (malformed input).
/// Reference: libiberty and LLVM reject a v0 symbol that does not parse,
/// leaving it mangled.
/// Repro: rustc-demangle reports such errors inline while printing, so bald
/// spelled `<[u8; 62] as {invalid syntax}::Adler32Hash>::hash` and, for a
/// backreference loop, `<[u8; 92] as <[u8; 92] as ... {recursion limit reached}`
/// (470 of 48,320 mutated real v0 names).
/// Offending function: `rust` (crates/bald-demangle/src/lib.rs).
#[test]
fn rust_v0_errors_reject_the_symbol() {
    for name in [
        "_RNvXs0_NtCs9P5wHqjEvju_12simd_adler324hasFAhj3e_NtB8_11Adler32Hash4hash",
        "_RNvXs1u_NtCs9P5wHqjEvju_12simd_adler324hashAhj5c_NtB_11Adler32Hash4hash",
    ] {
        assert_eq!(gnu(name.as_bytes()), None, "{name}");
        assert_eq!(llvm(name.as_bytes()), None, "{name}");
    }
}

/// Severity: wrong-output (GNU, malformed input).
/// Reference: libiberty's `parse_integer_62` wraps a base-62 number past
/// 64 bits instead of failing, so a crate disambiguator of 12 or more
/// digits still demangles: `_RNvNtCsgHYydB3hU8Ec_3std3env4args` is
/// `std::env::args` to GNU ld (LLVM rejects it).
/// Repro: rustc-demangle rejects the overflow and bald leaves it mangled.
/// Offending function: `rust` (crates/bald-demangle/src/lib.rs).
#[test]
fn gnu_rust_v0_base62_numbers_wrap() {
    assert_eq!(gnu(b"_RNvNtCsgHYydB3hU8Ec_3std3env4args").as_deref(), Some("std::env::args"));
    assert_eq!(gnu(b"_RNvCszzzzzzzzzzzz_3std4args").as_deref(), Some("std::args"));
    assert_eq!(llvm(b"_RNvNtCsgHYydB3hU8Ec_3std3env4args"), None);
}

#[test]
fn gnu_rust_wrapping_preserves_identifiers_backrefs_and_disambiguators() {
    for (symbol, expected) in [
        ("_RINvCszzzzzzzzzzzz_3std4argsC3fooBq_E", "std::args::<foo, foo>"),
        ("_RNvCszzzzzzzzzzzz_19szzzzzzzzzzzz_thing4args", "szzzzzzzzzzzz_thing::args"),
        ("_RNCNvCslYGhA16ahye_3std4argsslYGhA16ahye_0", "std::args::{closure#0}"),
        ("_RNCNvCslYGhA16ahyf_3std4argsslYGhA16ahyf_0", "std::args::{closure#1}"),
        ("_RNCNvCslYGhA16ahyg_3std4argsslYGhA16ahyg_0", "std::args::{closure#2}"),
        ("_RNCNvCslYGhA16ahyh_3std4argsslYGhA16ahyh_0", "std::args::{closure#3}"),
    ] {
        assert_eq!(bald_demangle::gnu(symbol.as_bytes()).as_deref(), Some(expected), "{symbol}");
        assert_eq!(bald_demangle::llvm(symbol.as_bytes()), None, "{symbol}");
    }
    for symbol in [
        "_RNvCszzzzzzzzzzzz_3std4argsE",
        "_RINvCszzzzzzzzzzzz_3std4argsBzzzzzzzzzzzz_E",
        "_RNvCszzzzzzzzzzzz_300std4args",
    ] {
        assert_eq!(bald_demangle::gnu(symbol.as_bytes()), None, "{symbol}");
    }
}
