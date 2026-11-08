# Audit 34: DEMANGLE

| ID | Title | Severity | Location | Test | Status |
|----|-------|----------|----------|------|--------|
| A34-DEMANGLE-01 | GNU spelling of `name@VER` / `name@@VER` is not demangled (bfd_demangle cuts at `@`); `--cref` lists `_Z3fooi@@V1` | wrong-output | crates/bald-demangle/src/lib.rs:gnu | crates/bald-demangle/tests/audit34.rs::gnu_demangles_before_a_symbol_version_suffix | fixed |
| A34-DEMANGLE-02 | GNU keeps Rust v0 `.cold`/`.llvm.x` suffixes that libiberty drops | wrong-output | crates/bald-demangle/src/lib.rs:gnu/rust | crates/bald-demangle/tests/audit34.rs::gnu_drops_rust_v0_dot_suffixes | fixed |
| A34-DEMANGLE-03 | GNU leaves legacy Rust `_ZN...17h<hash>E.llvm.N` mangled | wrong-output | crates/bald-demangle/src/lib.rs:legacy_rust | crates/bald-demangle/tests/audit34.rs::gnu_demangles_legacy_rust_with_dot_suffixes | fixed |
| A34-DEMANGLE-04 | GNU legacy Rust hash test too loose (uppercase hex, <5 distinct digits, short names) | wrong-output | crates/bald-demangle/src/lib.rs:legacy_rust | crates/bald-demangle/tests/audit34.rs::gnu_legacy_rust_hash_needs_lowercase_varied_digits | fixed |
| A34-DEMANGLE-05 | LLVM Rust v0 dot suffix must print as ` (.suffix)` | wrong-output | crates/bald-demangle/src/lib.rs:non_microsoft | crates/bald-demangle/tests/audit34.rs::llvm_prints_rust_v0_dot_suffixes_in_parentheses | fixed |
| A34-DEMANGLE-06 | LLVM 23 D demangler prints variable basic types (`int foo.bar`); bald follows LLVM 18 | wrong-output | crates/bald-demangle/src/dlang.rs:demangle | crates/bald-demangle/tests/audit34.rs::llvm_d_variables_print_their_basic_type | failing |
