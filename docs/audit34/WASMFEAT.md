# Audit 34 — WASMFEAT ledger (newer / less common wasm features)

Reference: wasm-ld 23 (LLD 23.1.1, `target/reference-lld/*/wasm-ld`), clang
and llvm-mc 18.1.3, outputs validated with wabt 1.0.36 (npm) and Node 22's
V8 (`new WebAssembly.Module`).

| ID | Title | Severity | Location | Test | Status |
|---|---|---|---|---|---|
| A34-WASMFEAT-01 | `export_name` on a local (static) function is exported (and kept alive); wasm-ld ignores it | wrong-output | `crates/bald-wasm-gc-walk/src/lib.rs` (object `exports` loop) | `crates/bald/tests/audit34_wasmfeat.rs::lld_local_export_name_is_not_exported` | failing |
| A34-WASMFEAT-02 | `target_features` section naming a feature twice is accepted; LLVM's reader (wasm-ld) rejects it | accepts-invalid | `crates/bald-wasm-parse/src/parse.rs` (`parse`, `target_features` arm) | `crates/bald-wasm-parse/tests/audit34_wasmfeat.rs::target_features_section_rejects_repeated_feature` | fixed |
