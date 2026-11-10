# Audit 34 — WASMRAND ledger (random wasm programs, runtime differential)

Round 18 strict criteria.

Reference: wasm-ld 23 (LLD 23.1.1, `target/reference-lld/*/wasm-ld`); clang
18.1.3; wasi-libc (Ubuntu `wasi-libc` 0.0~git20230113) with
`libclang_rt.builtins-wasm32.a`; Node 22.23 (V8 validation and execution,
`node:wasi`, worker threads on shared memory, legacy wasm EH).

| ID | Cat | Title | Location | Test | Status |
|---|---|---|---|---|---|
| A34-WASMRAND-01 | D | `--no-gc-sections` with `-g` C++ refuses a DWARF relocation to a local symbol of a discarded COMDAT copy (`__cxx_global_var_init`) | `crates/bald-wasm-gc-walk/src/lib.rs` (custom-section loop under `!opts.gc`, then the `discarded` `ensure!`) | `crates/bald/tests/audit34_wasmrand.rs::lld_no_gc_sections_debug_reference_to_discarded_comdat_local_links` | failing |
