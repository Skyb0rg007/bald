# Audit 34 — WASMFEAT ledger (newer / less common wasm features)

Reference: wasm-ld 23 (LLD 23.1.1, `target/reference-lld/*/wasm-ld`), clang
and llvm-mc 18.1.3, outputs validated with wabt 1.0.36 (npm) and Node 22's
V8 (`new WebAssembly.Module`).

| ID | Title | Severity | Location | Test | Status |
|---|---|---|---|---|---|
| A34-WASMFEAT-01 | `export_name` on a local (static) function is exported (and kept alive); wasm-ld ignores it | wrong-output | `crates/bald-wasm-gc-walk/src/lib.rs` (object `exports` loop) | `crates/bald/tests/audit34_wasmfeat.rs::lld_local_export_name_is_not_exported` | fixed (baseline failed; candidate 82588e4b4231 regression passes) |
| A34-WASMFEAT-02 | `target_features` section naming a feature twice is accepted; LLVM's reader (wasm-ld) rejects it | accepts-invalid | `crates/bald-wasm-parse/src/parse.rs` (`parse`, `target_features` arm) | `crates/bald-wasm-parse/tests/audit34_wasmfeat.rs::target_features_section_rejects_repeated_feature` | fixed |

## Checked and matching wasm-ld 23 (byte-identical or same up to code-only differences)

Exception tags (definitions, imports, exports, `__cpp_exception` and
`__c_longjmp` from clang, archive/lazy extraction, GC, signature and
attribute checks), tail calls (`return_call`, PIC and wasm64),
reference-typed tables (`table.get`/`size`/`grow`, multiple and undefined
tables, `--export-table`/`--import-table`/`--growable-table`/`--table-base`),
multivalue functions, block types and signature-mismatch stubs, memory64 and
table64-ABI inputs (all `*_LEB64`/`SLEB64`/`I64`, `LOCREL_I32`,
`TLS_SLEB64`, `TBREL`/`MBREL`), extended-const PIC, TLS with shared memory
(`__wasm_init_tls`, `__wasm_init_memory`, `__tls_size`/`__tls_align`) across
memory options, dylink.0 inputs and outputs, `GOT.mem`/`GOT.func`,
unresolved-symbol policies, target_features policy checks and `--features`,
producers merging and validation, DWARF in wasm64 TLS objects, and about
2,300 seeds of a random assembly-level generator (functions, data, TLS,
globals, tags, tables; weak/hidden/local/no_strip/export_name; archives and
shared-library inputs; exe/PIE/shared with ~45 options). Byte mutation of
feature-rich objects (4,000 links) found no crash.

## Seen but not counted

- wasm-ld 23 also imports a weak *defined* global, tag or table in PIC
  output while still using and exporting its own definition (its name section
  then repeats indices, and wasm-ld rejects its own output as an input:
  "global named more than once"). Bald imports only weak defined functions,
  as wasm-ld does for those.
- wasm-ld 23 neither exports nor imports a function whose definitions
  disagree in signature (the later variant replaces the primary symbol, and a
  strong definition's callers can end up calling the trap stub). Bald keeps
  and exports the definition.
- Data-address relocations against a TLS symbol: wasm-ld writes the offset in
  the TLS block, Bald the absolute address (hand-written assembly only).
- `__wasm_init_memory`/`__wasm_init_tls` instruction sequences, undefined
  stub sharing under `--unresolved-symbols=ignore-all`, an empty `.data`
  segment in bss-only PIC output with bulk memory, `__indirect_function_table`
  export position under `--export-table --export-all` with reference-types
  inputs, dylink.0 IMPORT_INFO order and EXPORT_INFO dropping `NO_STRIP`,
  `-r`/`--emit-relocs` linking metadata details, LLD dropping losing weak
  tables under `--no-gc-sections`: no loader-visible effect.
