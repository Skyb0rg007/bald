# Audit 34 — WASMRAND ledger (random wasm programs, runtime differential)

Round 18 strict criteria.

Reference: wasm-ld 23 (LLD 23.1.1, `target/reference-lld/*/wasm-ld`); clang
18.1.3; wasi-libc (Ubuntu `wasi-libc` 0.0~git20230113) with
`libclang_rt.builtins-wasm32.a`; Node 22.23 (V8 validation and execution,
`node:wasi`, worker threads on shared memory, legacy wasm EH).

| ID | Cat | Title | Location | Test | Status |
|---|---|---|---|---|---|
| A34-WASMRAND-01 | D | `--no-gc-sections` with `-g` C++ refuses a DWARF relocation to a local symbol of a discarded COMDAT copy (`__cxx_global_var_init`) | `crates/bald-wasm-gc-walk/src/lib.rs` (custom-section loop under `!opts.gc`, then the `discarded` `ensure!`) | `crates/bald/tests/audit34_wasmrand.rs::lld_no_gc_sections_debug_reference_to_discarded_comdat_local_links` | fixed ([verification](open46-2026-11-11/README.md)) |

## Method

Seven random generators (scripts kept out of the repo), each linking every
program with bald (`--wasm`, `BALD_CACHE=0`) and with wasm-ld 23 and
comparing every printed value, the trap/exit status, the import and export
lists and validation in node:

1. wasi-libc C, 2–5 TUs: direct/indirect calls, function-pointer tables in
   data and their identity, data pointers, weak/strong functions and data,
   weak undefined functions and data, aliases (strong/weak/overridden, code
   and data), `_Thread_local` without threads, constructors and destructors
   with priorities, `--wrap`, archives, mixed `-O0..-Os` / full / Thin LTO
   objects, `-g`, `--gc-sections`/`--no-gc-sections`, `--stack-first`,
   `--global-base`, `-z stack-size`, `--initial/--max-memory`,
   `--export(-dynamic,-all)`, `--strip-*`, `-O2` (~1,900 seeds), plus a
   relocatable mode: bald `-r` output linked by wasm-ld and wasm-ld `-r`
   output linked by bald, compared to wasm-ld on wasm-ld `-r` (~600 seeds).
2. wasi-libc C++ (COMDAT-heavy): inline functions/variables with dynamic
   initializers, function-local statics, templates, static data member
   templates, variable templates, vtables, `init_priority`, global
   destructors; identity of every inline entity across TUs (~900 seeds incl.
   relocatable mode).
3. dylink.0 modules (`-shared`/`-pie`, DSO inputs and
   `--unresolved-symbols=import-dynamic`, LTO, `--export-all`, shared memory
   with PIC TLS) run by a small node loader resolving GOT.mem/GOT.func and
   cross-module calls; dylink.0 MEM_INFO/NEEDED/EXPORT_INFO/IMPORT_INFO
   compared field by field (~1,000 seeds).
4. Shared memory, TLS and atomics (`--shared-memory --import-memory`,
   `__wasm_init_tls` per worker thread, alignment of TLS variables), wasm32
   and wasm64 (bald wasm64 output checked against wasm-ld's wasm32 output of
   the same source, since wasm-ld 23's wasm64 output uses table64, which
   Node 22 rejects) (~500 seeds).
5. `-fwasm-exceptions` C++ (`catch(...)`, rethrow, cleanups, cross-TU
   throw/catch, archives) and `-mllvm -wasm-enable-sjlj` setjmp/longjmp with
   a hand-written runtime (~400 seeds).
6. Freestanding import/export surface: `import_module`/`import_name`,
   `export_name`, weak imports, `--allow-undefined`, `--import-undefined`,
   `--unresolved-symbols=*`, `--export-if-defined`, `--export-table`,
   `--growable-table`, `--import-table`, `--table-base`, `--import-memory`,
   `--export-memory=`, `--no-growable-memory`, `.custom_section.*`,
   `--entry` (~400 seeds; exported globals, memory and table contents
   printed).
7. Rust 1.99 (`wasm32-wasip1`, LLVM 2x objects with reference-types,
   bulk-memory and table-number relocations) 2–3 crate programs: trait
   objects, generics, `#[no_mangle]`, fn tables, TLS, HashMap; opt levels,
   debuginfo, codegen units, rustc LTO, `--no-gc-sections`.

Manual checks: mixed clang-18 C + Rust staticlib (indirect calls across
both), externref tables and multivalue returns, signature-mismatch calls and
stubs, `llvm.func_attr.annotate` tombstones, DWARF 4/5 bytes and
`llvm-dwarfdump --verify`, command-module export wrappers, a wasi-libc
program using qsort/bsearch/printf floats/long double/strtod/atexit,
undefined data and function policies with and without PIC.

## Seen but not counted

- wasm-ld 23 + ThinLTO + `--wrap`: wasm-ld inlines or binds a direct call
  to the unwrapped definition while indirect calls are wrapped; bald wraps
  both (bald is consistent with the `--wrap` rule).
- LTO codegen features: wasm-ld 23 codegens bitcode with LLVM 23 defaults
  (bulk-memory etc.), so its PIC output has `__wasm_init_memory` /
  `__wasm_start` (exported under `--export-all`); bald's LTO output has
  neither. Same runtime results.
- Local `__attribute__((used))` data kept by bald (documented deliberate
  divergence, WASM.md); changes `__data_end`/`__heap_base` and occasionally
  the initial memory size.
- wasm-ld 23 keeps discarded COMDAT duplicate function bodies under
  `--no-gc-sections` (dead code); bald drops them.
- Data layout/ordering differences (ADDR lines) with identical values.
