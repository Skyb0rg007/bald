# WebAssembly linker parity

The goal is feature parity with `wasm-ld`; accepting a flag without its
behavior does not count. The [README](README.md) documents each feature. This
file records how parity is validated and where bald deliberately or
necessarily differs from the reference linkers: the current `wasm-ld` release,
wasm-ld 23 (checked against LLD 23.1.1, the pinned Rust toolchain's
`rust-lld`), and for the SDK acceptance suites the LLVM 22 `wasm-ld` pinned by
Emscripten 4.0.14 (revision `1cc84bcc`).

Bald follows the current wasm-ld release. When a new release changes
behavior, Bald and its tests move to it; older releases, such as the LLD 18
that earlier tests compared against, are not a target, and Bald does not keep
their behavior where it differs.

| Area | Implemented behavior | Validation |
| --- | --- | --- |
| Static wasm32 and memory64 | Native/LTO/archive resolution, final/partial output, layouts and exports | C/C++, Rust, WASI and Emscripten acceptance programs |
| Tables and object forms | Imported/defined funcref and externref tables, table32/table64, exnref values, eight element forms, active/passive data forms | Differential LLVM object fixtures and mixed partial-link consumers |
| Symbol policies | Weak/strong selection, competing signatures, typed traps, wrapping, duplicates and dynamic signature controls | Input-order, pointer, native/full/ThinLTO and partial cases |
| Output optimization | Compressed relocations, suffix-shared data/DWARF strings, merged partial/final segments, omitted BSS | Reader, DWARF and runtime checks; imported memory starts nonzero |
| Retained metadata | Final relocations/symbols, names, producers/features, build IDs and stripping | LLVM reader and DWARF verifier; memory64 and shared cases |
| Runtime linking | Shared libraries, PIE, GOT, symbolic binding, dependencies, rpaths, allocation metadata | Emscripten dlopen/dlsym, direct and partial libraries/hosts |
| Shared memory and TLS | Once-only initialization, per-thread templates, TLS imports/exports and GOT fixups | Pthread workers, dependency libraries, both address widths |
| LTO controls | Optimization/codegen levels, partitions, native/IR outputs, caching, distributed indexes/imports/path mapping | Matching LLVM helper; distributed backend round trip (see [LTO.md](LTO.md)) |
| Reporting and replay | Link maps, trace/symbol trace, extraction/GC reports, limits/colors, reproduce archives, response quoting | Actual output offsets and extracted replay with removed original inputs |
| GC and typed references | See the README's [object contract](README.md#gc-and-typed-reference-objects) | Extension beyond wasm-ld 23; direct/partial/compressed runtime fixtures, both widths |

## Validation

`scripts/test-wasm.py` compares applicable cases with wasm-ld 23 and refuses
older reference linkers. Where wasm-ld 23 is known to be wrong, the test checks
expected behavior directly: common-symbol metadata, named-section retention,
`export_name` aliases and a second stage in partial output (wasm-ld 23 corrupts
the name section partially linking its own `-r` output, then crashes reading
it), the `--emit-relocs` symbol table of a GOT.func reference, and custom
function-offset metadata after compression (also checked against uncompressed
wasm-ld output).
`scripts/test-wasm-gc.py` covers the GC extension. Commands for these and the
suites below are in [TESTING.md](TESTING.md).

Toolchain and runtime acceptance covers:

- C with WASI libc and Rust (`wasm32-wasip1`, `wasm32-unknown-unknown`; Rust
  1.96.0 and 1.97.1) under Node and Wasmtime, direct and through an
  intermediate relocatable object.
- Emscripten C, `EM_JS`, C++ standard library, native exceptions and pthread
  TLS, in wasm32 and memory64/table64, with and without full/ThinLTO.
- Emscripten `dlopen`/`dlsym` of shared libraries and PIE hosts in both widths,
  with bald- and SDK-linked libraries and hosts, dependency chains,
  constructors, `$ORIGIN` lookup, symbolic binding, and shared-memory
  libraries with two pthread workers and imported TLS.
- SQLite 3.50.4 (native, debug, full LTO, ThinLTO), and zlib 1.3.2, Lua 5.5.1
  and nlohmann/json 3.12.0 across both entry points, direct/partial links,
  both widths, debug and optimization levels and full/ThinLTO.
- WASI SDK 33 Lua, including LTO and the upstream Lua 5.5.1 portable/soft test
  suite, under Node and Wasmtime.
- A seeded resolution corpus across archive orders, weak/strong selection,
  wrapping and partial objects exchanged with LLD, in both widths and
  native/full/ThinLTO.
- A bounded malformed-object/archive corpus.
- Package relocation and isolation, including Ubuntu 22.04/glibc 2.35 and Wine.

These are acceptance workloads, not a claim that every project, compiler
release or loader works.

## Known differences

- **Local `NO_STRIP`.** Bald retains local functions marked `NO_STRIP` under
  garbage collection, including stripped output and partial-to-final links.
  wasm-ld drops them. `test_local_no_strip_retention_policy` locks
  this in; this is why demangler dump methods survive in the exception
  workload.
- **Shared memory64 maximum.** Defaults to 16 GiB in PIC modules, matching
  wasm-ld, rather than a specification maximum that engines reject. As in
  LLD, static shared memory without `--max-memory` keeps its initial size.
- **Compressed memory64 with retained relocations.** Both reference linkers
  emit unreadable relocations here, so the case is checked against bald's
  reader and runtime results.
- **Discarded-function debug relocations.** Retained relocations omit the
  tombstoned debug records of discarded functions.
- **PIC TLS without shared memory.** wasm-ld 23 accepts thread-local data in
  `--pie` and `--shared` output without `--shared-memory` but computes wrong
  addresses, so Bald accepts it and differs on purpose. wasm-ld 23 (LLD
  23.1.1):
  - merges the TLS data into the single active `.data` segment, then resolves
    `R_WASM_MEMORY_ADDR_TLS_SLEB` to the symbol's offset within that merged
    segment instead of within the TLS block, while `__tls_base` already holds
    the block's offset, so code reads `__tls_base` plus both offsets;
  - defines `__tls_base` as an immutable `i32.const` of the block's offset,
    without `__memory_base`, so even correct offsets miss at a nonzero memory
    base (with `-mextended-const` it keeps `.tdata` a separate segment and the
    offsets are right, but `__tls_base` is still that constant);
  - makes an internal TLS GOT entry (`sym@GOT@TLS`) an immutable constant
    without `__memory_base` instead of the variable's address.

  In a minimal repro (`static int counter = 1; _Thread_local int first = 1;
  _Thread_local int value = 8; int get(void) { return value; }` plus a
  function using `counter` and `first`, built with `-fPIC -matomics
  -mbulk-memory`), `get()` returns 0, not 8, at any `__memory_base`.

  Bald keeps wasm-ld's layout (TLS in the one PIC data segment) and its
  `--shared-memory` ABI for the rest: TLS relocations are offsets within the
  TLS block, `__tls_base` is a mutable global that
  `__wasm_apply_global_relocs` (the start function) sets to `__memory_base`
  plus the block's offset, and a TLS GOT entry is set there to the variable's
  address, like any data GOT entry. A main module and side modules each find
  their own TLS in their own data, with no thread-time initialization: there
  is no `__wasm_init_tls`, `__tls_size` or `__tls_align`, as without shared
  memory in wasm-ld. Like any live TLS in wasm-ld, it requires the `atomics`
  and `bulk-memory` features, and nothing else: startup code sets `__tls_base`
  (no `extended-const`), and PIC output always allows mutable globals. As with
  shared memory, exported TLS symbols hold offsets from `__tls_base` and are
  marked TLS in `dylink.0`. `test_pic_tls_without_shared_memory` loads a PIE
  and a side module into one memory at several bases, in both widths;
  `test_tls_features` covers the feature policy and a TLS GOT entry.
- **`--why-extract` row order.** When an archive comes before the input that
  refers to its members, wasm-ld lists a member a nested extraction pulled in
  before the extraction that caused it; Bald lists them in the order they
  were caused. The rows themselves are the same.
- **wasm64 function tables.** wasm-ld 23 makes the function table 64-bit
  (and imports it so in PIC output) for every wasm64 link. Objects from Clang
  releases with the table32 ABI (Clang 18 here) still index it with an `i32`
  in `call_indirect`, where a table64 takes an `i64`, so that output is not
  valid. Bald keeps a table32
  for such objects (with the `__table_base32` import in PIC output) and makes
  a table64 when any input uses the table64 ABI, which is where the two
  agree.
- **`__rodata_start` at address 0.** wasm-ld 23 (LLD 23.1.1) takes a
  `.rodata` segment that starts at address 0 as no start yet, so when the
  output has more than one `.rodata` segment it sets `__rodata_start` to the
  second one's address and leaves the first outside the bounds. Bald bounds
  every `.rodata` segment and gives 0, which we take to be right. It
  needs a first `.rodata` segment at 0 and another after it: for example
  `-z stack-size=0 --global-base=0 --no-merge-data-segments` with two live
  read-only objects from `-fdata-sections` inputs, where wasm-ld gives
  `__rodata_start` as the second object's address and Bald gives 0. With
  merged segments, or a single `.rodata` segment, both give 0.
- **Weak functions with native and bitcode signatures.** When a weak
  function's bitcode definition comes before a native one with another
  signature, wasm-ld 23 keeps the bitcode definition and its output is
  invalid: the native callers call it with their own signature. Bald keeps
  the native definition and sends the bitcode module's calls to a typed trap
  stub (see the README's static link features).
- **Cooperative threading.** `--cooperative-threading` (WASI P3) follows
  wasm-ld 23 for wasm32 executables and reactors, checked by
  `test_cooperative_threading` against wasm-ld and at run time, PIC
  included. In PIC output, wasm-ld 23 sets TLS GOT entries only in
  `__wasm_init_tls` and stores TLS-held pointers relative to
  `__init_tls_base`, the main thread's block; Bald also sets the main
  thread's GOT entries at startup and stores each thread's pointers in its
  own block.
- **Cooperative threading in wasm64.** wasm-ld 23 gives `__wasm_set_tls_base`
  and `__wasm_get_tls_base` `i32` values in wasm64 output too, so it rejects
  objects that pass the TLS base as an `i64` pointer, and Clang 23's
  wasm64-wasip3 objects, which declare an `i32` result but use it as `i64`,
  make it write an invalid module. Bald gives both functions pointer-width
  values, `(i64) -> void` and `() -> i64`, and reports another declaration as
  wasm-ld's "function signature mismatch"; Clang 23's wasm64-wasip3 objects
  need a compiler that declares them so (`test_cooperative_threading_wasm64`).
- **Malformed input.** Some policies, such as rejecting overlapping
  relocations, are stricter than LLD; see [VALIDATION.md](VALIDATION.md).
- **GC and typed-reference objects.** wasm-ld 23 rejects these objects
  ("file has unmodeled reference or GC types"), so there is no reference
  behavior to match.

## Not parity requirements

- `-r --gc-sections` and `--as-needed`: both reference linkers reject them.
- Name subsections beyond module, function, global and data names, which is
  what the LLVM 22
  [metadata writer](https://github.com/llvm/llvm-project/blob/1cc84bcc08f723a6ba9d845c3fed1777547f45f9/lld/wasm/SyntheticSections.cpp)
  emits. See also its
  [input reader](https://github.com/llvm/llvm-project/blob/1cc84bcc08f723a6ba9d845c3fed1777547f45f9/lld/wasm/InputFiles.cpp).
- Emscripten 4.0.14 loader limitations: it mishandles unresolved weak imports
  during recursive dependency loading, even for SDK-linked libraries, and does
  not search rpaths before runtime initialization. Direct weak imports and
  explicit `locateFile` routing are tested instead
  (`scripts/test-wasm-startup-path.py`).
- WASI memory64 applications: WASI SDK 33 has no wasm64 sysroot. The
  resolution corpus covers freestanding memory64 code.

## Records

Acceptance records in `scripts/results/wasm-2026-09-11/` (inputs, matrices and
reference differences): [applications](../../scripts/results/wasm-2026-09-11/application-compatibility.md),
[WASI SDK 33 Lua](../../scripts/results/wasm-2026-09-11/lua-wasi-sdk33.md) and
[its LTO](../../scripts/results/wasm-2026-09-11/lua-wasi-sdk33-lto.md),
[upstream Lua and resolution corpus](../../scripts/results/wasm-2026-09-11/upstream-and-stress.md),
[malformed inputs](../../scripts/results/wasm-2026-09-11/malformed-inputs.md),
[Emscripten SDK LTO](../../scripts/results/wasm-2026-09-11/emscripten-sdk-lto.md),
[package isolation](../../scripts/results/wasm-2026-09-11/isolated-lto.md),
[independent SDK build](../../scripts/results/wasm-2026-09-11/native-validation.md) and
[Wasmtime, Wine and older Linux](../../scripts/results/wasm-2026-09-11/host-gaps.md).
Current performance is tracked by the [benchmark guide](../../scripts/WASM-BENCHMARKS.md).
