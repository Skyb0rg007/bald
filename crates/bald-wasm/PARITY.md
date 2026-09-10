# WebAssembly linker parity

The goal is wasm-ld feature parity. Static wasm32 support is a completed milestone,
not the definition of full parity. This file tracks the remaining substantial
work; accepting a flag without implementing its behavior does not close a gap.

| Area | Current state | Remaining work |
| --- | --- | --- |
| Static wasm32 | C/C++, Rust, WASI and Emscripten runtime cases pass | Broader application compatibility and diagnostics |
| Tables | Table32/table64 import/export, arbitrary imported/defined funcref and externref tables, relocated table indices in final and partial output | Additional element-segment forms and object-model coverage |
| Undefined symbols | Report, warn, ignore/trap, explicit import and allow-list policies; fatal/suppressed warnings; typed trap recovery in final and partial links for declarations mismatching a selected definition; address-only signature casts in final/partial links, including unresolved imports | Competing-definition variants and broader diagnostic/object-form parity |
| Runtime symbol imports | PIC data/function GOT imports, symbolic binding, shared-library data fixups and weak-symbol metadata | Additional dynamic symbol policies and loader coverage |
| Output compression | Code LEB padding removal, body lengths and custom function offsets remapped | Mergeable strings and imported-memory BSS initialization without stored zero bytes |
| LTO | Shared full/ThinLTO, cache/backend options, optimization levels, worker counts and saved native objects | Separate code-generation levels, partitions, saved IR and distributed ThinLTO controls |
| Memory64 | 64-bit layout/relocations, memory/global ABI, LTO, shared TLS, table64 and real Emscripten programs | Broader application, compiler and engine coverage |
| Shared memory | Merged passive segments, omitted BSS payloads with once-only memory.fill, retained TLS templates and concurrent worker tests | Broader pthread application and SDK coverage; imported nonshared-memory BSS initialization |
| TLS | Static and per-thread TLS; shared/PIE TLS exports and imports; local GOT updates; per-thread pointer fixups; allocation metadata, retained templates and __wasm_init_tls | Broader loader, application and object-form coverage |
| Shared libraries | wasm32/wasm64 shared output, dylink.0 allocation/weak-import metadata, imported bases, GOT preemption, runtime data fixups, shared-library interfaces/dependencies, PIE main executables, runtime search paths, static/dynamic library selection and real dlopen tests | Broader dynamic symbol policies and loaders |
| Relocatable output | Symbolic relocations, COMDAT/constructor/TLS metadata, native/LTO/archive input, mixed bald/LLD link chains and real toolchains | Additional object forms and broader application coverage |
| Modern reference types | funcref, externref and exnref value types | GC/typed-reference objects are rejected by the pinned LLVM 22 reference too; not a current parity gap |
| Metadata | DWARF; module/function/global/table/data names; preserved input debug names; C++ demangling; soname; custom-section stripping; build IDs | Advanced debug relocation coverage and remaining LLVM object forms |

## Current validation

The integration suite compares applicable cases with system LLD. It separately
checks expected behavior where that version has a known limitation, including
common-symbol metadata, single-thread TLS, named-section retention and custom
function-offset metadata after compression. The latter fixture is also validated
with uncompressed LLD output. System LLD 18 crashes when compressing the shared
memory64 TLS fixture; that compressed case is checked directly against expected
runtime behavior, with uncompressed LLD as the reference.

Real-toolchain checks cover C WASI libc, two Rust targets and Emscripten C, EM_JS,
C++ standard-library use, native exceptions and pthread TLS. Emscripten C, C++,
exception and pthread cases also run with memory64/table64. The toolchain cases
run directly and through an intermediate relocatable object. These are acceptance workloads,
not proof that every project or compiler version is supported.

Shared output is tested with Emscripten dlopen/dlsym in wasm32 and memory64/table64,
including through a partial link. Host executables and loaders are linked with
both bald and the SDK. PIE cases also exercise startup dependencies, allocation
and constructors. Dependency-chain cases cover libraries produced by bald and the SDK,
with automatic dependency loading, constructors and cross-library data/function
references. The pinned Emscripten loader mishandles unresolved weak imports during
recursive dependency loading even with SDK-linked libraries; direct weak-import
cases remain covered separately. Remaining dynamic symbol policies and
object-model/partial-link work are still open.

Runtime-path tests cover `$ORIGIN` lookup in a separate Emscripten filesystem
directory, including failure without the path. The pinned loader uses this
filesystem search after runtime initialization; startup preloading search
behavior remains outside that coverage.

Symbolic-binding tests compare native/full-LTO/ThinLTO and partial inputs against
LLD, including function pointers, weak definitions, compression and memory64.
Emscripten tests distinguish host preemption from local binding in both widths;
live public weak exports also follow visibility and garbage-collection rules.

Shared-memory shared libraries and PIE hosts now pass Emscripten dlopen with two
pthread workers, including imported TLS from a dependency, symbolic binding and
partial links. TLS templates retain pointer relocations for each new allocation;
local GOT entries update with the thread base, while the loader resolves exported
TLS through dylink.0 metadata. Atomic startup uses the structured form understood
by Emscripten's passive-segment metadata reader. Shared memory64 defaults to the
same 16 GiB maximum used by LLD 18, rather than an engine-rejected spec maximum.

The tested LLD 18 and pinned SDK LLVM 22 both reject `-r --gc-sections` and
`--as-needed`. These are possible extensions, not outstanding parity requirements.
LLVM 22 also rejects unmodeled GC/typed-reference objects before classifying a
file as a relocatable object or shared library. Its name writer emits module,
function, global and data names; full specification-level name subsections are
not a parity requirement. See the pinned [input reader](https://github.com/llvm/llvm-project/blob/1cc84bcc08f723a6ba9d845c3fed1777547f45f9/lld/wasm/InputFiles.cpp)
and [metadata writer](https://github.com/llvm/llvm-project/blob/1cc84bcc08f723a6ba9d845c3fed1777547f45f9/lld/wasm/SyntheticSections.cpp).

## Concrete remaining audit

The following LLVM features still require implementation or differential closure:

- Competing function-signature definitions, including weak/strong input ordering.
- Additional element/object forms and mergeable string sections; partial data merging.
- Imported nonshared-memory BSS startup optimization.
- `--wrap`, `--emit-relocs`, link maps, symbol tracing and archive extraction reports.
- Remaining diagnostics controls and dynamic signature policy.
- Separate LTO code-generation levels, partitions, saved IR, cache policies and
  distributed ThinLTO controls supported by the pinned reference.
- Broader debug relocation and loader/application acceptance cases.

Completed option work includes `--allow-multiple-definition` (and its inverse),
`--start-lib`/`--end-lib`, explicit/extra target features and feature-check controls,
`--keep-section`, `--soname`, demangling switches, data merging switches,
`--page-size=1`, build IDs, `--lto-O`, `--thinlto-jobs`, `--disable-verify` and
`--lto-obj-path`. The SDK removed the legacy `=` required-feature prefix that
LLVM 18 accepts; the linker supports the older object form as well.

The latest integration suite has 119 tests per entry point. New SDK comparisons
cover newer duplicate-definition, memory-page and LTO-object options. Instruction
results are recorded in [the output-layout report](../../scripts/results/wasm-2026-09-10/output-layout.md).
