# WebAssembly linker parity

The goal is wasm-ld feature parity. Static wasm32 support is a completed milestone,
not the definition of full parity. This file tracks the remaining substantial
work; accepting a flag without implementing its behavior does not close a gap.

| Area | Current state | Remaining work |
| --- | --- | --- |
| Static wasm32 | C/C++, Rust, WASI and Emscripten runtime cases pass | Broader application compatibility and diagnostics |
| Tables | Table32/table64 import/export, table base, growable function tables | Multiple and arbitrary tables, full element-segment remapping |
| Undefined symbols | Report, warn, ignore/trap, explicit import and allow-list policies; fatal/suppressed warnings; typed trap recovery in final and partial links for declarations mismatching a selected definition; address-only signature casts in final/partial links, including unresolved imports | Competing-definition variants and broader diagnostic/object-form parity |
| Runtime symbol imports | PIC data/function GOT imports, symbolic binding, shared-library data fixups and weak-symbol metadata | Additional dynamic symbol policies and loader coverage |
| Output compression | Code LEB padding removal, body lengths and custom function offsets remapped | Additional output-size optimizations |
| LTO | Shared full/ThinLTO, cache and backend options | Additional wasm-ld tuning flags and SDK-version coverage |
| Memory64 | 64-bit layout/relocations, memory/global ABI, LTO, shared TLS, table64 and real Emscripten programs | Broader application, compiler and engine coverage |
| Shared memory | Passive output segments, atomic once-only startup, concurrent worker tests | Broader pthread application and SDK coverage; segment merging and BSS output-size optimization |
| TLS | Static and per-thread TLS; shared/PIE TLS exports and imports; local GOT updates; per-thread pointer fixups; allocation metadata, retained templates and __wasm_init_tls | Broader loader, application and object-form coverage |
| Shared libraries | wasm32/wasm64 shared output, dylink.0 allocation/weak-import metadata, imported bases, GOT preemption, runtime data fixups, shared-library interfaces/dependencies, PIE main executables, runtime search paths, static/dynamic library selection and real dlopen tests | Broader dynamic symbol policies and loaders |
| Relocatable output | Symbolic relocations, COMDAT/constructor/TLS metadata, native/LTO/archive input, mixed bald/LLD link chains and real toolchains | Additional object forms and broader application coverage |
| Modern reference types | Basic function/reference value types | GC/typed-reference types and related index spaces |
| Metadata | DWARF, function names, producers and custom sections | Complete name subsections and advanced debug relocation coverage |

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
Competing signature definitions, multiple/arbitrary tables, modern GC/reference
objects, additional partial-object forms and advanced metadata remain open.
