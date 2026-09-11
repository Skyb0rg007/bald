# WebAssembly linker parity

The goal is wasm-ld feature parity. Static wasm32 support is a completed milestone,
not the definition of full parity. This file tracks the remaining substantial
work; accepting a flag without implementing its behavior does not close a gap.

| Area | Implemented behavior | Validation boundary |
| --- | --- | --- |
| Static wasm32 and memory64 | Native/LTO/archive resolution, final/partial output, layouts and exports | C/C++, Rust, WASI and Emscripten acceptance programs |
| Tables and object forms | Imported/defined funcref and externref tables, table32/table64, exnref values, eight element forms, active/passive data forms | Differential LLVM object fixtures and mixed partial-link consumers |
| Symbol policies | Weak/strong selection, competing signatures, typed traps, wrapping, duplicates and dynamic signature controls | Input-order, pointer, native/full/ThinLTO and partial cases |
| Output optimization | Compressed relocations, suffix-shared data/DWARF strings, merged partial/final segments, omitted BSS | Reader, DWARF and runtime checks; imported memory starts nonzero |
| Retained metadata | Final relocations/symbols, names, producers/features, build IDs and stripping | LLVM reader and DWARF verifier; memory64 and shared cases |
| Runtime linking | Shared libraries, PIE, GOT, symbolic binding, dependencies, rpaths, allocation metadata | Emscripten dlopen/dlsym, direct and partial libraries/hosts |
| Shared memory and TLS | Once-only initialization, per-thread templates, TLS imports/exports and GOT fixups | Pthread workers, dependency libraries, both address widths |
| LTO controls | Optimization/codegen levels, partitions, native/IR outputs, caching/pruning, distributed indexes/imports/path mapping | Matching LLVM worker required for C++ API controls; individual backend round trip tested |
| Reporting and replay | Link maps, trace/symbol trace, extraction/GC reports, limits/colors, reproduce archives, response quoting | Actual output offsets and extracted replay with removed original inputs |
| Modern GC/typed references | Native function/struct/array/continuation types, recursive groups, descriptors, exact references, shared GC types/globals/tables, atomic type relocation, cross-object identity, literal passive data and constructed passive elements | Extension beyond pinned LLVM 22; direct/partial/compressed runtime fixtures, both widths; experimental descriptors and shared GC atomics in Node and continuations in Wasmtime. Shared globals/tables/i31 have validation-only coverage; shared functions remain unsupported; see README's object contract |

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
cases remain covered separately. Further projects and compiler versions can extend this acceptance coverage.

Runtime-path tests cover `$ORIGIN` lookup in a separate Emscripten filesystem
directory, including failure without the path. The pinned loader uses this
filesystem search after runtime initialization. Startup-path coverage now compares
both library producers and both main linkers in wasm32/wasm64: the pinned loader
does not search rpaths before initialization, while explicit `locateFile` routing
passes all combinations (`test-wasm-startup-path.py`).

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

## Concrete audit closure

The previously listed implementation gaps are now covered: competing signature
definitions, additional element/data forms, mergeable data/debug strings, partial
data merging, imported-memory/PIC BSS initialization, wrapping, retained relocations,
link maps and tracing, diagnostics/dynamic signature policy, and advanced LTO controls.
Reproduction archives and response quoting were also included in the final option audit.

Advanced LTO features require the matching `bald-lto-worker` described in the
[README](README.md#llvm-resolution-worker). It uses LLVM's resolution API while
bald retains input selection and final linking. Without the worker, wrapped LTO
uses a functional but less optimized libLTO fallback. This dependency is explicit;
accepting a flag without executing its behavior is not used to claim parity.

Advanced-worker coverage also includes mixed native/IR definition ordering,
unused-IR internalization, constructors and named exports, empty modules, and
full/ThinLTO shared and partial output in both memory widths. Worker discovery
skips incompatible automatic candidates; explicit overrides remain strict, and
failed installations preserve the existing worker.

Native toolchain packaging now installs both linker entry points and a paired LLVM
reader/worker backend with relative runtime lookup. Package acceptance moves the
installation, removes LLVM from PATH, verifies loaded LLVM libraries come from
the package, and exercises Clang driver selection, full/ThinLTO and both memory
widths. This packages the selected LLVM runtime components; compatibility with
other compiler versions remains a separate validation task. Linux x86_64 packages are validated on
Ubuntu 24.04 and against an isolated Ubuntu 22.04/glibc 2.35 userspace. The latter
requires linker binaries, LLVM and its worker built for that older baseline.
Windows MinGW binaries and a matching Windows LLVM reader/worker pass full/ThinLTO
and relocation under Wine through both entry points. This does not establish
native Windows/MSVC or macOS packaging acceptance; those remain pending. The first hosted
attempt was rejected before runner allocation by an account billing/spending
limit; see [the attempt record](../../scripts/results/wasm-2026-09-11/native-ci-attempt.json).
An independent build of the pinned LLVM 22 SDK also passes packaging and
isolation; see [the build record](../../scripts/results/wasm-2026-09-11/native-validation.md).
The package also passes 52 links in a fresh filesystem without host LLVM,
including negative controls that remove the packaged runtime and preserve an
existing output. See the [isolation report](../../scripts/results/wasm-2026-09-11/isolated-lto.md).

Emscripten 4.0.14 is also tested with a runtime built from its exact LLVM 22
revision. Both entry points pass full/ThinLTO C, C++, native exceptions,
archive extraction and pthread/TLS workloads, including memory64. The package
passes the 52-link isolation suite with that compiler. SDK testing fixed
module-local alias targets being treated as global LTO symbols and enabled
LLVM code-generation options such as the Wasm exception model in the worker.
See the [SDK integration report](../../scripts/results/wasm-2026-09-11/emscripten-sdk-lto.md)
for the pinned source revision, measured instruction counts and remaining
performance gaps. The manually dispatched `.github/workflows/wasm.yml` automates LLVM 18
regressions, matching LLVM 22 SDK LTO, SQLite, isolation and native packaging.
It has no push, pull-request or schedule trigger.

The integration suite contains 153 tests per entry point, with a separate GC and
typed-reference extension suite in `scripts/test-wasm-gc.py`. Differential tests use
LLVM 18 and the pinned LLVM 22 SDK where flags were added later. Both pinned linkers emit
unreadable retained relocations for compressed memory64 output; that combination
is checked against bald's reader/runtime result and the reference's runtime result.
LLVM 18's retained debug relocations to discarded functions can also be invalid; bald
omits those already-tombstoned relocation records.

This closes the enumerated feature audit, not an assertion that every application,
compiler release or loader has been tested. Existing application and pthread/TLS
acceptance suites remain the regression boundary. The earlier instruction-count
baseline is in [the output-layout report](../../scripts/results/wasm-2026-09-10/output-layout.md);
current measurements are in [the closure report](../../scripts/results/wasm-2026-09-10/parity-closure.md).

Worker-inclusive full/ThinLTO instruction measurements and the advanced-LTO
validation record are in [the advanced LTO report](../../scripts/results/wasm-2026-09-10/advanced-lto.md).

Local `NO_STRIP` is an explicit retention policy: bald retains marked local
functions under GC, including stripped output and partial-to-final links.
LLD 18 and the pinned LLVM 22 instead drop the local marked function in the
minimal differential fixture. `test_local_no_strip_retention_policy` locks down
this deliberate difference; unrelated dead functions are still removed. This
also explains retained demangler dump methods in the exception workload.

Additional acceptance includes Rust 1.96.0 direct and partial WASI/core links,
and SQLite 3.50.4 through Emscripten 4.0.14 in native, debug, full-LTO and
ThinLTO modes. SQLite exercises a 10,000-row transaction, index, rollback,
aggregate and JSON query with both bald and the SDK linker.

Current-host follow-up: bitcode archive metadata is reused when a member is
selected, with definition names borrowed from that metadata. Wasmtime 48.0.2
also validates C WASI, Rust WASI and Rust core outputs from direct/partial links
with Rust 1.96.0 and 1.97.1. See [the host follow-up](../../scripts/results/wasm-2026-09-11/host-gaps.md)
for performance, Wine, older-Linux and fresh SDK extraction evidence.

Broader application acceptance now adds checksum-pinned zlib 1.3.2, Lua 5.5.1
and nlohmann/json 3.12.0. All 175 variants pass (140 bald links and 35 reference
links), with 200 runtime executions. Coverage includes both entry points,
direct/partial links, wasm32/memory64, optimized and unoptimized debug builds,
and full/ThinLTO. Zlib also runs with Clang/LLD/libLTO 18 and WASI under both
Node and Wasmtime. Lua with the installed 2023 WASI libc is unsupported at
compilation because `setjmp.h` is absent; it is not counted as passing.
The newer WASI SDK 33 resolves that boundary with compiler SJLJ support and a
small Lua portability configuration. Optimized/unoptimized direct and partial
links now pass both entry points under Node and Wasmtime; see
[the follow-up](../../scripts/results/wasm-2026-09-11/lua-wasi-sdk33.md).
See [the application report](../../scripts/results/wasm-2026-09-11/application-compatibility.md)
for reproducible inputs, the complete matrix and validation bounds.

WASI SDK 33 Lua full/ThinLTO now also passes all ten variants (eight bald and
two reference links), with twenty Node/Wasmtime executions. The shared SDK
builder and packager provide its exact LLVM revision; the partial-link driver
forwards backend selection, ThinLTO jobs and codegen options to both stages.
Full LTO needs an explicit Wasm exception model in both bald and SDK LLD.
See [the LTO record](../../scripts/results/wasm-2026-09-11/lua-wasi-sdk33-lto.md).

Further SDK 33 acceptance covers the upstream Lua 5.5.1 portable/soft suite
without its internal C test module: twenty-five variants, fifty runtime executions,
including optimized-debug and unoptimized builds.
Generated resolution testing adds 432 runtime checks and 144 duplicate-definition
controls across both widths, native/full/ThinLTO, archive orders and partial
objects exchanged with LLD. The exact SDK 33 backend also runs against glibc
2.35 and under Wine. SDK 33 has no wasm64 WASI sysroot, so its freestanding
memory64 results do not establish memory64 WASI application support. See
[the compatibility record](../../scripts/results/wasm-2026-09-11/upstream-and-stress.md).

Malformed native-object/archive checks cover both widths and output modes with
bounded resources and preservation of prior output on failure. The shared
archive reader now rejects incomplete member headers, and native-object parse
diagnostics include the input name. See [the robustness record](../../scripts/results/wasm-2026-09-11/malformed-inputs.md)
for the corpus, reference differences and regression evidence.
