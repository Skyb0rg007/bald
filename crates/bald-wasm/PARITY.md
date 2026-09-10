# WebAssembly linker parity

The goal is wasm-ld feature parity. Static wasm32 support is a completed milestone,
not the definition of full parity. This file tracks the remaining substantial
work; accepting a flag without implementing its behavior does not close a gap.

| Area | Current state | Remaining work |
| --- | --- | --- |
| Static wasm32 | C/C++, Rust, WASI and Emscripten runtime cases pass | Broader application compatibility and diagnostics |
| Tables | Import/export, table base, growable function tables | Multiple and arbitrary tables, full element-segment remapping |
| Undefined symbols | Report, ignore/trap, explicit import and allow-list policies | Warning-mode parity and signature-mismatch stubs |
| Runtime symbol imports | PIC data via mutable GOT.mem imports; absolute references rejected | Full dynamic relocation and loader metadata |
| Output compression | Code LEB padding removal, body lengths and custom function offsets remapped | Additional output-size optimizations |
| LTO | Shared full/ThinLTO, cache and backend options | Additional wasm-ld tuning flags and SDK-version coverage |
| Memory64 | Not implemented | 64-bit layout, relocations, memory/global ABI and runtime tests |
| Shared memory | Passive output segments, atomic once-only startup, concurrent worker tests | Broader pthread application and SDK coverage; Segment merging and BSS output-size optimization |
| TLS | Static and per-thread TLS, allocation metadata, retained templates and __wasm_init_tls | Dynamic-library TLS relocations and broader runtime coverage |
| Shared libraries | Not implemented | dylink.0, imported bases, dynamic relocations, dependencies and runtime loading |
| Relocatable output | Not implemented | Re-emitted linking symbols, COMDATs, relocations and partial-link tests |
| Modern reference types | Basic function/reference value types | GC/typed-reference types and related index spaces |
| Metadata | DWARF, function names, producers and custom sections | Complete name subsections and advanced debug relocation coverage |

## Current validation

The integration suite compares applicable cases with system LLD. It separately
checks expected behavior where that version has a known limitation, including
common-symbol metadata, single-thread TLS, named-section retention and custom
function-offset metadata after compression. The latter fixture is also validated
with uncompressed LLD output.

Real-toolchain checks cover C WASI libc, two Rust targets and Emscripten C, EM_JS,
C++ standard-library use, native exceptions and pthread TLS. These are acceptance workloads,
not proof that every project or compiler version is supported.

Next dependency-heavy milestones are 64-bit layout and dynamic-library support.
Dynamic-library and relocatable-output work must retain their own round-trip/runtime acceptance tests rather than rely on flag parsing.
