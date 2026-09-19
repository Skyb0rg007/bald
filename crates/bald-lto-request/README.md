# In-process LTO binary interface

Rust encodes, validates, and decodes the binary requests. The bridge loads
bitcode with `bald_lto_inputs_create`, then owns the opaque LLVM input handle
until `bald_lto_inputs_destroy`. The original bitcode stays borrowed for that
whole lifetime. LLVM metadata is copied into Rust during synchronous inspection;
LLVM object layouts never cross the boundary.

Rust matches named or ordered resolutions to LLVM's exact symbol order. For
native COMDATs it selects the modules needing probes, configures and runs those
compilations, collects objects, and calls the existing COFF selector directly.
Rust then requests LLVM body removal and refreshes the metadata before computing
final resolutions. A consumed input handle cannot be compiled or inspected again;
Rust drops it on both success and failure. Selector panics become errors.

`bald_lto_run_configured` receives a typed request with ordered resolution bytes
and a live input handle. C++ adapts settings to LLVM, runs optimization and code
generation, and emits objects or errors synchronously. The C++ adapter does not
parse the binary protocol, match symbol names, or orchestrate probe compilations.
LLVM reports emitted module indexes through serialized callbacks, including
notifications from ThinLTO worker threads. Rust tracks those indexes and writes
missing companion files, maps skipped-input paths, and creates their directories.
LLVM serializes the distributed skip marker to bytes; Rust writes it to disk.
LLVM's backends still emit the actual per-module summary indexes.

All integers are unsigned little-endian. Strings/blobs use a u32 byte length;
vectors use a u32 element count. Layout:

- Eight-byte magic `BLDLTO\0\0`.
- Five u32 fields: flags, optimization, codegen optimization, threads, partitions.
- Eight strings: temps, linked objects, cache, cache policy, old prefix,
  new prefix, native prefix, suffix replacement.
- Four string vectors: skipped modules, native definitions, externally required
  symbols, and runtime-interposable symbols.
- Module vector: identifier string, resolution tag (u8), resolutions.

Resolution tag 0 is a vector of name-string/resolution-byte pairs; tag 1 is an
ordered raw blob. Resolution bits retain LLVM's existing five meanings.
Flag bits 1–8 are process lifetime, PIC, disable verifier, debug pass manager,
index only, emit indexes, emit imports, and native resolution mode. Bit 0 is
reserved. Native mode remains explicit for an empty native-definition list.

There are no file paths/ranges for input bitcode or serialized output records.
Object bytes go directly to the callback. The backend manifest selects
libLTO and the matching shared helper. All production compilation uses the
resolution API; no separate full-LTO C-API generator remains.
