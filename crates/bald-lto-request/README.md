# In-process LTO binary interface

Binary requests sent to the shared C++ LTO helper. LLVM object layouts never
cross the boundary.

## Input handles

`bald_lto_inputs_create` returns an opaque LLVM input handle that borrows the
bitcode until `bald_lto_inputs_destroy`. A consumed handle cannot be compiled
or inspected again; Rust drops it on success and on failure.

## Division of work

Rust matches named or ordered resolutions to LLVM's symbol order. For native
COMDATs it picks the modules that need probe compilations, runs them, and
passes the objects to the COFF selector. It then asks LLVM to remove rejected
bodies and refreshes the metadata before computing final resolutions. Selector
panics become errors.

`bald_lto_run_configured` takes a typed request and a live input handle; C++
only maps settings onto LLVM and runs it, without parsing the protocol,
matching names or orchestrating probes. LLVM reports emitted module indexes
through serialized callbacks, including from ThinLTO worker threads; Rust
writes missing companion files and skip markers. Object bytes go straight to
the callback. The libLTO C API (`bald-llvm-lto-capi`) is used only for Mach-O
toolchains without a matching helper.

## Wire format

Integers are unsigned little-endian. Strings and blobs have a u32 byte length;
vectors have a u32 element count.

1. Magic `BLDLTO\0\0` (eight bytes).
2. Five u32 fields: flags, optimization level, code-generation level, threads,
   partitions.
3. Eight strings: temps, linked objects, cache, cache policy, old prefix, new
   prefix, native prefix, suffix replacement.
4. Four string vectors: skipped modules, native definitions, externally
   required symbols, runtime-interposable symbols.
5. Module vector: identifier string, resolution tag (u8), resolutions.

Resolution tag 0 is a vector of name-string/resolution-byte pairs; tag 1 is an
ordered raw blob. Resolution bytes use LLVM's five resolution bits.

Flag bits 1–8: process lifetime, PIC, disable verifier, debug pass manager,
index only, emit indexes, emit imports, native resolution mode. Bit 0 is
reserved. Native mode is signalled explicitly, even with an empty
native-definition list.
