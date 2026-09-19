# LLVM LTO adapter

This crate discovers the shared C++ adapter and builds requests for synchronous,
in-process compilation. `--lto-adapter` and `BALD_LTO_ADAPTER` select the shared
library. Build it with `scripts/build-lto-adapter.py`.

The adapter and libLTO must return the same LLVM-owned version-string address,
in addition to compatible version text. This detects separate runtime copies
even when their version strings match. Successfully configured libraries stay
loaded because LLVM keeps global registrations pointing into them.

`bald-llvm-lto-core` configures process-global backend arguments once per runtime.
Subsequent sessions must supply identical arguments. Conflicts return an error;
optimization level and scheduling are supplied per request. LLVM entry is
serialized across sessions, while LLVM's internal parallel tasks remain enabled.

Native and Wasm ThinLTO share a cache namespace covering helper and loaded LLVM
image contents, backend arguments, optimization/code-generation levels, PIC,
thread count, and partition count. LLVM's module cache key covers bitcode,
resolutions, and imports. Library fingerprints are computed lazily and reused
within a compiler session; installed libraries must remain unchanged while used.
