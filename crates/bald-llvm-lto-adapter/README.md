# LLVM LTO adapter

Discovers the shared C++ LTO helper and builds requests for synchronous,
in-process compilation. Ordinary builds select the runtime and helper
automatically. `cargo build` builds and embeds a helper against the installed
LLVM SDK; when no external helper matches, discovery materializes the embedded
helper in a private cache. For a different LLVM SDK or packaging, build a separate
helper with `cargo run --locked -p bald-lto-build --` (or an installed
`bald-lto-build`).
[LTO.md](../bald-wasm/LTO.md) covers discovery order and packaging.
`--lto-adapter=PATH` or `BALD_LTO_ADAPTER` remains an advanced override for
helper development and troubleshooting; see [advanced overrides](../bald-wasm/LTO.md#advanced-overrides).

The helper and libLTO must return the same LLVM-owned version-string address,
not just matching version text, which detects two copies of the LLVM runtime.
Successfully configured libraries stay loaded because LLVM keeps global
registrations pointing into them.

`bald-llvm-lto-core` sets process-global backend arguments once per runtime.
Later sessions must pass identical arguments or get an error; optimization
level and scheduling are per request. Entry into LLVM is serialized across
sessions; LLVM's internal parallelism stays enabled.

Native and Wasm ThinLTO share a cache namespace keyed on the helper and loaded
LLVM image contents, backend arguments, optimization and code-generation
levels, PIC, thread count and partition count. LLVM's module key covers
bitcode, resolutions and imports. Library fingerprints are computed lazily once
per compiler session, so installed libraries must not change while in use.
