# PE/Wasm candidate 5 verification

All **22 supplementary reference checks pass** on immutable candidate 5,
SHA-256 `82588e4b42314588bdf3d3fa262d39b73a25d3169efa674ad220fdcef61a8a8b`:

- 16 CRT inference cases match LLD 23 warning selection and text, including explicit entry/subsystem overrides and narrow/wide main combinations.
- Six ARM64 import-thunk cases match LLD 23 start addresses with zero, one or two CFG-marked thunks, with CFG enabled and disabled.

The root-owned candidate 5 run also passes all four assigned regressions:
PEARM64-06/13, PERUN-01 (including Wine execution), and WASMFEAT-01.
Its four transcripts are preserved here. The original `pe-cfg256` workload
retains exact byte equality: CFG aligns its single containing chunk;
interior exported labels are not each required to be 16-byte aligned.

Source governance passes for 1,162 first-party crates: crate-size limits,
path attributes and wildcard imports. All 15 owned Rust files pass formatting.
Root owns the central package tests, Clippy and final source qualification.
The Open53 campaign has 10 distinct agents (root accounting); this replay
uses one assigned worker. Supplementary and overlapping checks do not
increase the selected bug count or establish performance acceptance.

[The receipt](pe-wasm-reference-validation.json) binds the binary, reference,
source digests, primary transcripts and every archived file hash.
[The archive](pe-wasm-reference-logs.tar.gz) retains fixtures, captured
reference expectations, the replay runner, outputs and governance logs.
