# bald-wasm-sections

Allocation-free, borrowed section framing for complete core WebAssembly modules.
Used by lazy archive symbol discovery and shared-library interface loading.

The reader checks the header, section bounds and ordering, count encodings,
custom-name UTF-8, start/data-count scalar payloads, function-body boundaries,
function/code counts and data counts. Section item contents belong to consumers.
Function bodies are opaque; this is not a program validator. Unknown section IDs
below 128 are bounded and returned for consumer-specific policy. Components are
unsupported. Consume the iterator to completion to check end-of-module counts.

This replaces the general Parser/Payload machinery on those paths. It reuses
bald-wasm-binary's existing checked LEB and slice reader. It does not replace
wasmparser's type/interface readers or instruction decoder; wasmparser is only a
dev dependency of this crate, used as a differential oracle.

Validation:

    cargo test -p bald-wasm-sections
    cargo +nightly fuzz run wasm_sections -- -max_total_time=60

The benchmark compares against the previous production archive path, including
its bulk code-body skip, with four warmup pairs and 31 alternating-order samples:

    cargo bench -p bald-wasm-sections --bench framing

It measures framing alone, not symbol processing or complete links. The fixtures
include tiny objects, many functions, large bodies and large data sections.
See the [measurement report](../../scripts/results/wasm-2026-09-18/section-framing/README.md).
