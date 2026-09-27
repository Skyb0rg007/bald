# bald-wasm-sections

Allocation-free, borrowed section framing for complete core WebAssembly
modules. Lazy archive symbol discovery and shared-library interface loading use
it; checked LEB and slice reads come from `bald-wasm-binary`.

The reader checks the header, section bounds and ordering, count encodings,
custom-section name UTF-8, start and data-count payloads, function-body
boundaries, and function/code and data counts. Section contents belong to
consumers, and function bodies are opaque: this is not a program validator.
Unknown section IDs below 128 are bounded and returned to the consumer.
Components are unsupported. Consume the iterator to the end to check
end-of-module counts.

wasmparser is a dev dependency only, used as a differential oracle.

```sh
cargo test -p bald-wasm-sections
cargo +nightly fuzz run wasm_sections -- -max_total_time=60
cargo bench -p bald-wasm-sections --bench framing
```

The benchmark measures framing alone against the previous wasmparser archive
path (including its bulk code-body skip), with four warmup pairs and 31 alternating samples, over tiny objects, many
functions, large bodies and large data sections. See the
[measurement report](../../scripts/results/wasm-2026-09-18/section-framing/README.md).
