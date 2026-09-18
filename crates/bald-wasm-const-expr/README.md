# bald-wasm-const-expr

Shared instruction decoding for global and element initializers, plus element
reference checking, symbol binding and index remapping. It does not validate
expression operand stacks.

The decoder accepts the same supported integer, float, SIMD, reference and GC
constant instructions as before. It records function/global/type operands once.
Binding updates those records; emission copies literal spans and rewrites only
indices. Plain function references store their index directly without allocating
a byte buffer. Complex expressions retain additional reference metadata to avoid
repeated parsing. Function-only segments retain the compact LLVM-readable form.

`global::read` scans without copying initializer bytes and records operand spans
relative to the first opcode. Existing Bald relocation patching, symbol binding,
and final/partial-link remapping continue to use those original spans. Global
and element instruction policies remain distinct: globals retain their existing
raw signed-33 heap operand handling and reject SIMD constants. Element heap
operands use the supported reference-type codec. The legacy five-byte negative
heap-operand classification is explicitly covered by differential tests.

Binary reads and integer writes reuse `bald-wasm-binary`; heap/reference types
reuse `bald-wasm-value-types`. No production dependency on wasmparser or
wasm-encoder. The previous implementation is retained only as a differential
test, benchmark and fuzz oracle for each path.

Run `cargo test -p bald-wasm-const-expr`,
`cargo bench -p bald-wasm-const-expr --bench expressions` (or `--bench globals`), or
`cargo +nightly fuzz run wasm_const_expr`. The synthetic whole-link benchmark is
`scripts/bench-wasm-elements.py`; it reuses the existing GC object builders and
checks byte equality and Node execution before timing.
