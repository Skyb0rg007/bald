# bald-wasm-const-expr

Linker-owned element initializer decoding, reference checking, symbol binding,
and index remapping. This replaces the former `bald-wasm-types::elements` path;
it does not parse global initializers or validate expression operand stacks.

The decoder accepts the same supported integer, float, SIMD, reference and GC
constant instructions as before. It records function/global/type operands once.
Binding updates those records; emission copies literal spans and rewrites only
indices. Plain function references store their index directly without allocating
a byte buffer. Complex expressions retain additional reference metadata to avoid
repeated parsing. Function-only segments retain the compact LLVM-readable form.

Binary reads and integer writes reuse `bald-wasm-binary`; heap/reference types
reuse `bald-wasm-value-types`. No production dependency on wasmparser or
wasm-encoder. The previous implementation is retained only as a differential
test, benchmark and fuzz oracle.

Run `cargo test -p bald-wasm-const-expr`,
`cargo bench -p bald-wasm-const-expr --bench expressions`, or
`cargo +nightly fuzz run wasm_const_expr`. The synthetic whole-link benchmark is
`scripts/bench-wasm-elements.py`; it reuses the existing GC object builders and
checks byte equality and Node execution before timing.
