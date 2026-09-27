# bald-wasm-const-expr

Decoding for global and element initializers, plus element reference checking,
symbol binding and index remapping. It does not validate operand stacks.

The decoder accepts integer, float, SIMD, reference and GC constant
instructions and records each function, global and type operand once. Binding
updates those records; emission copies literal spans and rewrites only the
indices. Plain function references are stored as bare indices. Function-only
segments keep the compact LLVM-readable form.

`global::read` scans without copying and records operand spans relative to the
first opcode; relocation patching, binding and remapping use those spans.
Global and element policies differ: globals keep raw signed-33 heap operands
and reject SIMD constants, while element heap operands use the reference-type
codec. Differential tests cover the legacy five-byte negative heap-operand
case.

Binary reads and integer writes use `bald-wasm-binary`; heap and reference
types use `bald-wasm-value-types`. wasmparser and wasm-encoder are dev
dependencies only: the previous implementation is kept as a differential test,
benchmark and fuzz oracle.

```sh
cargo test -p bald-wasm-const-expr
cargo bench -p bald-wasm-const-expr --bench expressions   # or --bench globals
cargo +nightly fuzz run wasm_const_expr
```

`scripts/bench-wasm-elements.py` is the synthetic whole-link benchmark. It
builds GC objects, checks byte equality and Node execution, then times links.
