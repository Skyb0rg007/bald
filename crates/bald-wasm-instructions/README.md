# bald-wasm-instructions

Function-body scanning for the linker. `scan` reads locals and instructions and
reports the original byte spans of type, `ref.func`, runtime data, runtime
element and `table.init` table operands. `bald-wasm-code-relocs` does the
symbol and segment bounds checks, relocation matching and overlap checks.

Flat bodies need no allocation; nested control frames use a stack. Branch and
catch tables are skipped without building operand vectors. Reads use
`bald-wasm-binary` and the packed value codec from `bald-wasm-value-types`.

The opcode table covers scalar, memory32/memory64, multi-memory, SIMD, relaxed
SIMD, atomics, bulk memory, reference, GC and exception encodings. Type-bearing
descriptor, continuation and shared-atomic instructions are rejected; some
abstract descriptor operations and non-type-bearing shared/continuation
operations are accepted. Local reference encodings accept a broader grammar.
The SIMD range table matches wasmparser 0.258.0; differential tests cover every
subopcode through 512, including reserved gaps. Shared and exact heap
encodings use a two-s33 cast-operand walk so acceptance and relocation offsets
stay stable.

This is not a validator. It checks control frames, limits and immediates but
not operand stacks, branch targets or lane indices, and does not require a
final `end`. Instruction validation belongs to external runtime tests.

The previous wasmparser/wasm-encoder operand walk is a dev-only oracle.

```sh
cargo test -p bald-wasm-instructions
cargo bench -p bald-wasm-instructions --bench scan
cargo +nightly fuzz run wasm_instructions
```

For instruction-heavy whole links, run
`scripts/bench-wasm-elements.py --workload instructions`; it checks byte
equality and Node execution before timing.
