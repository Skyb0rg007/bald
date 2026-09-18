# bald-wasm-instructions

Function-body encoding scanning for the linker. `scan` reads locals and
instructions and reports original byte spans for type, ref.func, runtime data,
runtime element and table.init table operands. `bald-wasm-code-relocs` retains
symbol/segment bounds checks, relocation matching and overlap checks.

The scanner replaces wasmparser Operator construction, generic wasm-encoder
reencoding to count type references, and the subsequent instruction reread.
It reuses `bald-wasm-binary` and the existing packed value codec. Flat bodies
need no scanner allocation; nested control frames use a stack. Branch and catch
tables are consumed without constructing operand vectors.

The opcode catalogue includes scalar, memory32/memory64, multi-memory, SIMD,
relaxed SIMD, atomics, bulk memory, references, GC and exception encodings.
Unsupported type-bearing descriptor, continuation and shared-atomic instructions
retain the previous rejection policy. Some abstract descriptor operations and
non-type-bearing shared/continuation operations were already accepted and stay
accepted. Local reference encodings retain their broader existing grammar.
The SIMD range table was reviewed against the pinned 0.258.0 instruction table;
differential tests cover every subopcode through 512, including reserved holes.

This is not a full WebAssembly validator. It preserves the previous decoder's
control-frame checks, limits and immediate checks but does not validate operand
stacks, branch targets, lane indices or require a final end instruction. Existing
instruction validation belongs to external runtime tests. The unusual two-s33
cast-operand walk is retained for shared/exact heap encodings so existing
acceptance and relocation offsets do not change.

The previous wasmparser/wasm-encoder operand walk is a development-only oracle.
Run `cargo test -p bald-wasm-instructions`,
`cargo bench -p bald-wasm-instructions --bench scan`, or
`cargo +nightly fuzz run wasm_instructions`. For valid instruction-heavy whole
links, use `scripts/bench-wasm-elements.py --workload instructions`; it reuses
existing GC object fixtures and checks byte equality and Node execution.
