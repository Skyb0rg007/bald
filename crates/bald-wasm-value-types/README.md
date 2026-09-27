# bald-wasm-value-types

Codec for bald's packed scalar, reference and global types. It decodes
numeric/SIMD values, nullable abstract references, non-null references and
concrete type indices without allocating, and writes with the canonical signed
LEB encoder. It also owns packed-value index lookup, remapping and bounds
checks; remapping rejects out-of-range destination indices before packing.

Packing: the low byte is the canonical value opcode, bit 8 is global
mutability, and bits 9 and up hold heap type + 64 for explicit references.
Nullable abstract references normalize to their one-byte abbreviation.
Concrete indices must be below 1,000,000. Positive LEBs may be padded to five
bytes; abstract heap opcodes may not. Shared, exact and continuation references
are unsupported. Error messages and post-error cursor positions are not stable.

Recursive groups live in `bald-wasm-rec-types`; subtype checks and
cross-object type identity live in `bald-wasm-type-check` and
`bald-wasm-types`.

wasmparser and wasm-encoder are dev dependencies only. The oracle in
`tests/support` is the previous implementation, kept for differential tests,
fuzzing and benchmarks.

```sh
cargo test -p bald-wasm-value-types -p bald-wasm-types
cargo +nightly fuzz run wasm_values -- -max_total_time=60
cargo bench -p bald-wasm-value-types --bench values
```

[Measurements](../../scripts/results/wasm-2026-09-18/value-types/README.md)
report the codec benchmark and whole application links separately.
