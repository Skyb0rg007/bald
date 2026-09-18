# bald-wasm-value-types

A direct codec for Bald's packed scalar, reference and global types. Numeric/SIMD
values, nullable abstract references, non-null references and concrete type
indices are decoded without allocating or constructing wasmparser/wasm-encoder
objects. Writing uses the existing canonical signed LEB encoder.

The low byte is the canonical value opcode, bit 8 stores global mutability, and
bits 9 and above store heap type + 64 for explicit references. Nullable abstract
references normalize to their one-byte abbreviation. Concrete indices must be
below 1,000,000. Noncanonical positive LEB padding is accepted up to five bytes;
abstract heap opcodes cannot be padded. Shared, exact and continuation references
remain unsupported, matching Bald's previous codec. Error messages and cursor
positions after errors are not a compatibility guarantee.

The crate also owns packed-value writing, index lookup, remapping and bounds
checks. Remapping rejects out-of-range destination indices before packing them.
Recursive groups, subtype checking and cross-object type identity remain in
bald-wasm-types, which reexports this codec for existing consumers. This does not
replace every upstream ValType/RefType use, including recursive-group parsing.

wasmparser and wasm-encoder are dev dependencies only. The differential oracle in
tests/support is the previous production implementation, retained for regression
tests, fuzzing and benchmarks.

    cargo test -p bald-wasm-value-types -p bald-wasm-types
    cargo +nightly fuzz run wasm_values -- -max_total_time=60
    cargo bench -p bald-wasm-value-types --bench values

[Measurements](../../scripts/results/wasm-2026-09-18/value-types/README.md) separate
the codec benchmark from complete application links.
