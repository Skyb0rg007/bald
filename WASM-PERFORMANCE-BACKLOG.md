# WebAssembly performance work

The 2026-09-11 queue is complete. Its implementation and experiment results are
in [the measurement report](scripts/results/wasm-2026-09-11/backlog-results.md).
The original 26-item proposal is retained in Git at
`ae14da40:WASM-PERFORMANCE-BACKLOG.md`.

The completed work includes initializer and segment indexing, resolution
memoization, borrowed import/output data, partial-link storage reuse, LTO
measurements and shared benchmark helpers. Parallel parsing, parallel patching
and additional speculative caches were evaluated and rejected where their costs
outweighed measured gains.

## Continuing work

- Expand representative application and mostly-dead-input coverage; measure
  instructions, output size and repeated peak RSS alongside elapsed time.
- Extend differential, malformed-input and fuzz coverage for aliases, unordered
  relocations, segment boundaries and retired LTO objects.
- Profile new workloads before proposing more indexing or concurrency. Preserve
  format-specific resolution rules and deterministic output and diagnostics.

## Measurement records

- [Initial results and reproduction](scripts/results/wasm-2026-09-11/backlog-results.md)
- [Exception retention analysis](scripts/results/wasm-2026-09-11/backlog-exceptions.md)
- [CI, packaging and application coverage](scripts/results/wasm-2026-09-11/followup.md)
- [Host coverage and rejected sparse-cache experiment](scripts/results/wasm-2026-09-11/host-gaps.md)
- [LTO metadata and sparse-memory measurements](scripts/results/wasm-2026-09-11/lto-sparse.md)

Current compatibility limits are maintained in [PARITY.md](crates/bald-wasm/PARITY.md).
