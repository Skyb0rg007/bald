# WebAssembly performance backlog

## Open

- Add representative application and mostly-dead-input workloads. Measure
  instructions, output size and repeated peak RSS alongside elapsed time.
- Extend differential, malformed-input and fuzz coverage for aliases, unordered
  relocations, segment boundaries and retired LTO objects.
- Profile new workloads before proposing more indexing or concurrency. Keep
  format-specific resolution rules and deterministic output and diagnostics.

## Rejected

Read these records before retrying:

- Parallel parsing and parallel patching lost to the serial path at two
  workers on every measured workload; patching lost at every width
  ([results](scripts/results/wasm-2026-09-11/backlog-results.md#decisions-not-to-ship)).
- A packed resolution cache added instructions without consistently lowering
  peak RSS ([host gaps](scripts/results/wasm-2026-09-11/host-gaps.md)).

## Records

The completed 2026-09-11 queue (original proposal at
`332dbae3:WASM-PERFORMANCE-BACKLOG.md`):

- [Results and reproduction](scripts/results/wasm-2026-09-11/backlog-results.md)
- [Exception retention analysis](scripts/results/wasm-2026-09-11/backlog-exceptions.md)
- [CI, packaging and application coverage](scripts/results/wasm-2026-09-11/followup.md)
- [Host coverage and the resolution-cache experiment](scripts/results/wasm-2026-09-11/host-gaps.md)
- [LTO metadata and sparse-memory measurements](scripts/results/wasm-2026-09-11/lto-sparse.md)

Benchmark procedure: [WASM-BENCHMARKS.md](scripts/WASM-BENCHMARKS.md).
Compatibility limits: [PARITY.md](crates/bald-wasm/PARITY.md).
