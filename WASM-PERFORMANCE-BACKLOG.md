# WebAssembly performance backlog

## Open

- Reproduce and resolve the four recorded older-Bald timing losses:
  `core-data-16mib` and `rust-collections` at one thread,
  `large-code-below` at 32 and `mostly-dead` at 48. The latter two are the
  material losses. [Original evidence](scripts/results/many-core-fixes-2026-09-17/summary.md#remaining-regressions-and-limits)
  remains open; regenerated current-build diagnostics cannot close a comparison
  whose original inputs and optimized baseline are unavailable.
- Restore the missing captured inputs and publish the full 49-workload
  scorecard. The [2026-10-16 investigation](scripts/results/wasm-readiness-2026-10-16/validation.json)
  records the missing cases and repairs to Emscripten capture preparation.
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

The [2026-10-16 investigation](scripts/results/wasm-readiness-2026-10-16/validation.json)
fixes a separate parallel ThinLTO regression from the one-shot single-arena
policy. The 34-workload diagnostic and wide-thread checks pass their
instruction/output guards without confirmed timing losses. The older-Bald
findings above remain open.

The completed 2026-09-11 queue (original proposal at
`b4031c1d:WASM-PERFORMANCE-BACKLOG.md`):

- [Results and reproduction](scripts/results/wasm-2026-09-11/backlog-results.md)
- [Exception retention analysis](scripts/results/wasm-2026-09-11/backlog-exceptions.md)
- [CI, packaging and application coverage](scripts/results/wasm-2026-09-11/followup.md)
- [Host coverage and the resolution-cache experiment](scripts/results/wasm-2026-09-11/host-gaps.md)
- [LTO metadata and sparse-memory measurements](scripts/results/wasm-2026-09-11/lto-sparse.md)

Benchmark procedure: [WASM-BENCHMARKS.md](scripts/WASM-BENCHMARKS.md).
Compatibility limits: [PARITY.md](crates/bald-wasm/PARITY.md).
