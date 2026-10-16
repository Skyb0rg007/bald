# WebAssembly performance backlog

## Open

- Recheck the new baseline's small matched-LLVM LTO gaps on an isolated host:
  full LTO at one/eight/automatic threads and ThinLTO at one thread.
  Confirmation Bald/LLD ratios are 1.009–1.024, with no practical margin or
  multiple-comparison adjustment. These are competitive gaps, not
  before/after regressions. [Current evidence](scripts/results/wasm-corpus-2026-10-16/README.md#results)
- Extend differential, malformed-input and fuzz coverage for aliases, unordered
  relocations, segment boundaries and retired LTO objects.
- Profile new workloads before proposing more indexing or concurrency. Keep
  format-specific resolution rules and deterministic output and diagnostics.

## Historical comparisons

The four recorded older-Bald timing losses remain unresolved:
`core-data-16mib` and `rust-collections` at one thread,
`large-code-below` at 32 and `mostly-dead` at 48. The latter two are the
material losses. [Original evidence](scripts/results/many-core-fixes-2026-09-17/summary.md#remaining-regressions-and-limits)
is retained, but the original inputs and optimized baseline are unavailable.
These comparisons do not block the new current-build baseline, and regenerated
inputs cannot establish that the historical losses are fixed.

## Rejected

Read these records before retrying:

- Parallel parsing and parallel patching lost to the serial path at two
  workers on every measured workload; patching lost at every width
  ([results](scripts/results/wasm-2026-09-11/backlog-results.md#decisions-not-to-ship)).
- A packed resolution cache added instructions without consistently lowering
  peak RSS ([host gaps](scripts/results/wasm-2026-09-11/host-gaps.md)).

## Records

The [rebuilt-corpus baseline](scripts/results/wasm-corpus-2026-10-16/README.md)
replaces all 15 missing captures with maintained pinned-source recipes and
publishes the complete 49-workload, 1/8/16/automatic matrix with 12/24 rounds.
All Bald and LLD cells pass in both stages; comparator failures and the shared
host's measurement limits remain visible. Capture and SDK archives stay
external with checksums; recipes and runtime contracts stay in Git. This is a
fresh input generation, without production linker changes or historical
timing samples.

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
