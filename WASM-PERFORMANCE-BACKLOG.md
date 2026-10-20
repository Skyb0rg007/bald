# WebAssembly performance backlog

## Open

- Extend differential, malformed-input and fuzz coverage for aliases, unordered
  relocations, segment boundaries and retired LTO objects.
- Profile new workloads before proposing more indexing or concurrency. Keep
  format-specific resolution rules and deterministic output and diagnostics.

## Correctness memory costs recovered (2026-10-20)

The [matched follow-up](scripts/results/correctness-open-followups-2026-10-20/README.md)
reduces the 14,966-name fixture's peak RSS by 6.1 MiB at one/four workers and
serial debug retained-relocation RSS by 1.9 MiB, returning the latter to the
historical pre-fix range. Names encode directly into the final buffer; retained
relocations release maps and intermediate buffers earlier. Output bytes match.
No selected serial instruction increase exceeds 0.2%; noisy controls leave
wall-time parity unqualified. The earlier measurements remain historical evidence.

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

The [display-name follow-up](scripts/results/wasm-backlog-verification-2026-10-20/README.md)
keeps the LLVM demangler's owned string for ordinary names, removing an
extra allocation and copy. The 14,966-name fixture executes 3.13% fewer
software-counted instructions with byte-identical output. Raw/stripped
controls change by about 0.01%. The fixed 24-round timing diagnostic and
its A/A controls are inconclusive; no wall-time or RSS recovery is claimed.

The [2026-10-20 retained-relocation recovery](scripts/results/wasm-retained-perf-2026-10-20/README.md)
reuses dense layout values, lazily indexes extra aliases, skips empty COMDAT
bookkeeping and caches global sort keys. Both affected workloads now execute
fewer software-counted instructions than before the correctness fixes. Two
fixed 24-round release diagnostics lower dense retained-relocation medians
12–13% and full-debug medians 5–8% against the corrected build. One
four-worker repeat is inconclusive, and shared-host A/A controls do not qualify
1% timing parity. Outputs are byte-identical to the corrected build; the
remaining memory costs stay open above.

The [2026-10-16 LTO follow-up](scripts/results/wasm-lto-wins-2026-10-16/README.md)
addresses the eight slower/inconclusive matched-LLVM settings with direct LLVM
v4 symbol tables, isolated allocator hosts, deferred parallel object callbacks
and capability-probed frontend startup relocations. The full 49-workload
matrix records 195 LLD wins, no losses and one inconclusive cell. A separately
specified fixed 48/96-round automatic-ThinLTO follow-up confirms that last
setting in both passes. All eight original LTO gaps have independent win
evidence; the full-grid classification is preserved unchanged. Outputs are
byte-identical and inclusive instruction guards pass. Serial RSS increases
roughly 11–13 MiB; parallel ThinLTO RSS falls roughly 5–7 MiB. Shared-host and
historical-baseline limits remain explicit. The concurrent incremental-relink
merge has separate runtime/counter validation, without pooling its samples
with the standard scorecard.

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
