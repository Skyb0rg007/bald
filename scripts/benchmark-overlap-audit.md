# Benchmark overlap audit

This is the decision register for consolidating benchmark workloads. It
concerns which workloads are needed, not runner speed or sample budgets. It was
last reviewed against main `bd067ae1` (2026-09-21). No new link timings were
collected; the [reproducer and evidence](results/benchmark-overlap-2026-09-21/README.md)
recompute the inputs to these decisions.

## Decision standard

A different application name, input hash, or runtime is not a reason to keep a
workload. A reason is a different linker operation, a production algorithm
boundary, or a recorded change that affected the cases differently. Such a
distinction justifies keeping both members of a pair; it does not prove
neither has a substitute elsewhere in the suite.

Shared input bytes and similar standings only identify candidates. They do not
show equivalent retained sections, archive extraction, hot paths, or
regression sensitivity. Matching competitive standings do not show redundant
regression detection either: a regression can leave Bald faster than a rival.

## Removed

| Workload | Evidence | Decision |
| --- | --- | --- |
| Four Wasm pairs | Consolidated before this audit. | Stay removed from the standard campaign (49 workloads, 392 cells per many-core pass). |
| RISC-V `gp-pairs-4096` | 232 comparison verdicts in five archived campaigns, including candidate/control comparisons: no losses or guard failures. Like both endpoints it has two input objects and uses indexed GP-pair lookup, and the four-file batching rule treats all three alike. No production boundary sits near 4,096 pairs. | Removed; the RISC-V corpus is 18 workloads (144 many-core cells per pass). A representative-suite decision, not proof against every mid-size regression. |

## Kept

| Pair or group | Evidence | Decision |
| --- | --- | --- |
| ELF `shared-dso`, `shared-registry`, `generated-api-server` | About 400, 32,768, and 524,288 exported functions. Dynamic-symbol handling switches at 4,096 and global-record handling at 262,144, so the two larger exporters straddle a real boundary. | Keep all three scale regimes. |
| `generated-api-server` / `generated-api-consumer` | Export construction versus import resolution, PLT/GOT, dynamic relocations, data and TLS imports. | Keep both. |
| ELF `archive-100` / showcase `archive-service` | Direct references to independent members versus a 16,384-member chain discovered through new undefined symbols. Equal extraction percentage is not equal resolution work. | Keep both. |
| `archive-01` / `vendor-sdk-consumer` | Same sparse-extraction family at 1,200 versus 65,536 members. | Scale justification only; neither a proven duplicate nor proven essential. |
| Wasm `core-many-small` / `core-archive-100pct` | Same members, eager versus lazy archive loading. | Keep the loading-path control. |
| Wasm `core-dense` / `dense`; `core-many-small` / `many-small` | Input totals of 160,405 / 1,318,348 and 24,629 / 686,516 bytes straddle the 262,144-byte eager parallel-parsing threshold. | Keep serial and parallel parsing regimes. |
| Wasm regular / thin archives | Embedded versus external members. The 09-16 many-core campaign found two thin-archive losses to LLD at 96 threads. | Keep thin-archive coverage. |
| Wasm dense / mostly-dead | Different traversal and retained output. A 09-14 change cut instructions on both but left a confirmed eight-worker mostly-dead slowdown. | Keep live and dead graph regimes. |
| Wasm `core-gc-heavy` / `mostly-dead` | Candidate 30 at 48 workers: mostly-dead confirmed 7.95%/5.06% slowdowns; core-gc-heavy inconclusive. | Keep the larger case. |
| Wasm `core-archive-25pct` | Candidate 48 at four workers: confirmed 6.20%/2.42% slowdowns while the 1% and 100% endpoints were inconclusive. | Keep the middle density. |
| Wasm 1 MiB / 16 MiB data | In a 09-14 screen, one-worker 16 MiB time moved 22.096 to 13.647 ms while 1 MiB moved 2.290 to 2.309 ms (screen medians). | Keep both sizes. |
| Wasm `core-shared-memory` / `shared-memory` | Candidate 46 automatic mode flagged core-shared-memory instructions at 1.0476 in primary only; the data/atomic case stayed near 1.0016. | Keep pending a controlled noise check. |
| RISC-V `gp-pairs-512` / `gp-pairs-16384` | 09-15 qualification found small-case regressions; 09-16 exposed a large-case loss to Mold at 96 threads. | Keep both endpoints. |
| RISC-V normal relaxation / `--no-relax-gp` | A 09-17 candidate's only instruction flags were on the disabled-GP control, at five widths (1.033 to 1.057). | Keep the control. |
| RISC-V 64 / 256 C objects | On 09-17, `c-64-gc` measured 1.013 instructions while automatic `c-256-gc` measured 1.0305, over the 1.03 guard. | Keep both sizes. |
| RISC-V `archive-256-25pct` | Rejected candidate 39 flagged instructions at 48 workers in both passes (1.212 / 1.316) and at 96 in confirmation. | Keep. Intermediate archive densities are not generally removable. |
| Large C++ fresh / reused outputs | The 09-20 Clang comparison reversed from a win with a fresh output to a loss with an existing output inode. | Keep both output modes. |
| Large C++ / captured Rust applications | Large C++ GC-off, dynamic-export, and debug/merge-string links exposed losses the captured suite missed. | Keep the large-C++ group. |

## Open candidates

`rga_fzf` and `rga_preproc` versus `rga` (all in `ripgrep-all`) have the
highest input overlap in the captured corpus. Overlap is shared bytes over
union bytes of resolved `.o`, `.a`, `.rlib`, and `.bc` content hashes, weighted
by file size, from
[the ext4 qualification report](results/ext4-qualification-2026-09-20/mold-primary.json.gz):

| Pair | Shared / union input bytes |
| --- | ---: |
| `rga` / `rga_fzf` | 99.26% |
| `rga_fzf` / `rga_preproc` | 98.57% |
| `rga` / `rga_preproc` | 98.33% |

All three are non-LTO Rust with section GC and near-identical linker switches;
outputs are about 89.3, 76.3, and 93.6 MB. The fourth sibling, `rga_fzf_open`
(23.1 MB output), is not a candidate. Before removing the two siblings,
compare retained section and relocation counts, phase costs, and
candidate/control response against `rga` over representative source changes.
If they show no distinct mechanism or response, keep `rga` and
`rga_fzf_open`. The captured inputs are external, so this replay has not been
run.

Do not delete applications by a byte-overlap cutoff. The 95.51% overlap
between `iperf3` and `jq` ignores their different DSO dependencies (iperf3
links SSL/crypto); object and archive overlap excludes DSOs, and shared runtime
libraries can dominate the score.

Unresolved either way: ELF `archive-25`, sparse vendor-SDK scale, full-LTO
integration cases, and the remaining captured applications. No two captured
rows have identical resolved-input multisets, but that alone does not justify
every timing row. The remaining suite is not claimed to be irreducible.

## Sources

Mechanisms:

- [Symbol thresholds](../crates/bald-performance-policy/src/symbols.rs) and
  [global-record dispatch](../crates/bald-layout-assign/src/lib.rs).
- [Wasm eager parsing threshold](../crates/bald-wasm-inputs/src/inputs.rs).
- [RISC-V GP-pair lookup and batching](../crates/bald-layout-relax/src/lib.rs).
- Generators: [showcase](bench-linker-showcase.py), [ELF](bench-setup.sh),
  [Wasm](prepare-wasm-benchmarks.py), [RISC-V](prepare-riscv-benchmarks.py).

Recorded evidence:

- [Wasm differential responses](results/wasm-2026-09-14/wild-all-workloads.md).
- [Small RISC-V regressions](results/reuse-2026-09-15/summary.md).
- [Many-core losses](results/many-core-2026-09-16/summary.md).
- [RISC-V candidate rejections](results/many-core-fixes-2026-09-17/TRIALS.md).
- [Large-C++ coverage and output-reuse reversal](results/article-gap-diagnosis-2026-09-20/README.md).
