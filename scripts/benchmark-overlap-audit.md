# Benchmark overlap audit

Reviewed against main `22830566`, on `consolidate-wasm-benchmarks`.
This audit concerns the marginal coverage of workloads, not runner speed or
sample budgets. The four previously consolidated Wasm pairs remain removed
from the standard campaign. Follow-up work removed RISC-V `gp-pairs-4096`,
retaining its 512/16,384 endpoints: 18 required workloads instead of 19.
The evidence below supports retaining several other consolidation candidates.

## Decision standard

A different application name, input hash, or runtime is not sufficient reason
to keep a benchmark. A useful distinction is a different linker operation,
a production algorithm boundary, or a recorded change that affected the cases
differently. Such a distinction justifies retaining both members of a proposed
pair; it does not prove that neither has a replacement elsewhere in the suite.

Shared input bytes and similar standings identify candidates. They do not prove
equivalent retained sections, archive extraction, hot paths, or sensitivity to
regressions. No new link timings were collected for this audit.

## Cases with concrete reasons to remain separate

| Suspected overlap | Evidence | Decision |
| --- | --- | --- |
| ELF `shared-dso`, `shared-registry`, `generated-api-server` | Approximately 400, 32,768 and 524,288 exported functions. Production switches dynamic-symbol handling at 4,096 and global-record handling at 262,144. The medium and giant exporters use the same generator but straddle a real implementation boundary. | Keep these scale regimes. Retract the earlier suggestion that the two larger exporters are merely redundant sizes. |
| `generated-api-server` / `generated-api-consumer` | Export construction versus lookup/import resolution, PLT/GOT, dynamic relocations, data and TLS imports. | Keep both. |
| ELF `archive-100` / showcase `archive-service` | The former root references independent members directly; the latter discovers a chain of 16,384 members through newly introduced undefined symbols. Equal final extraction percentage does not imply equal archive-resolution work. | Keep both shapes. |
| `archive-01` / `vendor-sdk-consumer` | Same sparse-extraction family, but a 1,200-member versus 65,536-member index. | Scale justification only; unique regression sensitivity is not established. Do not call this a proven duplicate or a proven essential extra case. |
| Wasm `core-many-small` / `core-archive-100pct` | The same member objects are supplied eagerly versus through lazy archive extraction. | Keep the loading-path control. |
| Wasm regular / thin archives | Embedded archive members versus external member files. The September 16 many-core campaign found two thin-archive losses to LLD at 96 threads. | Keep thin-archive coverage; regular archives do not replace it. |
| Wasm dense / mostly-dead | Traversal and retained-output work differ. The September 14 change reduced instructions on both yet left a confirmed eight-worker mostly-dead slowdown. | Keep live/dead graph regimes. |
| Wasm 1 MiB / 16 MiB data | In the September 14 screen, one-worker 16 MiB time changed from 22.096 to 13.647 ms while 1 MiB changed from 2.290 to 2.309 ms. These are screen medians, not a new significance claim. | Historical evidence against substituting one size for the other. |
| RISC-V `gp-pairs-512` / `gp-pairs-16384` | September 15 qualification found small-case regressions; September 16 independently exposed a giant-case loss against Mold at 96 threads. | Keep small and large regimes. The intermediate 4,096 size was removed after the follow-up audit below. |
| RISC-V normal relaxation / `--no-relax-gp` | A September 17 candidate's only full-matrix instruction flags were the disabled-GP control, at five widths (ratios 1.033–1.057). | Keep the control: it caught a cost hidden by normal-mode improvements. |
| RISC-V 64 / 256 C objects | September 17 recorded `c-64-gc` at 1.013 instructions while automatic `c-256-gc` was 1.0305, beyond the 1.03 guard. | Keep both sizes; this is observed differential sensitivity. |
| Large C++ fresh / reused outputs | The September 20 Clang comparison reversed from a Bald win on fresh output to a loss with an existing output inode. | Keep both full-link modes. |
| Large C++ / captured Rust applications | Large C++ GC-off, dynamic-export and debug/merge-string combinations exposed losses absent from the earlier captured suite. | Keep the large-C++ group. |

Mechanism sources:

- [Symbol thresholds](../crates/bald-performance-policy/src/symbols.rs) and
  [global-record dispatch](../crates/bald-layout-assign/src/lib.rs).
- [Showcase generators](bench-linker-showcase.py),
  [ELF generators](bench-setup.sh), [Wasm generators](prepare-wasm-benchmarks.py),
  [RISC-V generators](prepare-riscv-benchmarks.py).

Historical evidence:

- [Wasm differential responses](results/wasm-2026-09-14/wild-all-workloads.md).
- [Small RISC-V regressions](results/reuse-2026-09-15/summary.md).
- [Many-core losses](results/many-core-2026-09-16/summary.md).
- [RISC-V candidate rejection evidence](results/many-core-fixes-2026-09-17/TRIALS.md).
- [Large-C++ coverage and output-reuse reversal](results/article-gap-diagnosis-2026-09-20/README.md).

## Strongest unresolved application overlap

From the 144 rows in
[the frozen ext4 report](results/ext4-qualification-2026-09-20/mold-primary.json.gz),
compare content hashes of resolved `.o`, `.a`, `.rlib` and `.bc` files. Weight
each unique hash by file size, then divide shared bytes by union bytes.
This measures input-content overlap, not bytes extracted or copied to output.

| Pair, within `ripgrep-all` | Shared input bytes / union bytes |
| --- | ---: |
| `rga` / `rga_fzf` | 99.26% |
| `rga_fzf` / `rga_preproc` | 98.57% |
| `rga` / `rga_preproc` | 98.33% |

These are the leading consolidation candidates: same project, non-LTO Rust,
section GC, very similar linker switches and nearly identical archive bytes.
The output sizes still differ: approximately 89.3, 76.3 and 93.6 MB respectively.
The fourth sibling, `rga_fzf_open`, produces a much smaller 23.1 MB output and
does not belong in an automatic merge of these three.

I also checked all four siblings in the Mold and Wild primary reports from
`latest-linkers-captured-2026-09-19`, `captured-fixes-2026-09-19`,
`captured-optimization-2026-09-19` and `ext4-qualification-2026-09-20`.
All have intervals favoring Bald in all eight reports. That shows redundant
standings in those snapshots, **not** redundant regression detection: a source
regression can leave a linker faster than its rival. The tmpfs and ext4 reports
also cannot be treated as a controlled before/after experiment.

Before removing `rga_fzf` and `rga_preproc`, compare their retained section and
relocation counts, phase costs, and candidate/control response against `rga`
over representative source changes. The captured inputs are external and are
not present on this checkout's host, so this audit cannot perform that replay.
If the two siblings add no distinct mechanism or regression response, retain
`rga` as their representative and keep the smaller `rga_fzf_open` separately.

The apparent 95.51% overlap between `iperf3` and `jq` is a useful negative
control: their dynamic dependencies differ (iperf3 includes SSL/crypto), and
object/archive overlap excludes those DSOs. Shared runtime libraries can
dominate the score. Do not use a byte-overlap cutoff to delete arbitrary apps.

## Follow-up decisions (September 21)

The [reproducer and recorded evidence](results/benchmark-overlap-2026-09-21/README.md)
audit historical warnings and compile matched input shapes on Clang 18.1.3.
They do not run new performance samples or claim equivalence to the exact
external historical object files.

| Candidate | Evidence from the follow-up | Decision |
| --- | --- | --- |
| RISC-V `gp-pairs-4096` | 232 comparison verdicts in five archived campaigns, including candidate/control comparisons: no losses or recorded guard failures. Like both endpoints it has two input objects, over eight relocations, and uses indexed GP-pair lookup. The four-file batching rule also treats all three alike. No distinct 4,096-pair production boundary was found. | Remove the middle row. Retain both endpoints and both disabled-relaxation controls. This is a representative-suite decision, not proof against every future middle-size regression. |
| Wasm `core-dense` / `dense` | Compiled input totals are 160,405 / 1,318,348 bytes, on opposite sides of the 262,144-byte eager parallel-parsing threshold. | Keep both serial/parallel parsing regimes. |
| Wasm `core-many-small` / `many-small` | Compiled input totals are 24,629 / 686,516 bytes (101 / 256 objects), again straddling that threshold. | Keep both. |
| Wasm `core-gc-heavy` / `mostly-dead` | Candidate 30, 48 workers: mostly-dead has confirmed 7.95%/5.06% primary/confirmation slowdowns; core-gc-heavy is inconclusive in both passes under the same conditions. | Keep the larger case: substituting the small case loses an observed warning. |
| Wasm `core-archive-25pct` | Candidate 48, four workers: confirmed 6.20%/2.42% slowdowns while both 1% and 100% endpoints are inconclusive. | Keep the middle density. |
| RISC-V `archive-256-25pct` | Rejected candidate 39 flagged instructions at 48 workers in both passes (1.212 / 1.316), and at 96 in confirmation. | Keep; it is an actual rejection witness, not just an interpolation point. This alone does not prove the warning was unique across all other cases. |
| Wasm `core-shared-memory` / `shared-memory` | Candidate 46 automatic mode flags core shared-memory instructions at 1.0476 in primary; the data/atomic case remains around 1.0016. The flag does not repeat in confirmation, so it is weaker evidence than a confirmed loss. | Retain pending a controlled noise/equivalence check; do not delete a recorded guard observation merely because it is inconvenient. |
| `rga_fzf` / `rga_preproc` versus `rga` | High content overlap remains, but external capture objects are absent locally. Existing standings are not candidate/control sensitivity measurements. | No deletion yet. Section/relocation and source-change replay remains necessary, as described above. |

The parsing threshold and dispatch are in
[EagerInputs](../crates/bald-wasm-inputs/src/inputs.rs). RISC-V lookup and batching
are in [layout relaxation](../crates/bald-layout-relax/src/lib.rs).

Regenerate RISC-V manifests after this change; an old 19-case manifest fails
the exact population check. Historical reports remain unchanged. A complete
eight-width RISC-V campaign now has 144 cells per pass instead of 152. The Wasm
population remains 49 (392 cells); the newly compiled shape evidence argues
against further pruning of its dense and many-small pairs.

ELF `archive-25`, sparse vendor-SDK scale, and the rest of the captured
applications remain unproven either way. No two captured rows have identical
complete resolved-input content multisets, but that is insufficient to justify
every timing row. Similarly, compiler dominance alone does not justify removing
full-LTO integration cases. There is no claim that the entire remaining suite
is irreducible.
