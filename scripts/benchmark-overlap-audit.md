# Benchmark overlap audit

Reviewed against main `22830566`, on `consolidate-wasm-benchmarks`.
This audit concerns the marginal coverage of workloads, not runner speed or
sample budgets. The four previously consolidated Wasm pairs remain removed
from the standard campaign. No additional workload removal is established by
this review.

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
| RISC-V `gp-pairs-512` / `gp-pairs-16384` | September 15 qualification found small-case regressions; September 16 independently exposed a giant-case loss against Mold at 96 threads. | Keep small and large regimes. The intermediate 4,096 size needs a separate marginal-value assessment. |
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

## Remaining hypotheses, not established coverage

- Wasm `core-dense` / `dense`, `core-gc-heavy` / `mostly-dead`, and
  `core-many-small` / `many-small`: generators differ in function count and
  graph shape, but distinct regression sensitivity between each core/captured
  pair has not been established. Retaining dense and dead regimes does not
  automatically justify two versions of each.
- Wasm `core-shared-memory` / `shared-memory`: the core case returns a constant
  without data; the captured case has initialized shared data and an atomic
  update. This is more than a renamed duplicate, but whether the empty-data
  performance case adds value beyond ordinary startup remains unestablished.
  Existing shared-memory correctness tests are not evidence that both timing
  cases are necessary.
- ELF/Wasm/RISC-V 25% archive extraction: an intermediate point adds coverage
  only if it exposes behavior the sparse/dense endpoints miss. No general
  argument that “three percentages are different” establishes that value.
- RISC-V `gp-pairs-4096`: small/large controls have historical justification;
  no unique failure or production crossover was established for the middle row.
- Multiple full-LTO applications: compiler dominance is a cost observation,
  not a redundancy proof. GCC/Clang, full/ThinLTO, plugins and different symbol
  resolution patterns must be distinguished before selecting representatives.
- The remaining 144 captured applications have not each earned a unique
  coverage claim. No two rows have identical complete resolved-input content
  multisets, but that is insufficient to justify keeping all 144 timing rows.

The next deletion decisions should concentrate on the `ripgrep-all` siblings,
the core/captured Wasm pairs, and intermediate synthetic sizes/densities. These
are bounded hypotheses about redundant coverage. Blanket deletion of Rust
applications, smaller-size controls, or all repeated source programs is not
supported by the evidence reviewed here.
