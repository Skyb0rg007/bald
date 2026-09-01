# Benchmarks

This document contains the current measurement contract and the latest
published results. It is intentionally not a chronological engineering log.
The complete pre-compaction record of benchmark rounds 1--375 remains in Git
at commit `99a6a7b7`:

```sh
git show 99a6a7b7:BENCHMARKS.md
git log --follow -- BENCHMARKS.md
```

Run the canonical scorecard with:

```sh
uv run --script scripts/bench-scorecard.py
```

The command has no workload, linker, run-count, or thread-count options. A
score is comparable only when the complete fixed matrix runs. The command
rebuilds Bald from the measured source tree with its committed shipping PGO
profile and trains both Wild and Reld on the same common full-link subset.
Reld is invoked with `--engine=reld`, so an unsupported request fails instead
of silently turning its arm into an LLD measurement. The three PGO profile and
training-input hashes are retained in provenance.

## Measurement contract

Canonical competitive measurements follow these rules:

- Invoke each linker directly. Compiler-driver discovery and setup are outside
  the timed interval; linker-controlled LTO plugin and backend work is inside.
- Use a fresh output for cold links and disable Bald's full-link cache. A warm
  null or patch relink is a separate capability and is never included in a
  cold-link comparison.
- Start wall, CPU, completion, and memory accounting at the same pre-exec
  release boundary. Caller wall stops at linker-parent exit; completion and
  process-tree resources continue until descendants drain.
- Trace an untimed provenance link and content-address every regular file the
  linker opens, including library-search results, scripts, plugins, and thin
  archive members. Rehash inputs after the suite and reject changed inputs.
- Remove ambient linker, allocator, Rayon, compiler, and loader tuning from
  all arms. Record host, toolchain, affinity, cgroup controls, source hashes,
  binary hashes, PGO hashes, load, and the seeded arm order.
- Execute every executable output. Load and call shared-library outputs.
  Structural-only verification must be stated explicitly.
- Report `exp(median(log(B/A)))` over order-balanced rounds and a paired
  bootstrap 95% interval. Three-arm rounds use cyclic and reverse orders to
  balance position and pairwise before/after order. Aggregate intervals
  describe run noise for the fixed workload set, not uncertainty over all
  possible programs.
- Keep non-LTO, ThinLTO, full-LTO, and unknown-LTO populations separate. There
  is no latency aggregate across those strata.

Memory uses cgroup `memory.peak` when that controller is available. The
fallback is sampled aggregate RSS and is labelled as such because it can miss
transients and double-count shared pages.

The fixed scorecard separates six PGO-trained workloads from held-out C++
release/function-section, Rust release, shared-library, custom-output-section,
and archive-extraction cases. The custom-section row preserves 12,288 distinct
allocated sections and explicitly disables GC for every linker. The scorecard
also includes matched 1/4/all-CPU scaling. Every competitive row is a cold full
link with a fresh output and `BALD_CACHE=0`; inputs remain warm in the kernel
page cache so the score measures linker work rather than storage latency.
Incremental comparison is omitted because neither Wild nor Reld exposes a
compatible incremental-link mode.

## Latest published results

These are dated snapshots, not promises about an arbitrary checkout or host.
Rerun the scorecard for a current source comparison.

### ELF canonical scorecard

The latest fully audited fixed-matrix publication was collected on 2026-09-01
after adding source-matched PGO for Reld and a structurally verified
custom-section workload. Bald's default policy won all 14 rows against both
competitors:

| Population | Workloads | `Wild/Bald` geomean | `Reld/Bald` geomean |
|---|---:|---:|---:|
| PGO-trained | 6 | **2.643x** [2.570, 2.692] | **2.549x** [2.484, 2.619] |
| Held out | 8 | **3.513x** [3.419, 3.625] | **3.345x** [3.269, 3.439] |

The custom-section row measured `Wild/Bald = 3.615x` and
`Reld/Bald = 3.350x`; all three outputs retained at least 12,288 sections and
executed successfully. The weakest default-policy row was the PGO-trained
GC self-link against Reld at `1.669x` [1.526, 1.772]. A formerly reported
edited-relink ratio remains withdrawn because it compared Bald's incremental
patch path with a competitor's cold full link.

Later reporting audits changed the aggregate estimator and strengthened input
provenance but did not overturn this ranking. Results from older schemas,
launcher boundaries, or Wild profiles must not be mixed with these numbers.

### Captured applications and LTO

The application harness times the recovered direct linker invocation, not the
compiler driver. Its published fixed-population results are:

| Population | Rows | `Bald/Wild` geomean | Lower latency |
|---|---:|---:|---:|
| Non-LTO captured applications | 120 | **0.46696** | **53.3%** |
| GCC full-LTO applications | 6 | **0.69071** | **30.9%** |
| Clang ThinLTO applications | 6 | **0.98034** | **2.0%** |
| Clang full-LTO applications | 6 | **0.98565** | **1.4%** |

The current durable regression corpus contains 144 final links from 133
projects: 135 non-LTO and nine full-LTO links. It is primarily an acceptance
gate for source changes, not a single mixed performance headline.

### Mach-O cold links

The maintained macOS protocol unlinks the output before every sample, disables
Bald's cache, resolves the real Xcode linker with `xcrun`, and executes every
result. Two independent 15-sample rounds on an Apple M4 with a 2,000-object
corpus produced:

| Round | Bald best / median | `ld64.lld` 23.1 best / median | Apple `ld` best / median |
|---|---:|---:|---:|
| A | **26.88 / 28.65 ms** | 69.34 / 70.62 ms | 62.11 / 63.22 ms |
| B | **27.71 / 28.36 ms** | 69.08 / 70.35 ms | 60.99 / 63.20 ms |

That is 2.2--2.3x against the fastest alternative and 2.5--2.6x against LLD.
An older 11.8 ms headline reused an existing output inode and was withdrawn.
The unchanged-input null-link path remains separate at roughly 3 ms median.

## How to read the results

- Bald targets many-input links. Small archive links can be dominated by
  process and output setup, while very large links expose different scaling
  limits.
- A wall-time win does not imply lower CPU or memory, so the scorecard reports
  all three. The caller-visible early-exit path also makes completion latency a
  distinct metric.
- PGO-trained and held-out results are reported separately. A trained result
  is not evidence of generalization by itself.
- LTO measurements include work orchestrated by the linker and therefore are
  not directly comparable with non-LTO links.
- Best-of-N is useful for low-noise latency, while medians and paired intervals
  show whether a result survives ordinary run variation.
- Percent “lower latency” is `1 - Bald/Wild`; multiplicative speedup is
  `Wild/Bald`. They are not the same percentage.

## Durable engineering conclusions

The historical rounds support a few conclusions that remain part of the
project's design:

- Fusing copy and relocation is consistently valuable; parallelizing
  sub-millisecond bookkeeping loops usually is not.
- Worker width must follow workload shape. More workers can amplify file-open,
  page-fault, and inode-lock contention even when CPU capacity is available.
- Input expansion and output paging are first-class phases, not noise around
  symbol resolution and relocation.
- Reusing validated parse-derived data transforms edit-link latency, but warm
  relinks must never be presented as cold links.
- Allocator swaps and speculative work need end-to-end measurement; local
  instruction or phase wins often fail to improve caller latency.

The architecture and the rationale retained from these measurements live in
[`DESIGN.md`](DESIGN.md). Routing policy and its audit tools live in
[`routing/README.md`](routing/README.md).

## Benchmark tools

- `scripts/bench-scorecard.py`: canonical Bald/Wild/Reld fixed matrix.
- `scripts/bench-captured-apps.py`: captured real-application links.
- `scripts/bench-linker-showcase.py`: large non-LTO linker-heavy cases.
- `scripts/bench-macho.py`: macOS cold-link comparison.
- `scripts/bench-cpu.py` and `scripts/bench-perf.py`: resource and PMU studies.
- `scripts/bench-threads.py`: worker-scaling studies.
- `scripts/bench-ab.py`: focused interleaved A/B comparisons.
- `scripts/bench-setup.sh`: reproducible local benchmark corpus setup.

Raw reports belong in external durable storage. They are deliberately not
committed to this repository.
