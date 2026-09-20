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

The command has no workload, linker, run-count, or thread-count options. The
headline fixes every linker at four threads, and a score is comparable only
when the complete fixed matrix runs. The command rebuilds Bald from the
measured source tree with its committed shipping PGO profile and trains Wild,
Reld, and Mold on the same common full-link subset.
Reld is invoked with `--engine=reld`, so an unsupported request fails instead
of silently turning its arm into an LLD measurement. The four PGO profile and
training-input hashes are retained in provenance.

## Coverage limits discovered by the article benchmarks

The captured corpus's zero-loss result does not establish a universal ranking.
The [September 20 diagnosis](scripts/results/article-gap-diagnosis-2026-09-20/README.md)
finds remaining Godot/Blender release losses even with the older fork-on
contract, and a Clang reversal when the existing output is reused. Of 144
captured links, 102 are Rust; the non-Rust non-LTO outputs are much smaller
than these article inputs. The old corpus did not measure existing-output
reuse. Historical Mold export exclusions also contained parser false positives;
the diagnosis records the corrected numeric ELF audit.

Broad performance claims must include the article coverage group alongside
the captured corpus: large C++ debug/release links with section GC disabled,
dynamic exports, fresh and reused ext4 outputs, and explicitly stated fork
mode. Keep per-case losses visible. Report reused-output full links separately
from cached/null relinks. Inputs used for tuning are regression cases; preserve
additional unseen inputs for evaluating generalization.

## Measurement contract

Canonical competitive measurements follow these rules:

- Invoke each linker directly. Compiler-driver discovery and setup are outside
  the timed interval; linker-controlled LTO plugin and backend work is inside.
- Use a fresh output for cold links and disable Bald's full-link cache. A warm
  null or patch relink is a separate capability and is never included in a
  cold-link comparison.
- Use the build directory's disk-backed filesystem for production-oriented
  headline comparisons (ext4 on this host). Verify and record the filesystem;
  `/tmp` is a path, not a filesystem type. Keep tmpfs as a separately reported
  diagnostic. Existing tmpfs results do not establish disk-backed rankings.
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
  bootstrap 95% interval. Multi-arm rounds use cyclic and reverse orders to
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
allocated sections and explicitly disables GC for every linker. Its headline
uses matched four-thread links over all 14 workloads. Five representative
workloads additionally retain native-default policy diagnostics and matched
1/4/all-CPU scaling. Every competitive row is a cold full link with a fresh
output and `BALD_CACHE=0`; inputs remain warm in the kernel page cache so the
score measures linker work rather than storage latency. Incremental comparison
is omitted because Wild, Reld, and Mold expose no compatible incremental-link
mode.

## WebAssembly and RISC-V many-core coverage

Use the [many-core scorecards](scripts/bench-many-core.md) for complete Wasm
and RISC-V scaling. They reuse the maintained backend harnesses and cover
matched physical-core widths, all-logical-CPU SMT, and unrestricted automatic
policy separately. On the EPYC host the fixed grid is 1/4/8/16/32/48/96/auto,
with every workload in both passes.

The [2026-09-16 publication](scripts/results/many-core-2026-09-16/summary.md)
contains 424 Wasm and 152 RISC-V cells per pass against refreshed Wild and
Reld builds, including separate ordinary-release and PGO Wild arms. It retains
all losses and inconclusive comparisons, raw measurements and scaling charts.
The broader coverage exposes a dense RISC-V archive loss to Wild at 96 threads
and two Wasm thin-archive losses to LLD at that width.

## Latest published results

These are dated snapshots, not promises about an arbitrary checkout or host.
Rerun the scorecard for a current source comparison.

### ELF canonical scorecard

The latest fully audited fixed-matrix publication was collected on 2026-09-02
after adding Mold at upstream commit `32626eba` and building all four linkers
with source/corpus-matched PGO. Mold retained its upstream-default mimalloc;
LTO remained off, matching its ordinary release default. With every linker
fixed at four threads, Bald won all 14 rows against all three competitors:

| Population | Workloads | `Wild/Bald` geomean | `Reld/Bald` geomean | `Mold/Bald` geomean |
|---|---:|---:|---:|---:|
| PGO-trained | 6 | **1.437x** [1.417, 1.458] | **1.423x** [1.397, 1.443] | **1.562x** [1.529, 1.590] |
| Held out | 8 | **1.569x** [1.551, 1.591] | **1.534x** [1.511, 1.555] | **1.807x** [1.790, 1.834] |

The custom-section row measured `Wild/Bald = 2.745x`,
`Reld/Bald = 2.617x`, and `Mold/Bald = 2.932x`; all four outputs retained at
least 12,288 sections and executed successfully. The weakest four-thread
headline row was the PGO-trained GC self-link against Reld at `1.147x`
[1.110, 1.195].

The host exposed 96 logical CPUs. Wild and Reld's native policy uses all
available parallelism when no jobserver constrains it, while Mold caps its
native default at 32 threads. The five-workload native-default diagnostic is
therefore retained as a many-core policy result, not aggregated into the
portable headline. A formerly reported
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

The [2026-09-19 comparison against updated Mold and Wild](scripts/results/latest-linkers-captured-2026-09-19/README.md)
uses this entire 144-link population, two independent 12-pair passes and the
then-current source-matched PGO binaries. Before the follow-up fixes, Bald had **27 confirmed timing losses to
Wild and 41 to Mold**, all non-LTO. Each comparison has 139 comparable links
and five retained unavailable cases, including Bald's `xplr` link failure and
export-contract differences. The [follow-up fixes and measurements](scripts/results/captured-fixes-2026-09-19/README.md)
retain the original baseline, repair all three Bald failures, and address
serial output preallocation on tmpfs. All 144 Bald links and all 14 application-export
audits now pass. That pass left **two confirmed losses against Wild and six
against Mold**. The [subsequent optimization and final qualification](scripts/results/captured-optimization-2026-09-19/README.md)
removes all confirmed losses: **140 wins, zero losses, one inconclusive comparison,
and three unavailable comparisons against each rival**. All 133 comparable
non-LTO links beat both rivals. Redis full-LTO versus Mold and ccache full-LTO
versus Wild remain inconclusive after independent 30-pair checks; universal
wins are not yet demonstrated. All 135 non-LTO outputs remain byte-identical
to the correctness-fixed baseline. These tmpfs, native-default results supersede any
inference of broad superiority from the small 14-workload scorecard; see the
report for every loss, inconclusive case, failure and validation limit.

The [2026-09-20 full ext4 qualification](scripts/results/ext4-qualification-2026-09-20/README.md)
measures the final test-fixed binary on an actual ext4 filesystem, with fresh
outputs and warm inputs. All 144 Bald links validate; all 135 non-LTO outputs
match the previously qualified baseline byte for byte. After independent
30-pair confirmation of primary non-wins, Bald has **139 wins, zero losses,
two inconclusive cases against Mold**, and **141 wins, zero losses, zero
inconclusive cases against Wild**. Each rival retains three unavailable
export-contract comparisons. All 133 comparable non-LTO cases beat both rivals.
Equal-workload geometric-mean non-LTO speedups are **1.895x over Mold**
(95% interval 1.885–1.904x) and **2.546x over Wild** (2.533–2.559x).
The eight comparable full-LTO cases average 1.064x and 1.082x respectively.
The two remaining Mold ties, iotop and Redis full-LTO, spend 98.5–98.9% of
diagnostic wall time in the compiler LTO phase. These results establish no
confirmed losses under this protocol, not universal wins.

The [historical loss attribution](scripts/results/loss-attribution-2026-09-19/README.md)
replays preserved binaries on the recent loss cases. Changing output from
ext4 to tmpfs alone reverses the mise and rainfrog rankings; the September-18
serial branch-chain pass also added measurable cargo-udeps cost. Historical
all-win claims must therefore retain their filesystem, corpus, thread-policy,
and build/PGO scope rather than serve as a universal regression baseline.

The [controlled Mold investigation](scripts/results/mold-attribution-2026-09-19/README.md)
separates source changes, allocator selection and PGO on four affected applications.
Matched C++ builds show 11.3% less time on ext4 and 19.6% less on tmpfs from
upstream source changes. Current Rust's mimalloc also helps; PGO's aggregate
effect is inconclusive. Final Bald beats current Mold in all four sampled ext4
cases, but this focused diagnostic is not full-corpus disk-backed qualification.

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

#### Unaccepted compact-unwind candidate

Mac source changes use a **0.5% cumulative slowdown budget per measured
workload**, against the fixed campaign baseline. The simultaneous 95% upper
bounds must satisfy that budget, and A/A controls must establish equivalence
within ±0.5%. Improvements on other workloads cannot compensate for a failed
or inconclusive case.

The original search-only candidate below is **not accepted** and was reverted.
Its original 5% screen was too permissive. Reassessing the same samples at
0.5% fails the 2,000-object comparison and every A/A control. These samples
therefore cannot establish the required regression bound; acceptance needs
a fresh, predeclared confirmation with adequate measurement precision.

The 2026-09-06 Mac source comparison uses `c608b104` as its saved baseline,
Rust 1.97.1 release builds without PGO, and an Apple M4. The optimization
skips per-function relocation searches when dead stripping is disabled:
every compact-unwind record is already known to be live. A single object
with many functions previously made these searches quadratic.

The targeted workload contains 12,000 distinct `noinline` C functions,
compiled at `-O0` for `arm64-apple-macos11`, plus a `main` that calls the
last function and returns 42. The other workloads are the maintained LLVM
application from `scripts/real-macho.py` (LLVM 23.1.0 static libraries) and
the 2,000-object chain from `scripts/bench-macho.py`.

The original comparison used 24 independent executable-copy blocks, six
balanced rounds per workload and block, and an A/A baseline-copy control.
All arms use `--no-fork`, automatic worker selection, `BALD_CACHE=0`, and
fresh output files. Every output is executed; warmup outputs must also be
byte-identical across implementations and blocks. Its predeclared regression
and A/A equivalence budget was 5%, with simultaneous 95% order-statistic
bounds across the fixed workload/comparison family.

The completed run produced these experimental estimates:

| Workload | Baseline median | Candidate median | Paired latency change | Upper change bound |
|---|---:|---:|---:|---:|
| 12,000-function object | 44.10 ms | 13.57 ms | **-69.49%** | -68.18% |
| LLVM application | 143.95 ms | 134.65 ms | **-6.93%** | -6.39% |
| 2,000-object chain | 29.91 ms | 30.12 ms | -0.10% | +2.51% |

Medians pool the raw samples for each arm; paired changes use the median
block log ratio, so they need not equal the ratio of those pooled medians.
The upper bounds are the simultaneous one-sided comparison bounds. The
2,000-object case does not establish the required 0.5% regression bound.
The A/A intervals were [-4.29%, +0.08%], [-0.78%, +0.58%], and
[-0.40%, +4.13%], respectively; none fits within ±0.5%. These `--no-fork`
source comparisons are separate from the older multi-linker table above.

The follow-up candidate on `codex/macos-perf-20260906` also avoids allocating
and probing a live-record hash set when dead stripping is disabled. It remains
**experimental and unaccepted**. The source includes this revised candidate
and a regression test for live, dead, and unresolved function records.

Execution-based validation introduced substantial variation in the short
links. Separate precision pilots tested timing bursts and then the maintained
`bald-bench` `"validation": "bytes"` mode: execute and hash every warmup
output, and require every timed output to match that executed reference.
This produced more precise measurements without changing the linker timing
boundary or omitting output checks.

A fresh confirmation planned 64 executable-copy blocks with 48 balanced
rounds per workload, the same fixed baseline, and the 0.5% limits. It was
stopped for excessive runtime after 37 completed blocks. Its raw report stays
incomplete; the completed subset is **exploratory evidence, not acceptance**.

| Workload | Exploratory paired latency change |
|---|---:|
| 12,000-function object | -80.11% |
| LLVM application | -8.08% |
| 2,000-object chain | +0.11% |

The reanalysis of the interrupted run still puts the 2,000-object A/A bounds
at [-0.21%, +0.59%], outside the required ±0.5% equivalence range. Neither the
partial candidate estimates nor gains elsewhere establish acceptance. These
byte-validation timings should not be compared directly with the older
execution-validation timings above.

The revised source passed 60 native Mach-O tests, the focused unwind-count
test, and clippy; all nine replica-harness tests passed. The scale input is
reproducible with `uv run --script scripts/generate-macho-unwind-corpus.py OUTPUT`.
Local evidence is saved under `.tmp/macos-perf-20260906/`, including
`range-confirm-plan.json`, the untouched incomplete `range-confirm-report.json`,
and the separately labelled `range-interrupted-assessment.json`.

The current experimental source further limits the shortcut to sections with
**more than one unwind record**, with dead stripping disabled. Both inputs to
this decision are already available; dispatch adds no parsing or input scan.
All 2,001 compact-unwind sections in the many-object workload contain one
record and therefore use the existing search-and-set logic. The interrupted
measurements above describe the earlier, ungated refinement and must not be
attributed to this gated version.

A short gated-version screen completed six blocks with six balanced rounds
per workload in 124 seconds. Exploratory paired changes were -80.83% for the
large unwind case, -8.13% for LLVM, and -0.14% for the many-object case. Every
timed output matched its executed reference. This screen has too few blocks
for the simultaneous bounds and does not establish 0.5% acceptance. Its plan
and report are `gated-screen-plan.json` and `gated-screen-report.json` in the
same local evidence directory. The gated source passed the 60 native tests,
the expanded zero/one/two/three-record boundary test, and clippy.

#### Dead-strip exception-table discovery

The next experimental change skips compact-unwind LSDA edge discovery when
a multi-record section contains no relocation to an LSDA field. Such a
section cannot contribute an exception-table edge. Single-record sections
keep their existing path, and links without dead stripping do not run this
pass. The check allocates nothing and replaces two full relocation searches
per record with one scan of the section.

A four-block, eight-round exploratory screen compared the candidate with
parent `da27ca30`, the fixed original baseline, and an original-baseline copy.
All outputs passed byte validation; the 60 native tests and clippy passed.
Paired latency estimates relative to the parent were:

| Workload | Exploratory latency change |
|---|---:|
| 12,000-function object, dead strip | -40.84% |
| LLVM application, dead strip | -6.20% |
| 2,000-object chain, dead strip | +1.01% |
| 2,000-object chain, ordinary link | +1.10% |

This is **not accepted under the 0.5% gate**. The short screen cannot establish
sub-percent bounds, and the small-case estimates are above the budget. The
first block also spent 2,536 seconds elapsed against 18.6 seconds of timed
links; the cause of this untimed gap has not been established. No samples
were discarded. Raw evidence is in `.tmp/macos-perf-20260906/deadstrip/`.

#### Atom range lookup and relocation distribution

The next experimental change uses binary search over the already sorted atom
ranges when locating a symbol or relocation target. It also distributes each
section's relocations to their destination atoms in one pass, preserving
relocation order, instead of scanning every relocation for every atom.
Single-piece range lookups retain a direct check. This pass runs for dead
stripping and full ICF.

Balanced phase diagnostics against parent `53fccad5` reduced preparation from
50.8 to 1.4 ms on the large unwind case and from 276.9 to 136.7 ms on LLVM.
A two-block, eight-round end-to-end screen then completed in 94 seconds,
within an external 180-second wall-clock limit. All output bytes matched
their executed references. The exploratory paired latency estimates were:

| Workload | Change vs parent | Change vs fixed baseline |
|---|---:|---:|
| 12,000-function object, dead strip | -70.93% | -82.84% |
| LLVM application, dead strip | -35.73% | -39.94% |
| 2,000-object chain, dead strip | +3.30% | -0.07% |
| 2,000-object chain, ordinary link | +0.96% | +0.81% |

This remains **experimental and not accepted under the 0.5% gate**. There are
too few blocks to establish simultaneous bounds, and the small-case estimates
include regressions above the budget. The many-object dead-strip A/A estimate
was -0.90%, so control variation is also material. Neither the large-case gains
nor unchanged output bytes establish a small-case performance guarantee.

The source passed all 60 native Mach-O tests, three atom-range boundary tests,
and clippy. Evidence, including the bounded runner, plans, raw samples, phase
diagnostics, and test logs, is in `.tmp/macos-perf-20260906/atoms/`.

#### Skip atom remapping when nothing splits

The next experimental change checks the already deduplicated cut points and
returns an object's original sections when none has an interior cut. This
avoids allocating piece tables and a replacement section list, and avoids
remapping symbols and relocations to their existing indices. The check adds
no extra input scan. Aliased symbols at the same section start do not count
as a split.

Six alternating phase diagnostics per arm against parent `80708092` reduced
many-object dead-strip preparation from 0.917 to 0.775 ms (15.5%). LLVM
preparation measured 131.6 to 130.3 ms; the large unwind case measured 1.393
to 1.406 ms. These phase measurements are diagnostic, not acceptance bounds.
All diagnostic outputs matched between arms and executed successfully.

A separate four-block, 24-round screen of the two small cases completed in
70 seconds under an external 180-second limit. Every warmup output was
executed and hashed, and every timed output matched its executed reference.

| Workload | Change vs parent | Change vs fixed baseline | Baseline-copy control |
|---|---:|---:|---:|
| 2,000-object chain, dead strip | -0.39% | -0.35% | +0.04% |
| 2,000-object chain, ordinary link | +0.49% | +0.15% | -0.60% |

This remains **experimental and not accepted under the 0.5% gate**. The
screen has too few blocks for simultaneous bounds, and ordinary-link control
variation exceeds the budget. Ordinary links do not call atom splitting;
these results do not establish the cause of their latency variation or prove
the absence of regressions. The run was not extended after seeing results.

All 60 native Mach-O tests, four atom tests, formatting, and clippy passed.
The new test covers an unsplit object with aliases and a local relocation,
followed by an object that must still split and remap its relocation.
Plans, raw samples, phase diagnostics, binary identities, and test logs are
in `.tmp/macos-perf-20260906/unsplit/`.

#### Index compact-unwind function relocations for liveness filtering

When dead stripping filters a compact-unwind section with multiple records,
build an offset-indexed table of function relocations once. Previously,
reservation sizing searched the full relocation list for each record. The
table changes this lookup work from quadratic to linear, costs one pointer
per record (about 96 KB for 12,000 records), and is temporary per section.
Single-record sections retain their search path, and unfiltered sections do
not allocate the index. Reverse traversal preserves the first relocation at
duplicate offsets; absent or unresolved function relocations still count as
live.

Six alternating phase diagnostics per arm against parent `91126258` reduced
the large unwind layout phase from 18.055 to 0.118 ms and LLVM layout from
29.322 to 20.438 ms. All diagnostic outputs matched and executed correctly.
A three-block, eight-round end-to-end screen completed in 131 seconds under
an external 180-second limit, with executed warmup references and byte
validation of every timed output:

| Workload | Change vs parent | Change vs fixed baseline | Baseline-copy control |
|---|---:|---:|---:|
| 12,000-function object, dead strip | -79.51% | -96.58% | -0.12% |
| LLVM application, dead strip | -3.52% | -42.38% | +0.17% |
| 2,000-object chain, dead strip | -0.25% | +0.74% | +0.53% |
| 2,000-object chain, ordinary link | +0.54% | +0.73% | -0.94% |

This remains **experimental and not accepted under the 0.5% gate**. There
are too few blocks for simultaneous bounds; small-case estimates and control
variation exceed the budget. The run was not extended after seeing results.
All 60 native Mach-O tests and the focused discovery test passed, along with
formatting and clippy. The discovery test now includes out-of-order duplicate
offsets for both live and dead functions, a non-function field, missing
function relocations, and the zero/single/multiple-record boundary. Evidence
is in `.tmp/macos-perf-20260906/cu-index/`.

#### Expand reachability dependencies only when reached

LLVM diagnostics found 44,862,156 dependency edges in the eager graph.
Repeated references copied the same name's full list of definitions into
many source atoms. Building that graph took about 59 ms and traversing it
another 30 ms; compact-unwind and DWARF edge discovery together took about
1 ms. A compact-unwind LSDA indexing attempt did not improve preparation
time and was discarded before end-to-end benchmarking.

Reachability now builds relocation dependencies only when visiting a live
atom. The first reached reference to a name consumes its definition list,
and all those targets are marked live. Later references need not copy or
walk that list again. Dead atoms consume nothing, roots are collected before
any lists are consumed, and unwind edges retain their existing construction.
This preserves the previous conservative treatment of multiple definitions.

Six alternating phase diagnostics per arm against parent `7cd3cd7e` reduced
LLVM preparation from 133.076 to 68.744 ms. Many-object dead-strip preparation
measured 0.824 to 0.803 ms. A three-block, eight-round full-link screen
completed in 155 seconds under an external 180-second limit. Every warmup
output executed successfully, and all timed output bytes matched their
executed references.

| Workload | Change vs parent | Change vs fixed baseline | Baseline-copy control |
|---|---:|---:|---:|
| 12,000-function object, dead strip | -0.54% | -96.64% | +0.09% |
| LLVM application, dead strip | -26.86% | -58.22% | -0.07% |
| 2,000-object chain, dead strip | +0.68% | +1.29% | +2.30% |
| 2,000-object chain, ordinary link | -0.41% | +0.15% | -0.64% |

Three separate alternating `/usr/bin/time -l` runs per arm measured median
LLVM maximum resident memory of 811.5 MiB for the parent and 370.8 MiB for
the candidate. These used `--no-fork`, disabled cache, and fresh outputs;
output bytes matched, and the final output executed correctly.

**Small-case verification remains unresolved under the 0.5% gate.** The
screen has too few blocks for simultaneous bounds, and small-case estimates
and control variation exceed the budget. No run was extended after results.
All 60 native Mach-O tests, the focused reachability test, formatting, and
clippy passed. The focused test covers multiple definitions, repeated names
from different sources, cycles, named roots, and dead references that must
neither keep targets alive nor consume their definition lists.

Final evidence is in `.tmp/macos-perf-20260906/lazy-live/`. The discarded
LSDA attempt and temporary diagnostics are preserved in the `lsda-index/`
and `eh-index/` directories of the same campaign; no diagnostic logging
remains in the source.

#### Reuse interned names during reachability

Reachability now keys definition lists by the link's existing `NameId`s and
uses `ObjectNames` to resolve relocation symbol indices. It previously hashed
the full symbol string again for each definition and named relocation lookup.
Preparation passes its existing tables through atom planning; splitting only
changes section identities, so symbol-name IDs remain valid. Standalone
`compute` callers retain their API and build a temporary index.

An earlier attempt to reuse one dependency buffer was discarded: its screen
measured LLVM 1.04% faster and 5 MiB smaller, but many-object dead stripping
1.62% slower than the parent. That change is absent from this candidate;
its evidence is in `.tmp/macos-perf-20260906/live-scratch/`.

Six alternating phase diagnostics per arm against parent `c5564f38` reduced
LLVM preparation from 70.129 to 53.849 ms and many-object dead-strip
preparation from 0.819 to 0.684 ms. A three-block, eight-round full-link
screen completed in 132 seconds under an external 180-second limit. Every
warmup output executed successfully; every timed output matched its executed
reference bytes.

| Workload | Change vs parent | Change vs fixed baseline | Baseline-copy control |
|---|---:|---:|---:|
| 12,000-function object, dead strip | -0.71% | -96.60% | +1.08% |
| LLVM application, dead strip | -9.23% | -61.72% | -0.07% |
| 2,000-object chain, dead strip | -0.66% | -1.46% | -0.57% |
| 2,000-object chain, ordinary link | -0.29% | -1.99% | -1.96% |

No workload's paired estimate was slower than the parent in this screen.
**The 0.5% bound remains unverified:** three blocks cannot establish the
required simultaneous bounds, and baseline-copy variation exceeds the
budget on several cases. No run was extended after seeing results. Separate
three-run alternating memory diagnostics measured median LLVM peak resident
memory of 370.8 MiB for the parent and 369.7 MiB for the candidate, with
matching output bytes and successful execution.

All 60 native tests, two focused reachability/discovery tests, formatting,
and clippy passed. The reachability test now also covers two objects whose
same-numbered symbols have different names, while another name is shared
across the objects. Final plans, diagnostics, raw samples, and test logs are
in `.tmp/macos-perf-20260906/live-names/`.

#### Index definition lists directly by name ID

The reachability definition table now uses a vector indexed by the existing
contiguous name IDs, removing the remaining hash lookups during definition
construction and traversal. A name with no object definition has an empty
slot and contributes no roots. Storage is proportional to all interned names,
including those without definitions; the observed tables were dense:
100,192 defined names out of 101,922 on LLVM, and 6,005 out of 6,007 on the
many-object case. The reachability crate no longer depends on `rustc-hash`.

Six alternating phase diagnostics per arm against parent `bb0ad8a3` reduced
LLVM preparation from 52.231 to 47.167 ms and many-object dead-strip
preparation from 0.663 to 0.565 ms. A three-block, eight-round full-link
screen completed in 124 seconds under an external 180-second limit. Every
warmup output executed successfully; every timed output matched its executed
reference bytes.

| Workload | Change vs parent | Change vs fixed baseline | Baseline-copy control |
|---|---:|---:|---:|
| 12,000-function object, dead strip | -2.38% | -96.68% | -0.06% |
| LLVM application, dead strip | -3.08% | -63.15% | -0.02% |
| 2,000-object chain, dead strip | -1.19% | -2.24% | +0.19% |
| 2,000-object chain, ordinary link | -1.95% | +0.39% | +0.85% |

No workload's paired estimate was slower than the parent. **The 0.5% bound
remains unverified:** three blocks cannot establish the required simultaneous
bounds, and ordinary-link baseline-copy variation exceeds the budget. No run
was extended after results. Separate three-run alternating memory diagnostics
measured essentially unchanged LLVM median peak resident memory: 369.70 MiB
for the parent and 369.66 MiB for the candidate, with matching output bytes
and successful execution.

All 60 native tests, two focused reachability/discovery tests, formatting,
and clippy passed. The reachability test now also checks an interned name
without an object definition, including its use as a requested root. Final
evidence is in `.tmp/macos-perf-20260906/live-dense/`; the preliminary table
counts are in `live-inline/` in the same campaign. The single-target inline
representation considered during that diagnostic was not implemented.

#### Store single-definition targets inline

The definition table now stores an empty state, one inline atom, or an index
into a separate array of multi-target vectors. Only names with multiple
definitions allocate a target vector. Earlier counts found 89,043 singleton
names on LLVM and 6,001 on the many-object case. Target order, duplicates,
and once-only consumption retain their previous semantics.

An initial enum containing the vectors directly did not improve LLVM
preparation and was replaced with the compact table plus separate vectors.
Six alternating diagnostics for the final layout against parent `03ad8d78`
measured LLVM preparation at 47.903 to 45.608 ms and many-object dead-strip
preparation at 0.586 to 0.546 ms. Diagnostic outputs matched and executed.

The first full-link screen hit its 180-second cap while executing a warmup
output, with zero complete blocks. It contains no usable block observations;
the cause of the execution delay was not established. Benchmark commit
`fcbc5cb5` added explicit `reference` validation, which executes the first
output for every arm/workload pair and requires every later output, including
warmups, to match the executed bytes. The existing validation modes remain
available, and timing boundaries and warmup link counts are unchanged.

A separately declared three-block, eight-round screen used that mode, a
10-second per-command timeout, and a 180-second overall cap. It completed in
68 seconds with matching output bytes throughout. These are paired results
within the new validation regime, not comparisons of absolute times across
validation regimes:

| Workload | Change vs parent | Change vs fixed baseline | Baseline-copy control |
|---|---:|---:|---:|
| 12,000-function object, dead strip | -3.00% | -96.83% | +0.06% |
| LLVM application, dead strip | -0.60% | -63.36% | -0.23% |
| 2,000-object chain, dead strip | -0.34% | -2.65% | -0.49% |
| 2,000-object chain, ordinary link | +0.24% | -0.59% | +0.58% |

**The 0.5% bound remains unverified.** Three blocks cannot establish the
required simultaneous bounds, and ordinary-link control variation exceeds
the budget. The completed run was not extended. Separate three-run
alternating memory diagnostics measured median LLVM peak resident memory
of 369.75 to 367.03 MiB, with matching output bytes and successful execution.

All 60 native tests, three focused Rust tests, formatting, and clippy passed.
The new target-storage test covers empty/single/multiple states, duplicate
order, repeated consumption, and missing indices. All ten harness tests
passed, including execution checks for each arm/workload, changed bytes in
later warmups and timed outputs, and a failing second reference arm. Evidence
is in `.tmp/macos-perf-20260906/live-single/`; `screen-report.json` is the
interrupted run, and `reference-report.json` is the completed comparison.

### Route ordered relocations through atom ranges

Atom splitting previously searched the sorted atom ranges for every
relocation and grew each destination vector incrementally. When a section
has at least as many relocations as atoms and relocation addresses are in
non-increasing order, distribution now walks the ranges and relocations
together and allocates each destination vector to its exact count. Sparse
or unordered lists retain binary-search routing. Relocation order and paired
entries remain unchanged. Unsplit sections bypass distribution as before.

Six alternating diagnostics against parent `a50c608b` measured LLVM
preparation at 47.374 to 38.557 ms. A declared three-block, eight-round
full-link screen completed in 68 seconds using reference validation:

| Workload | Change vs parent | Change vs fixed baseline | Baseline-copy control |
|---|---:|---:|---:|
| 12,000-function object, dead strip | -0.59% | -96.77% | +0.02% |
| LLVM application, dead strip | -5.22% | -65.30% | +0.13% |
| 2,000-object chain, dead strip | +1.24% | -2.42% | -0.50% |
| 2,000-object chain, ordinary link | +0.05% | -0.38% | -0.35% |

The small dead-strip slowdown prompted a separately declared, fixed
confirmation of the two small workloads: twelve blocks, thirty-two rounds,
the same four arms, and a 180-second cap. It completed in 117 seconds. The
original screen was retained, and neither run was extended after results.

| Workload | Change vs parent | Simultaneous interval vs parent | Change vs fixed baseline | Baseline-copy control |
|---|---:|---:|---:|---:|
| 2,000-object chain, dead strip | +0.002% | [-0.957%, +0.173%] | -3.02% | -0.45% |
| 2,000-object chain, ordinary link | -0.007% | [-1.011%, +0.706%] | -0.14% | -0.22% |

The initial slowdown did not repeat, and the focused dead-strip comparison
met the 0.5% upper-bound requirement. **Overall 0.5% acceptance remains
unverified:** ordinary linking's upper bound exceeded the budget, both
control equivalence intervals exceeded it, and the large workloads have
only the exploratory screen. The optimization is retained for the measured
LLVM improvement; these results do not establish non-regression within
0.5% across the workload set.

All benchmark outputs matched their executed reference bytes. Separate
three-run alternating memory diagnostics measured LLVM median peak resident
memory of 367.00 to 364.02 MiB. Five atom tests and 60 native tests passed,
as did formatting and clippy. The new distribution test covers ordered,
unordered, sparse, and empty lists, equal-address pairs, half-open range
boundaries, gaps, and invalid addresses. Evidence is in
`.tmp/macos-perf-20260906/atom-relocs/`: `screen-report.json`,
`small-report.json`, `phase-comparison.json`, and `memory-report.json`.

### Avoid redundant atom-cut allocation and eligibility checks

Atom splitting now treats the section-start boundary as implicit while
collecting cuts. If no interior symbol or string boundary exists, it returns
before allocating zero-only cut vectors and sorting them. For objects that
split, zero is inserted before sorting as before. Section eligibility is
also cached in the existing `keep_whole` flags, avoiding repeated section
name and flag checks for each symbol without adding an allocation.

The allocation-only version was not committed separately. Its three-block
screen measured -1.49% for the large unwind link, -0.13% for LLVM, +0.04%
for many-object dead stripping, and +0.99% for ordinary linking versus parent
`e08753a3`. Evidence for that version remains in
`.tmp/macos-perf-20260906/atom-cuts/`.

The revised version includes cached eligibility. Six alternating diagnostics
measured preparation at 1.641 to 1.568 ms for the unwind object, 39.174 to
37.978 ms for LLVM, and 0.557 to 0.488 ms for many-object dead stripping.
Its separately declared three-block, eight-round full-link screen completed
in 67 seconds:

| Workload | Change vs parent | Change vs fixed baseline | Baseline-copy control |
|---|---:|---:|---:|
| 12,000-function object, dead strip | -1.71% | -96.86% | -0.15% |
| LLVM application, dead strip | -0.12% | -65.40% | +0.32% |
| 2,000-object chain, dead strip | +0.36% | -2.25% | +1.07% |
| 2,000-object chain, ordinary link | -1.31% | -0.07% | -0.39% |

The small dead-strip result and control variation prompted one fixed
confirmation of the two small workloads, with twelve blocks, thirty-two
rounds, four arms, and a 180-second cap. It completed in 72 seconds:

| Workload | Change vs parent | Simultaneous interval vs parent | Change vs fixed baseline | Baseline-copy control |
|---|---:|---:|---:|---:|
| 2,000-object chain, dead strip | -0.247% | [-0.878%, +0.118%] | -3.76% | -0.07% |
| 2,000-object chain, ordinary link | -0.316% | [-0.569%, +0.695%] | +0.14% | +0.19% |

The slowdowns did not repeat. **Overall 0.5% acceptance remains unverified:**
the focused dead-strip comparison met its upper-bound requirement, but the
ordinary-link comparison and both control equivalence checks did not. The
large workloads have only exploratory results. The change is retained for
the measured unwind improvement and reduced preparation work; small-case
point estimates do not establish a speedup or the required overall bound.
Neither screen nor confirmation was extended after its results.

All runs used reference validation and matched executed output bytes. All
five atom tests and 60 native tests passed, including existing coverage for
section-start aliases, preserved relocations, and splitting later objects.
Formatting and clippy passed. Final-version evidence is in
`.tmp/macos-perf-20260906/atom-eligibility/`: `screen-report.json`,
`small-report.json`, and `phase-comparison.json`.

### Cache import eligibility by interned name

Temporary subphase diagnostics put LLVM import discovery at 11.625 ms and
image construction at 8.457 ms within the layout phase. Discovery repeatedly
checked the same name against common definitions, global definitions, and
dylib exports for each relocation. It now lazily caches ordinary-import and
Objective-C-stub eligibility by `NameId`. Each relocation still selects its
own call, GOT, or direct-pointer behavior. The cache exists only during the
dynamic import scan; local definitions continue to take precedence.

Six alternating diagnostics against parent `0bd6608a` measured LLVM layout
at 20.845 to 20.009 ms, with matching executed output bytes. The initial
three-block screen hit its 180-second cap without completing a block and
is invalid. It stopped while waiting for a linker process; the delay's cause
was not established. A separate launch trace completed all 176 links in
28 seconds with no timeouts, with the slowest launch taking 0.568 seconds.
Trace timings were not used as acceptance evidence.

One fixed replacement screen retained the three-block, eight-round design
and completed in 100 seconds:

| Workload | Change vs parent | Change vs fixed baseline | Baseline-copy control |
|---|---:|---:|---:|
| 12,000-function object, dead strip | -0.63% | -96.81% | -0.22% |
| LLVM application, dead strip | -0.48% | -65.69% | +0.25% |
| 2,000-object chain, dead strip | -0.27% | -4.30% | -1.92% |
| 2,000-object chain, ordinary link | -0.23% | +1.13% | +0.47% |

The ordinary-link result against the fixed baseline prompted one fixed
confirmation of the two small cases: twelve blocks, thirty-two rounds,
four arms, and a 180-second cap. It completed in 73 seconds:

| Workload | Change vs parent | Simultaneous interval vs parent | Change vs fixed baseline | Baseline-copy control |
|---|---:|---:|---:|---:|
| 2,000-object chain, dead strip | -0.347% | [-1.299%, +0.535%] | -2.977% | -0.269% |
| 2,000-object chain, ordinary link | -0.171% | [-0.789%, +0.613%] | +0.004% | +0.060% |

The apparent cumulative slowdown did not repeat. **Overall 0.5% acceptance
remains unverified:** both focused comparisons against the parent exceeded
the upper-bound budget, and both control equivalence checks failed. The
large-workload gains are exploratory point estimates. The cache is retained
for reduced discovery work and the modest measured LLVM improvement; these
results do not establish sub-percent non-regression. No run was extended
after observing its results, and the invalid run has no usable blocks.

All comparisons used reference validation and matched executed output bytes.
Two discovery tests and 60 native tests passed, as did formatting and clippy.
The new test covers repeated pointer/call/GOT references to the same name,
Objective-C selector stubs with and without flat lookup, and definitions
that must win over dylib exports. The final release rebuild was byte-identical
to the measured candidate. Evidence is in
`.tmp/macos-perf-20260906/discovery-cache/`: `diagnostic-phases.json`,
`phase-comparison.json`, invalid `screen-report.json`, diagnostic
`trace-report.json`, completed `replacement-report.json`, and
`small-report.json`.

### Discover GOT and thread-local slots in one relocation walk

Local GOT and thread-local pointer discovery previously traversed every
object, section, and relocation separately. Their relocation kinds are
disjoint on both supported architectures, so they now share a traversal.
Their slot tables, first-reference order, and late-definition updates remain
independent. Thread-local discovery still requires a dynamic image, and
compact-unwind personalities are processed after local GOT slots as before.

Two earlier candidates reused known local GOT slots before eligibility
checks, first with the existing hash map and then with a lazily allocated
direct index. Both saved only about 0.3 ms in LLVM layout diagnostics; neither
was retained or taken to full-link measurement. Their artifacts remain in
`.tmp/macos-perf-20260906/local-got-cache/` and `local-got-index/`.

Six alternating diagnostics for the combined walk against parent `be1c3da8`
measured LLVM layout at 19.721 to 17.696 ms. Unwind layout changed from 0.147
to 0.153 ms. All diagnostic outputs matched and executed. A declared
three-block, eight-round full-link screen completed in 67 seconds:

| Workload | Change vs parent | Change vs fixed baseline | Baseline-copy control |
|---|---:|---:|---:|
| 12,000-function object, dead strip | +1.91% | -96.80% | -0.14% |
| LLVM application, dead strip | -0.94% | -65.89% | -0.19% |
| 2,000-object chain, dead strip | +0.10% | -3.31% | -0.91% |
| 2,000-object chain, ordinary link | -0.85% | -0.93% | +0.20% |

The unwind slowdown prompted one fixed confirmation covering unwind and
both small cases: twelve blocks, sixteen rounds, four arms, and a 180-second
cap. It completed in 111 seconds, with these simultaneous intervals:

| Workload | Change vs parent | Interval vs parent | Change vs fixed baseline | Baseline-copy control |
|---|---:|---:|---:|---:|
| 12,000-function object, dead strip | -0.321% | [-2.128%, +0.941%] | -96.861% | -0.078% |
| 2,000-object chain, dead strip | +0.281% | [-0.917%, +0.757%] | -2.853% | -0.364% |
| 2,000-object chain, ordinary link | -0.254% | [-1.313%, +0.536%] | +0.220% | +0.302% |

The initial unwind slowdown did not repeat. **Overall 0.5% acceptance remains
unverified:** all three focused comparisons against the parent exceeded
the upper-bound budget, and both many-object control equivalence checks
failed. The unwind control passed. LLVM has only exploratory full-link
results. The combined traversal is retained for the measured LLVM layout
and full-link gains; the small dead-strip case measured 0.28% slower, and
these results do not establish non-regression within 0.5% across the set.
Neither screen nor confirmation was extended after observing its results.

Reference validation matched every output to executed bytes. Three discovery
tests and 60 native tests passed, as did formatting and clippy. The new test
covers repeated GOT and TLVP references, undefined references followed by a
definition in a later object, retaining that first definition when another
appears, and static versus dynamic discovery. Final-version evidence is in
`.tmp/macos-perf-20260906/discover-slots/`: `phase-comparison.json`,
`screen-report.json`, and `confirmation-report.json`.

### Skip alias-address bookkeeping when no aliases are requested

Symbol-table emission built a byte-name-to-address hash map for every
external definition and common symbol. Only alias emission reads that map.
The writer now inserts entries only when the link requests aliases; ordinary
symbol and string-table emission remains the same. Links with aliases still
build the full map, including definitions made local by export policies.

Six alternating diagnostics against parent `54b1c751` measured symbol-table
emission at 8.980 to 7.335 ms for LLVM, 0.277 to 0.193 ms for many-object
dead stripping, and 0.317 to 0.228 ms for ordinary many-object linking. All
outputs matched and executed. A declared three-block, eight-round full-link
screen completed in 67 seconds:

| Workload | Change vs parent | Change vs fixed baseline | Baseline-copy control |
|---|---:|---:|---:|
| 12,000-function object, dead strip | +1.44% | -96.84% | -0.12% |
| LLVM application, dead strip | -1.56% | -66.32% | +0.03% |
| 2,000-object chain, dead strip | -1.48% | -4.52% | -2.11% |
| 2,000-object chain, ordinary link | -2.56% | -1.47% | -1.00% |

The unwind slowdown prompted one fixed confirmation: twelve blocks,
thirty-two rounds, four arms, and a 180-second cap. For this confirmation
the identical-binary control copied the current parent, matching the fast
candidate's timescale; the immutable original baseline remained a separate
comparison arm. It completed in 79 seconds:

| Comparison | Change | Simultaneous interval |
|---|---:|---:|
| Candidate vs parent | -0.829% | [-1.904%, +0.578%] |
| Candidate vs fixed baseline | -96.875% | [-96.916%, -96.835%] |
| Parent-copy control vs parent | -0.072% | [-1.346%, +0.967%] |

The apparent unwind slowdown did not repeat. **Overall 0.5% acceptance
remains unverified:** the focused parent comparison's upper bound exceeded
the budget, its control equivalence interval failed, and the other workloads
have only exploratory results. The initial many-object controls also varied
beyond the budget. The change is retained for eliminating unused work and
the measured symbol-table and full-link gains; these observations do not
establish non-regression within 0.5% across the workload set. Neither run
was extended after observing its results.

All benchmark outputs matched their executed reference bytes. Separate
three-run alternating memory diagnostics measured LLVM median peak resident
memory of 363.97 versus 364.03 MiB: effectively unchanged. One writer unit
test and 70 native tests passed, as did formatting and clippy. Native coverage
includes debug symbols, reverse-order alias chains, calling an exported alias
through `dlsym`, common symbols, dead stripping, and runtime execution.
Evidence is in `.tmp/macos-perf-20260906/alias-map/`:
`phase-comparison.json`, `screen-report.json`, `confirmation-report.json`,
and `memory-report.json`.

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

## WebAssembly scorecard

The [WebAssembly benchmark guide](scripts/WASM-BENCHMARKS.md) defines a durable
standard 53-workload corpus including Rust, LTO and real applications, thread
scaling through 16 and automatic sizing, independent confirmation, and
per-feature coverage reports. `prepare-wasm-scorecard.py` assembles that full
corpus; incomplete default campaigns fail and focused runs are labelled diagnostic.
The scorecard shares ELF's direct-exec timing, balanced schedules, paired
statistics, environment controls and input provenance helpers. Unsupported
Wasm modes stay visible; its CPU/RSS scope is explicitly narrower than the
ELF cgroup accounting.

## Required large-C++ corpus

`uv run --script scripts/bench-corpus.py --help` runs both the captured
application corpus and the large-C++ group. Neither group is optional in this
combined campaign. The individual runners remain useful for diagnostics.

The new group contains the archived Clang release, Blender release/debug and
Godot debug inputs from the Wild/Mold article, pinned to Zenodo record
21882261 (archive MD5 `b0f80c0367464bc93df37dee8582ef9c`, 27,026,675,752 bytes).
The content-addressed inventory is committed in `scripts/corpora/large-cpp.json.gz`;
the large input files stay outside Git. Prepare them with:

```sh
uv run --script scripts/prepare-large-cpp-corpus.py \
  --archive /path/to/bench.tar.gz --destination /path/to/corpus --download
```

Compare shipping Bald with explicitly selected rivals:

```sh
uv run --script scripts/bench-large-cpp.py \
  --inputs /path/to/corpus/bench --bald /path/to/bald \
  --rival mold=/path/to/mold --rounds 12 --json /path/to/results.json
```

The fixed matrix has 16 ext4 cases: all four workloads, fresh/reused output,
and fork/no-fork. All are full links with warmed inputs and Bald's cache off.
The runner verifies the input inventory before and after measurement, records
binary hashes and balanced round orders, checks same-arm output stability and
reuse inode identity, executes warmup outputs, and audits numeric ELF exports
against GNU ld. The linked Clang also compiles and runs a C program. Missing
exports remain visible and cannot qualify as wins. Runtime checks are limited
smoke checks, not complete upstream application suites.

`--require-wins` fails unless every case has a qualified paired 95% interval
favoring Bald. An inconclusive result is not a win. Reports preserve individual
losses; there is no aggregate that hides a losing output mode. `--filesystem
tmpfs --output-root /dev/shm` runs a separate diagnostic matrix. The canonical
four-thread scorecard and captured-corpus LTO strata retain their own contracts.

`scripts/bench-article.py` remains the same-output Bald candidate/control
microbenchmark for evaluating individual changes. These article inputs are now
known regression workloads; they remain outside PGO training but are no longer
unseen evaluation inputs.

Export audits use `scripts/elf_exports.py`. Do not parse readelf's whitespace
columns: GNU-unique bindings and IFUNC types can shift them under System V OSABI.

## Benchmark tools

- `scripts/bench-scorecard.py`: canonical Bald/Wild/Reld/Mold fixed matrix.
- `scripts/bench-captured-apps.py`: captured real-application links.
- `scripts/bench-linker-showcase.py`: large non-LTO linker-heavy cases.
- `scripts/bench-macho.py`: macOS cold-link comparison.
- `scripts/bench-cpu.py` and `scripts/bench-perf.py`: resource and PMU studies.
- `scripts/bench-threads.py`: worker-scaling studies.
- `scripts/bench-ab.py`: focused interleaved A/B comparisons.
- `scripts/bench-setup.sh`: reproducible local benchmark corpus setup.

Raw reports belong in external durable storage. They are deliberately not
committed to this repository.

The large-C++ runner also poisons every byte of an existing output and requires
an untimed full relink to reproduce the fresh output exactly, retaining its
inode. This catches skipped clearing of stale section padding. Builds must
finish before measurement; both corpus runners reject detected compiler
interference around timed samples.

For PGO training on this now-known population, set `BALD_LARGE_CPP_ROOT` to the
prepared `bench` directory when running `scripts/pgo-select.sh`. The training
corpus adds one cache-disabled full link per workload. These cases must no
longer be called unseen holdouts after training or tuning on them.
