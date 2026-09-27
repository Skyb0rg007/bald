# Benchmarks

This document defines the measurement contract and summarizes published results.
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
- Headline links read warm inputs. Any change to input mapping, advice,
  readahead or read-versus-map policy must also be timed with uncached inputs:
  `scripts/bench-cold-inputs.py` evicts only the workload's own files before
  every link and verifies with `mincore` that they left the cache. Warm
  harnesses hid a 5.5x cold regression from per-file `MADV_RANDOM` for six
  weeks ([record](scripts/results/cold-inputs-2026-09-27/README.md)).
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

The [2026-09-28 scorecard](scripts/results/scorecard-2026-09-28/README.md)
of the shipped `35d33bcd` build against PGO builds of Wild `dc695e66`, Reld
`92436c0a` and Mold 2.42.1 `99d79c42` (all source/corpus-matched; Mold keeps
its upstream-default mimalloc and no LTO). With every linker fixed at four
threads, Bald wins all 14 rows against all three competitors:

| Population | Workloads | `Wild/Bald` geomean | `Reld/Bald` geomean | `Mold/Bald` geomean |
|---|---:|---:|---:|---:|
| PGO-trained | 6 | **1.431x** [1.396, 1.448] | **1.429x** [1.397, 1.446] | **1.420x** [1.404, 1.455] |
| Held out | 8 | **1.533x** [1.510, 1.547] | **1.498x** [1.471, 1.513] | **1.457x** [1.439, 1.476] |

The fastest rival differs by row: Mold on seven, Reld on five and Wild on
two. The closest row is the PGO-trained GC self-link against Reld at
`1.149x` [1.129, 1.164]. The custom-section row measured `Wild/Bald =
2.446x`, `Reld/Bald = 2.340x` and `Mold/Bald = 1.772x`. The 09-02
publication (Mold at `32626eba`) measured Mold at 1.562x and 1.807x; Mold
2.42.1 closed most of that gap, while Wild and Reld are unchanged.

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

The [2026-09-27 captured qualification](scripts/results/captured-qualification-2026-09-27/README.md)
of the shipped `31d85dd7` build repeats that protocol: all 144 links valid,
all 135 non-LTO outputs byte-identical to the day's earlier build, and
**143 wins, zero losses, one inconclusive case (iotop full-LTO)** against
Mold and **143 wins, zero losses** against Wild (Wild fails Valkey
full-LTO). Non-LTO geometric means are 2.078x over Mold and 2.818x over
Wild.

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
This small-object corpus did not predict real Rust links; see the real-program
tables below.
An older 11.8 ms headline reused an existing output inode and was withdrawn.
The unchanged-input null-link path remains separate at roughly 3 ms median.

### macOS: ELF cross-links against Mold, and real programs

Homebrew Mold 2.41 has no Mach-O backend on macOS, but it runs there as an ELF
cross-linker. On 2026-09-25, on an Apple M4 (4P+6E, APFS), `bench-cross-elf.py`
timed 11 order-balanced rounds of fresh `--no-fork` links with `BALD_CACHE=0`
and default thread policies. The synthetic corpora are freestanding
`generate-cross-elf-corpus.py --cc "clang --target=..."` workloads. The Rust rows
replay Bald's own debug build for `*-unknown-linux-musl` (static-pie x86-64,
static aarch64; ~0.7 GB output, full DWARF). Outputs were checked structurally,
not executed. Medians, with Mold/Bald ratio and bootstrap 95% interval:

| Workload | Bald | Mold | Mold/Bald |
|---|---:|---:|---:|
| x86-64 static / pie / shared / dyn | 16.3 / 16.2 / 20.1 / 3.6 ms | 43.1 / 43.4 / 50.8 / 18.6 ms | 2.66 / 2.69 / 2.51 / 5.11 |
| aarch64 static / pie / shared / dyn | 18.5 / 18.9 / 23.9 / 3.7 ms | 54.0 / 54.3 / 64.7 / 18.9 ms | 2.90 / 2.86 / 2.71 / 5.06 |
| riscv64 static / pie / shared / dyn | 31.9 / 31.9 / 33.7 / 3.8 ms | 76.2 / 75.8 / 82.6 / 19.0 ms | 2.41 / 2.37 / 2.45 / 4.95 |
| Rust debug, x86-64 | 594 ms | 705 ms | 1.18 [1.13, 1.30] |
| Rust debug, aarch64 | 604 ms | 670 ms | 1.11 [1.08, 1.15] |

Every interval excludes 1. Before this round, Bald lost the aarch64 Rust link
(0.66). Each AArch64 object's `.eh_frame` `$d` mapping symbol was resolved by a
linear scan over every output frame, a quadratic 220 ms. Output writing is now
about half of either large link for both linkers.

#### Real programs

The same harness replayed real Rust links captured on the Mac: ripgrep 15.2.0
(`3fce3b5`, with its musl-only jemalloc allocator removed, since no musl C
toolchain was available), rust-analyzer (`1ad44dc`) and Bald itself, each debug
and release. The ELF rows cross-build for `*-unknown-linux-musl`, and every
aarch64 GOT relaxation was checked against its target symbol. The Mach-O rows
link natively with the SDK, run in default fork mode, and every linker's output
ran with identical ripgrep search output. Medians of 11 rounds, as ratios over
Bald, with 95% bootstrap intervals.

ELF, Mold 2.41 over Bald, default fork mode for both. In that mode a macOS Bald
child keeps a mapped output open for its own exit to close, because closing it
writes back its dirty pages after the parent has been released:

| Program | x86-64 debug | x86-64 release | aarch64 debug | aarch64 release |
|---|---:|---:|---:|---:|
| ripgrep | 2.33 [2.24, 2.36] | 2.67 [2.58, 2.72] | 2.44 [2.39, 2.49] | 2.60 [2.48, 2.67] |
| rust-analyzer | 1.99 [1.84, 2.10] | 1.76 [1.51, 1.83] | 1.68 [1.66, 1.74] | 1.87 [1.86, 1.89] |
| Bald | 1.70 [1.60, 1.78] | 2.48 [2.35, 2.74] | 1.50 [1.45, 1.63] | 2.48 [2.41, 2.63] |

Mach-O on arm64, Bald's median, with Apple `ld` and `ld64.lld` 23.1 over Bald.
Bald links on the four performance cores, and on all ten once a link has
20,000 input sections.
The C++ rows are final links from an LLVM 21 build (clang, lld and libLLVM
enabled); the Swift row is swift-format's SwiftPM release link. Every output
was run: clang compiled a program, lld and opt reported their versions,
swift-format formatted and linted its own sources identically to Apple
`ld`'s build, and ruff and typst matched it on their own inputs. ripgrep's and ruff's own
test suites (about 1,200 and 5,186 tests) pass with every test binary linked
by Bald. The LLVM
links pass `-O2`, at which both linkers fold identical functions no other
image can see (ld64's deduplication), and both discard unchosen weak
copies, so these rows compare equal work: Bald's `__text` is within 0.3%
of Apple `ld`'s on clang, lld and opt, and 1% on libLLVM. The bald-linked
clang compiles to the same objects as Apple `ld`'s build of it:

| Program | Bald | Apple `ld` | `ld64.lld` |
|---|---:|---:|---:|
| clang 21, RelWithDebInfo | 136 ms | 1.63 [1.59, 1.65] | 3.13 [3.10, 3.20] |
| lld 21 | 83 ms | 1.59 [1.56, 1.62] | 3.19 [3.16, 3.23] |
| opt 21 | 75 ms | 1.62 [1.60, 1.62] | 3.22 [3.17, 3.27] |
| libLLVM.dylib 21 | 97 ms | 1.38 [1.35, 1.39] | 3.17 [3.13, 3.20] |
| swift-format, release (SwiftPM) | 71 ms | 1.65 [1.65, 1.67] | 2.44 [2.40, 2.52] |
| ruff, debug | 162 ms | 1.78 [1.77, 1.81] | 3.29 [3.27, 3.31] |
| ruff, release (ThinLTO) | 61 ms | 1.83 [1.81, 1.85] | 2.78 [2.75, 2.81] |
| typst, debug | 104 ms | 1.81 [1.79, 1.82] | 3.03 [3.01, 3.05] |
| typst, release (ThinLTO) | 36 ms | 1.87 [1.83, 1.89] | 2.53 [2.49, 2.56] |
| Bald, debug | 228 ms | 1.75 [1.71, 1.76] | 3.15 [3.08, 3.18] |
| rust-analyzer, debug | 225 ms | 1.74 [1.73, 1.76] | 3.43 [3.38, 3.45] |
| rust-analyzer, release | 65 ms | 1.88 [1.85, 1.90] | 2.92 [2.87, 2.94] |
| ripgrep, debug | 26 ms | 2.17 [2.14, 2.26] | 3.13 [3.13, 3.18] |
| ripgrep, release | 14 ms | 2.55 [2.52, 2.59] | 2.95 [2.94, 2.99] |

The 2,000-object synthetic Mach-O corpus above had hidden a large loss here.
Before this work, Apple `ld` was 3.7 times faster on the Bald debug link:
finding each FDE's CIE, and each ARM64 optimization hint's section, scanned
linearly in objects that dead stripping splits into thousands of sections.
The rest came from parallel per-object phases, from interning names while
atoms split, and from writing the image while its pages are hashed for the
signature. The UUID is derived from those page hashes; every other output
byte is unchanged.

Mac source comparisons use a 0.5% cumulative slowdown budget per workload,
with simultaneous 95% bounds and A/A equivalence controls. The exploratory
optimization campaign did not establish that bound across its workload set;
its speedups must not be read as proof of 0.5% non-regression.

The detailed campaign record, including reverted candidates, controls, and
individual optimization results, is available in Git:

```sh
git show 4527d30b:BENCHMARKS.md
```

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
standard 49-workload corpus including Rust, LTO and real applications, thread
scaling through 16 and automatic sizing, independent confirmation, and
per-feature coverage reports. `prepare-wasm-scorecard.py` assembles that full
corpus; incomplete default campaigns fail and focused runs are labelled diagnostic.
The scorecard shares ELF's direct-exec timing, balanced schedules, paired
statistics, environment controls and input provenance helpers. Unsupported
Wasm modes stay visible; its CPU/RSS scope is explicitly narrower than the
ELF cgroup accounting.

## Required large-C++ corpus

The [2026-09-27 evening qualification](scripts/results/mold-qualification-2026-09-27-evening/README.md)
wins all 84 cases against Mold 2.42.1 with the shipped PGO build of
`31d85dd7`: every workload in fresh and reused output modes, with and without
fork. The geometric mean Mold/Bald ratio is 1.470; the lowest interval bound
is 1.055 (libmergedlo.so release fresh no-fork, 1.137). That morning's run
of the earlier build had one inconclusive case, Chromium release ARM64
reused no-fork, now 1.095 [1.064, 1.129]. The
[2026-09-24 qualification](scripts/results/mold-qualification-2026-09-24/README.md)
of a plain build also won all 84.

The [inconclusive-optimization combinations](scripts/results/inconclusive-combinations-2026-09-21/README.md)
test archive-scan sharing, a 48-worker/placement policy and stored-string
prefetch in all eight combinations: 32 balanced rounds across all sixteen
matched fork/output-mode cells, sharing one output inode for reuse. No bundle
passes the no-regression rule. Wider workers improve Godot reuse/no-fork but
regress Blender-debug fresh/no-fork. Archive sharing's approximately 0.9%
exploratory aggregate gain receives a separate 48-pair confirmation, which
finds a Blender-release reuse/fork regression. Runtime source and PGO remain
unchanged; these plain-build experiments are not new Mold qualifications.

The [input-size dispatch experiment](scripts/results/mold-dispatch-2026-09-21/README.md)
tests selecting the prefetch/XXH3 bundle for a 2–8 GiB existing input census.
Routing and cache-safety checks pass, but both dispatch implementations regress
on Godot reuse and are rejected. Production runtime source/PGO stay unchanged.

The [combined prefetch/XXH3 screen](scripts/results/mold-bundle-2026-09-21/README.md)
uses 64 pairs per case: Godot reused-output improves, but Blender debug
reused-output regresses. The bundle is rejected; runtime source/PGO stay unchanged.

The [Mold follow-up profiles and screens](scripts/results/mold-followup-2026-09-21/README.md)
compare current shipping binaries and independently test relocation prefetch
and XXH3 merge hashing. All twelve plain-build comparisons are inconclusive;
both candidates are rejected and production source/PGO remain unchanged.

The [merge-table sizing qualification](scripts/results/merge-allocation-2026-09-21/README.md)
retains all 16 clear wins over Mold in 48 pairs per cell, with matched fork
modes. Selective distinct-count sizing saves 492 MiB (3.30%) peak RSS on
Blender debug; eight incumbent comparisons establish no clear latency change.
Rejected variants and the non-reproduced early speedup are recorded separately.

`uv run --script scripts/bench-corpus.py --help` runs both the captured
application corpus and the large-C++ group. Neither group is optional in this
combined campaign. The individual runners remain useful for diagnostics.

The large-C++ group defaults to all 21 workloads in
[Mold's README](https://github.com/rui314/mold/blob/99d79c429bda8630330c806b33ca724a770ac637/README.md#benchmark):
Blender, Chromium, Clang, ClickHouse, Firefox, Godot, LibreOffice, PyTorch and
TensorFlow in debug/release, plus Chromium debug/release ARM64 and Firefox
debug ARM64. Both host-machine tables use these same inputs; running on one
host does not reproduce the other host's measurements. Artifact names use
`chrome-{debug,release}-{x86_64,arm64}` and `libmergedlo.so-{debug,release}`.

Inputs are pinned to [Zenodo record 21882261](https://zenodo.org/records/21882261)
(archive MD5 `b0f80c0367464bc93df37dee8582ef9c`, 27,026,675,752 bytes).
The full content inventory is committed in `scripts/corpora/mold-readme.json.gz`;
the large files and the bundled container image stay outside Git. Preparation
extracts only workload directories, excluding the container. The 21 workload
directories contain 211,934 files and about 133.1 GiB of file data before
filesystem overhead and benchmark outputs. The upstream artifact recommends 200 GiB free ext4 space and at least 64 GiB RAM (128 GiB
recommended). Use a new empty destination:

```sh
uv run --script scripts/prepare-large-cpp-corpus.py \
  --archive /path/to/bench.tar.gz --destination /path/to/corpus --download
```

Compare shipping Bald with explicitly selected rivals:

```sh
uv run --script scripts/bench-large-cpp.py \
  --inputs /path/to/corpus/bench --bald /path/to/bald \
  --rival mold=/path/to/mold --require-wins \
  --json /path/to/results.json
```

The default matrix has 84 ext4 cases: all 21 workloads, fresh/reused output,
and fork/no-fork. Use `--suite article` with both the preparer and individual
runner to retain the historical four-workload, 16-case regression matrix and
its `scripts/corpora/large-cpp.json.gz` inventory. Existing four-workload input
directories remain usable in that mode. The combined runner defaults to the
full suite; `--large-cpp-suite article` selects the historical group. All are
full links with warmed inputs and Bald's cache off.
Fork mode is matched across all arms: both linkers use their fork-enabled
defaults, or both receive `--no-fork`. Timing ends at the original process's
exit in either mode. Any teardown descendants are drained outside the timed
interval before the next sample; a retained stderr pipe cannot extend timing.
The runner verifies the input inventory before and after measurement, records
binary hashes and balanced round orders, checks same-arm output stability and
existing-output inode behavior, and audits ELF class, endianness, machine, output type
and numeric dynamic export names against an independent reference. The full
suite defaults to `ld.lld`, which can cross-link ARM64; `--reference PATH`
selects another reference. It must support the corpus's LLVM CREL section type
(`0x40000014`): LLD 22 works, while the system LLD 18 silently ignores these
relocations. A small relocation probe now checks every candidate, rival and
reference before any corpus links, so a zero exit status alone cannot qualify
an unsupported linker. Preserve an `ld.lld` wrapper path when using Rust's bundled
LLD; its invocation name selects the ELF flavor. Article mode retains GNU ld.
The original response files (including ICF and GC flags) are passed unchanged.
Reports list explicit reference export exceptions. Besides `_end`, `_edata`
and `__bss_start`, the two pinned TensorFlow inputs exclude
`__start_linkarr_upb_AllExts` and `__stop_linkarr_upb_AllExts`: their version
script localizes these symbols in GNU ld, Mold and Bald, while LLD 22 exports
them. Other section-boundary symbols remain subject to the export check.

Native Clang, Blender and Godot outputs receive runtime smoke checks; Clang
also compiles and runs a C program. Shared-library bundles and Chromium need
additional application runtime assets, and cross-target outputs cannot run
natively. Those cases explicitly record `runtime.status = "not-run"` with a
reason. Their timing qualification establishes link/ELF/export checks only,
not runtime correctness. Missing exports cannot qualify as wins. Unsupported
inputs and reference failures are recorded per workload, and remaining
workloads still run. Any failure keeps the report incomplete and exits nonzero.

A close case runs twelve rounds. After two, four and eight rounds (each a block
with every arm in every position equally often), a case whose paired 95%
interval for every rival clears parity by 25%, 10% or 5% respectively, in
either direction, is decided and stops. After two rounds the interval spans
both paired ratios, so only a lead far beyond timing noise decides then. Its report
records `early_stop_round`. Close cases run every round, and output stability
is still checked on the last round run. Most cases win by far more than the
margin, so this removes most of a full run's links without touching the ones
that decide qualification.

`--require-wins` fails unless every case has a qualified paired 95% interval
favoring Bald. An inconclusive result is not a win. Reports preserve individual
losses; there is no aggregate that hides a losing output mode. `--filesystem
tmpfs --output-root /dev/shm` runs a separate diagnostic matrix. The canonical
four-thread scorecard and captured-corpus LTO strata retain their own contracts.

`scripts/bench-article.py` remains the same-output Bald candidate/control
microbenchmark for evaluating individual changes. These article inputs are now
known regression workloads, and training with `BALD_LARGE_CPP_ROOT` includes
them in PGO. They are not unseen evaluation inputs. This runner defaults to
no-fork for both arms; `--fork` selects fork mode for both arms.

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

Published summaries and selected evidence live under `scripts/results/`.
Keep large raw reports in external durable storage.

The large-C++ runner also poisons every byte of an existing output and requires
an untimed full relink to reproduce the fresh output exactly; that relink ends
the first reused case. Only a workload's first case has a warm-up round, which
is also the traced provenance link: later cases start with warm inputs and
existing outputs, and validate each arm's first output after its timed link.
An output byte-identical to one already validated for the same arm and
workload carries that validation instead of repeating it. The full suite
records whether each linker retains or replaces the inode: Mold normally
replaces shared-library outputs. Reuse means the output path exists before
the invocation; it does not override the linker's normal replacement policy.
The byte comparison catches skipped clearing of stale section padding when
the inode is retained. `--resume` keeps completed cells only after checking
the input inventory, resolved inputs, binaries, host and measurement settings;
unfinished and failed cases are retried. Builds must
finish before measurement; both corpus runners reject detected compiler
interference around timed samples.

For PGO training on this now-known population, set `BALD_LARGE_CPP_ROOT` to the
prepared `bench` directory when running `scripts/pgo-select.sh`. The training
corpus adds one cache-disabled full link per workload. These cases must no
longer be called unseen holdouts after training or tuning on them.
