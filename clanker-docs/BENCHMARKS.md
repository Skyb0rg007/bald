# Benchmarks

How Bald is measured, and the current results. Raw benchmark evidence stays
outside Git.

From the repository root, run the canonical scorecard with:

```sh
uv run --script scripts/bench-scorecard.py
```

It takes no workload, linker, run-count or thread-count options; a score is
comparable only when the complete fixed matrix runs. It rebuilds Bald from the
measured tree and builds Wild and Mold, all as plain release builds (no PGO
for any linker). Results recorded before 2026-10-09 compared PGO builds and are
not comparable.

## Cargo workspace rebuilds on Linux

Run `scripts/bench-cargo-workspace.py target/release/bald --jobs 4` with
Cargo, rustc, Clang, GNU date and strip on PATH. The harness generates an
offline workspace with a shared library and 16 integration-test executables.
It builds from scratch, edits one target twice, then edits the shared library
twice. Each job count starts with an empty target directory and linker cache.
The run uses one CPU first, then the requested number of CPUs and Cargo jobs.

The TSV reports the number of driver invocations, elapsed time from Cargo
launch to the last link, elapsed time through process teardown, and total
child CPU seconds. These measurements include compilation. Outside the timed
interval the harness checks every executable's result after each edit. It
also exercises link-then-rename, strip-in-place and delete-before-link with
successive edits. Use `--targets` to change the fan-out, and
`--linker-threads N` to pass `--threads=N` to the measured linker.

## Development iteration

Use a short, targeted comparison while changing code. With frozen baseline
and candidate binaries:

```sh
uv run --script scripts/bench-article.py \
  --control /tmp/base/ld.lld --candidate /tmp/candidate/ld.lld \
  --workloads chrome-release-x86_64 --name iteration \
  --input-root /home/user/reference/mold-readme-21882261/bench \
  --output-dir /tmp/bald-iteration
```

For already prepared scorecard inputs:

```sh
uv run --script scripts/bench-scorecard-dev.py \
  --control /tmp/base/bald --candidate target/release/bald \
  --workloads shared-dso,musl --rival mold \
  --output-dir /tmp/bald-scorecard-iteration
```

Both default to three paired rounds and check outputs; use a new output
directory each time (`--threads 0` selects automatic width).

| Purpose | Workloads | Output/fork modes | Paired rounds | Arms |
|---|---|---|---:|---|
| Edit loop | One affected workload and one guard | One relevant combination | 3 | Baseline and candidate |
| Broader development sweep | All 21 README workloads | One common combination, normally fresh/fork | 3 | Baseline and candidate, or one rival |
| Qualification | Full declared matrix | All required combinations | Measurement contract below | Declared competitors |

Short runs guide development; they do not establish a ranking. Do not
escalate a noisy development result into hundreds of observations to obtain a
passing bound: report it as inconclusive and move on or investigate the
mechanism. Qualification and large A/A studies need an explicit request.

`bench-article.py` uses the captured driver selection (`--bald-flavor auto`)
and passes `--no-gc-sections` before the captured response file for every arm,
since Wild enables GC by default. `--icf=all` captures require a functional
folding probe from every linker first; one that accepts the flag without
folding is ineligible. `--control-linker mold|wild` sets a rival control;
`--allow-layout-change` accepts rival layouts while keeping runtime, export
and determinism checks.

## Measurement contract

This covers ELF qualification; other runners' methods are in their runbooks
under [scripts/](../scripts/README.md).

- Invoke each linker directly through a small ready/go launcher prepared
  before the clock starts (`bench_exec.launch`). Replacing an inherited Python
  driver image inside the sample adds driver-heap-dependent work.
- Cold links use a fresh output and `BALD_CACHE=0`. Warm relinks are a
  separate capability and never appear in a cold-link comparison.
- Bald links without its default incremental layout unless a command asks
  for `--incremental`, since no rival has one.
- Headline links read warm inputs. Any change to input mapping, advice,
  readahead or read-versus-map policy must also be timed with uncached inputs
  (`scripts/bench-cold-inputs.py`); warm harnesses once hid a 5.5x cold
  regression.
- Write outputs to a disk-backed filesystem (ext4 on the reference hosts).
  tmpfs hides the filesystem work linkers differ on, and switching from ext4
  to tmpfs alone reversed some rankings; it is only a development diagnostic.
- Do not time on a nearly full disk: at 94% full, fresh-output writes on the
  i9 slowed 20-40%. The harnesses refuse to run with less than 10% or 20 GiB
  free after the output is written.
- Match fork mode across arms.
- Wall, CPU, completion and memory accounting start at the same pre-exec
  boundary. Caller wall stops when the linker parent exits; completion and
  process-tree resources continue until descendants drain.
- Content-address every file an untimed provenance link opens and reject
  inputs that change during the suite.
- Remove ambient linker, allocator, Rayon, compiler and loader tuning from all
  arms. Record host, toolchain, affinity, cgroup controls, hashes, load and
  arm order. Do not measure while compilers run.
- Execute every executable output; load and call shared-library outputs. Say
  so when verification is structural only.
- Report the geometric mean of paired ratios, `exp(mean(log(B/A)))`, over
  order-balanced rounds, with a Student-t interval on the log ratios
  (`scripts/bench_stats.py`).
- A verdict needs the interval to clear a 1% margin: a win lies wholly above
  1.01, a loss wholly below 0.99, parity wholly inside, anything else is
  inconclusive.
- The large-C++ runner and scorecard may stop after round 4 only on a 99.5%
  interval and after round 8 on a 99% one; the final verdict uses 96.5%.
  Alternatively predeclare `bench-large-cpp.py --fixed-rounds N` (even, at
  least 12) with one final 95% interval. Never extend a failed run.
- Suite-wide claims use Holm-adjusted verdicts across all comparisons
  (`family_verdict`) at a 5% family-wise error rate, with win/loss directions
  in one joint family.
- Qualification includes A/A controls (Bald against a byte-identical copy). A
  control reporting a win or loss warrants investigation; do not increase the
  count to obtain a passing verdict. `all_wins` requires A/A parity and
  family-adjusted wins.
- `--isolate-rival-failures` keeps a failing rival unqualified (never a win)
  while the other arms are timed.
- Time no link while other processes keep more than one CPU busy. Where a wide
  rival's link leaves clocks down for the next (the i9 after Mold's ClickHouse
  links), `--settle SECONDS` pauses before each link for as long as the
  previous one ran, up to the cap.
- A published large-C++ result must hold in two independent sessions on the
  reference host, ideally one after a reboot: one session's intervals
  understate the uncertainty (19 of 84 first-session estimates lay outside the
  second session's interval, up to 29% for one case). `scripts/bench-qualify.sh`
  runs a host's share (`SESSIONS=2` for publication).
- The i9 excludes TensorFlow debug: its reused-output links are swap-bound
  there, which measures the host.
- Keep non-LTO, ThinLTO, full-LTO and unknown-LTO populations separate.
- Report per-case losses, and reused-output full links separately from cached
  relinks.
- Inputs used for PGO training are regression cases, not evidence of
  generalization.
- Do not mix results across report schemas, launcher boundaries, or PGO and
  plain builds.

Memory uses cgroup `memory.peak` when available; the fallback is sampled
aggregate RSS, which can miss transients and double-count shared pages.

No single corpus establishes a ranking: broad claims need the
captured-application corpus and the large-C++ corpus together.

## Current results

These snapshots identify the measured workloads and hosts. The PE/COFF,
Mach-O and WebAssembly results use the measurement methods in their sections.

### ELF canonical scorecard

Every linker runs at four threads over 17 workloads: six PGO-trained and
eleven held out. The ninth held-out row, the Rust compiler's
`librustc_driver.so` link (`rustc-driver`), was added on 2026-12-04, after
the results below. The tenth and eleventh, added on 2026-12-05, are Zed's
debug executable (`zed-debug`: 10k objects, 2M GOT references, 1.4 GiB
output) and Bevy's `dynamic_linking` library (`bevy-dylib`: 806k exports, a
204 MB version script, 2.4 GiB output). No full run includes them yet.
Every row is a cold full link to a fresh output on the checkout's
disk, `BALD_CACHE=0`, warm inputs. There is no incremental comparison because
no rival has a compatible incremental mode. `w6-nogc` and `w8-gc` link
[`perf/workloads/llvm-driver.cpp`](../perf/workloads/llvm-driver.cpp) against
LLVM's static libraries.

EPYC 9V74 cloud host (five visible CPUs, four-CPU quota, 16 GiB, disk-backed
OverlayFS), plain builds, 2026-10-17: 28 individual wins, zero losses; the
joint suite calculation establishes 10 wins, zero losses, 18 not established.

| Population | Wild/Bald | Mold/Bald |
| --- | ---: | ---: |
| Trained (6) | 1.683 [1.594, 1.765] | 2.036 [1.912, 2.159] |
| Held out (8) | 1.584 [1.513, 1.674] | 1.966 [1.898, 2.035] |

Equal-workload geomeans with 95% intervals. On a 32-vCPU Neoverse-N1 host
(2026-10-11, plain builds) Bald won 27 of 28, losing 2.9% to Wild on `w8-gc`.
Bald's peak memory is above Wild's on most rows and below Mold's on every row.

The first full run with `rustc-driver`, at `f1d9340943` on a 96-CPU EPYC 9454P
with ext4 (2026-12-04), had Bald ahead in all 30 headline comparisons; the
family-wise calculation establishes 15 wins and no losses. Its rows:

| Threads | Bald | Wild/Bald | Mold/Bald |
| --- | ---: | ---: | ---: |
| 1 | 556 ms | 1.353 [1.337, 1.369] | 1.293 [1.277, 1.310] |
| 4 | 245 ms | 1.193 [1.129, 1.261] | 1.257 [1.186, 1.333] |
| 96 | 184 ms | 1.551 [1.285, 1.871] | 1.961 [1.636, 2.349] |

Bald's peak memory on this row, 911 MiB, is above Mold's (711 MiB) and
Wild's (568 MiB). The whole held-out set: Wild/Bald 1.468 [1.444, 1.494],
Mold/Bald 1.328 [1.307, 1.352].

### ELF Linux application links

On 2026-12-03, `scripts/bench-large-cpp.py` compared Bald `bf090fac41` with
Mold on seven workloads from the Mold README corpus. Each workload used 12
paired rounds with fresh outputs on ext4, warm inputs, fork mode, and Bald's
cache disabled. The equal-workload geometric mean speedup was **1.56×**.

| Workload | Mold/Bald |
| --- | ---: |
| Clang debug | 1.66× |
| Clang release | 1.70× |
| ClickHouse release | 1.48× |
| Firefox debug | 1.56× |
| Firefox release | 1.51× |
| Godot release | 1.87× |
| Chrome x86-64 release | 1.24× |

### Rust compiler (ELF)

On 2026-12-04, Bald at `7083d662e7` and Mold 3.0.0 (`331ac66366`) replayed
the optimized stage 1 `librustc_driver.so` link from upstream Rust 1.100.0
(`0ef1bc386`) on an EPYC 9454P with ext4. Each setting used 20
order-balanced pairs with warm inputs, fresh outputs, default fork behavior,
and Bald's cache and incremental layout disabled. Times are medians to
linker parent exit. Intervals are 95% confidence intervals on the paired
Mold/Bald time ratio.

| Threads | Bald | Mold | Mold/Bald |
|---|---:|---:|---:|
| 4 each | 274 ms | 313 ms | 1.169 [1.114, 1.227] |
| Linker defaults | 211 ms | 265 ms | 1.270 [1.208, 1.335] |

Both linkers opened the same 275 files (567 MiB), including the shared LLVM
library. Bald produced a 146.2 MiB driver and Mold produced a 148.7 MiB
driver. Both matched the original driver's 22,729 exported symbols. The
compiler loaded each replayed driver and compiled a program that ran
successfully.

The same day, before the changes `f3f3521781` to `7083d662e7`, the 4-thread
ratio was 0.743 [0.724, 0.763] and the default-thread ratio 0.755
[0.726, 0.784]. Against that earlier Bald (`281eb1aba4`), current Bald linked
the driver 1.83x faster and ripgrep's debug build with
`--compress-debug-sections=zlib` 2.2x faster, while the 144 captured
application links (geomean 0.998 [0.991, 1.006] non-LTO), the large C++
release and debug builds, and the instruction gate were unchanged.

On 2026-12-05, `103232eafc` prepared the output during input loading for
links whose leading inputs are heavy and whose trailing ones are light. This is
the driver's shape: its own codegen units come first, its crate rlibs last.
The same replay was run twice for this commit and twice for its parent,
interleaved. Memory was compacted first: with no free 2 MiB blocks, Mold's
default-thread median drifted from 265 ms to 314 ms between runs.

| Threads | Bald | Mold | Mold/Bald | Parent's Mold/Bald |
|---|---:|---:|---:|---:|
| 4 each | 237, 241 ms | 310, 306 ms | 1.293 [1.252, 1.335], 1.290 [1.264, 1.317] | 1.179, 1.160 |
| Linker defaults | 151, 156 ms | 274, 271 ms | 1.871 [1.789, 1.955], 1.797 [1.735, 1.861] | 1.282, 1.301 |

The preparation runs on up to 16 helper threads, outside the
`--threads` worker limit. At `--threads=4` this Bald averaged 8.0 busy CPUs
on the driver link, against 3.9 for its parent, 3.5 for Mold and 3.4 for
Wild (`perf stat` task-clock over wall time). Pinned to four CPUs with
`taskset -c 0-3` (20 pairs), Mold/Bald was 1.274 [1.256, 1.292], against
1.204 [1.182, 1.227] for the parent, and the change was 1.041
[1.019, 1.063] times faster.

Since 2026-12-05, an explicit `--threads=N` (or `BALD_THREADS`) also bounds
these helpers, to N/4 and none below four workers, so a 4-thread Bald uses
3.9-4.2 CPUs like its rivals. With it, at 4 threads on the EPYC (10 pairs),
Mold/Bald was 1.43 on the driver, 1.65 on `zed-debug`, 1.57 on
`bevy-dylib`, 1.42 on Clang release, 1.27 on Firefox release and 1.40 on
Chrome release; Wild/Bald was 1.20 to 1.66 on the same rows and `w6`/`w10`.
Scorecard 4-thread and 1-thread results recorded before that date include
the extra helper CPUs.

In a paired A/B against its parent commit, the change made the driver link 1.50
[1.44, 1.57] times faster at default threads and 1.20 [1.13, 1.28] times
faster at 4 threads. The gate workloads, the large C++ release and debug
builds, and the 144 captured application links are unchanged; none of them
takes the new route.

At `da3d7d83ce` (2026-12-05), with helpers inside the `--threads` limit,
two replays of 20 pairs gave Mold/Bald 1.502 [1.478, 1.526] and 1.506
[1.460, 1.554] at 4 threads (Bald 203-207 ms, Mold 310-313 ms), and 1.985
[1.936, 2.037] and 1.984 [1.910, 2.060] at linker defaults (Bald 127-128 ms,
Mold 255-257 ms). The rise over the table above is the host, not the code:
these runs had over a thousand free 2 MiB blocks against at most about 200
before, and `103232eafc` itself measured 1.46-1.47 and 2.03-2.08 alongside
them. Bald's arenas use huge pages when they are free; Mold's times moved
little. Expect about 1.3 and 1.8 on a fragmented host, 1.5 and 2.0 with free
huge pages.

See the [capture and replay instructions](../scripts/README.md#rust-compiler-link).

### Captured applications

144 final links from 133 projects (135 non-LTO, nine full-LTO), primarily an
acceptance gate. 2026-10-09, EPYC devbox, ext4, PGO builds of all linkers,
Holm-adjusted across 288 comparisons:

| Rival | Wins | Losses | Inconclusive | Unavailable | Non-LTO `rival/Bald` | Full-LTO |
|---|---:|---:|---:|---:|---:|---:|
| Mold | 140 | 0 | 4 | 0 | 2.140 | 1.062 |
| Wild | 142 | 0 | 1 | 1 | 2.838 | 1.076 |

The inconclusive rows are full-LTO links dominated by the compiler backend.

### Large C++ (Mold README corpus)

- Linux ARM host, plain builds, all 84 cases: 83 Mold wins, zero losses, one
  not established, Mold/Bald **1.410**.
- EPYC 9454P (PGO builds, 2026-10-09, earlier statistics): 84 of 84 in two
  sessions, 1.673 and 1.632. i9-14900K (2026-10-07): 79 of 80, 1.295.
- 2026-10-18 integrated-main Ryzen matrix (plain): 14 Bald wins, one Mold win
  (Chrome ARM debug reuse/fork), 69 not established.

Runs against an earlier Mold release, which misplaced a `chrome-debug-arm64`
branch, compared against wrong output.

### PE/COFF (Windows)

Native Windows links of public applications replayed with
`scripts/bench-windows-apps.py`: fresh full links with a full PDB,
`BALD_CACHE=0`, warm inputs; every output passed runtime and LLDB checks.
2026-12-06, AMD EPYC 9254 (24 cores, 48 threads, Windows Server 2025) after a
reboot, Bald 5e419f9316, medians of eight rounds in position- and
predecessor-balanced order, rival/Bald paired median ratios with 95%
bootstrap intervals ("Fastest RAD" is the faster of RAD 0.9.28-alpha's two
page modes; Bald beat both modes and LLD in all 48 rounds):

| Program | Bald | Fastest RAD/Bald | LLD/Bald |
|---|---:|---:|---:|
| SQLite 3.50.4 | 35.0 ms | 2.17 [2.03, 2.18] | 2.26 [2.15, 2.27] |
| ripgrep 15.1.0 | 96.5 ms | 1.69 [1.66, 1.70] | 2.12 [2.09, 2.14] |
| Godot 4.4.1 | 0.851 s | 1.43 [1.43, 1.45] | 3.23 [3.18, 3.26] |
| Clang 22.1.8 | 0.763 s | 1.69 [1.65, 1.71] | 3.10 [3.06, 3.13] |
| LLD 22.1.8 | 0.483 s | 1.63 [1.60, 1.64] | 2.95 [2.90, 2.98] |
| Blender 4.5.3 | 1.560 s | 1.53 [1.48, 1.55] | 2.44 [2.31, 2.47] |

Chromium's `chrome.dll` (pinned revision, monolithic full-debug build, 23,844
inputs) replayed with `scripts/bench-chromium-windows.py`: 2026-12-06, the
same EPYC 9254 host, Bald 5e419f9316, one warmup and six balanced rounds per
arm, every output passed the runtime and LLDB probes. Paired median ratios,
rival/Bald, with 95% bootstrap intervals; Bald was fastest in every round:

| Linker | Median | Rival/Bald |
|---|---:|---:|
| Bald | 10.70 s | |
| LLD 24 (Chromium's) | 24.33 s | 2.27 [2.25, 2.29] |
| RAD 0.9.28-alpha, large pages | 30.36 s | 2.84 [2.82, 2.87] |
| RAD 0.9.28-alpha | 32.92 s | 3.08 [3.06, 3.12] |

RAD omits the CFG tables and CET metadata the command asks for; Bald keeps
both.

Incremental edits: `scripts/bench-incremental-windows.py` replays twelve
source edits to a Debug Clang 22.1.8 build (four files, three edits each)
and relinks `clang.exe` with each linker. 2026-12-06, the same EPYC 9254
host after a reboot, Bald 5e419f9316. Five replays, each from fresh outputs
after one untimed link per arm, with the arm order rotated so each arm takes
the fresh link first once; each link is timed as a build sees it (until the
output is complete and the build's pipes are released), with no arm running
beside another's leftover work. Medians across the replays, ranges in
brackets (`scripts/summarize-incremental-windows.py`); every output passed
its checks:

| | Fresh link | Edit a body, comment or new helper (median of 9) | Edit adding an `#include` and a new import (median of 3) | All 13 links |
|---|---:|---:|---:|---:|
| Bald `/INCREMENTAL` | 1.87 s [1.84, 1.89] | 0.72 s [0.71, 0.77] | 1.75 s [1.72, 1.82] | 13.8 s [13.6, 13.8] |
| Bald `/INCREMENTAL:NO` | 1.77 s [1.75, 1.83] | 1.78 s [1.77, 1.79] | 1.82 s [1.81, 1.83] | 23.3 s [23.2, 23.3] |
| RAD 0.9.28-alpha | 3.16 s [3.13, 3.21] | 3.24 s [3.23, 3.32] | 3.23 s [3.20, 3.28] | 43.4 s [42.9, 44.0] |
| LLD 22.1.8 | 7.03 s [7.01, 7.07] | 7.06 s [7.04, 7.07] | 7.06 s [7.04, 7.10] | 91.8 s [91.7, 91.8] |
| MSVC `link.exe /INCREMENTAL` (14.52) | 11.92 s [11.79, 12.03] | 12.72 s [12.67, 12.80] | 12.81 s [12.66, 13.22] | 147.3 s [145.5, 150.6] |

Bald patched the image for all 60 edits. An edit that adds an `#include`
reorders the object's declarations, so Bald selects archive members again,
which costs most of a full load. A fresh `/INCREMENTAL` link costs about
0.1 s more than a plain one: it also lays out objects for patching and builds
the relink cache the patches use.

The previous snapshot (2026-11-24 to 26, Ryzen 9 9950X, 16 cores) measured
Bald 1.15-1.66 times faster than the fastest RAD and 1.65-2.13 times faster
than LLD on the applications above, and 12.44 s for `chrome.dll`. The hosts
differ, so the two snapshots do not measure a change in Bald.

See the [Windows runbook](../scripts/windows-perf.md).

### Mach-O

2026-12-03, Apple M4 (4P+6E, APFS), macOS 26.1 with SDK 26.1. Bald is the
release build of `68366dbe15`. The other linkers are Apple
`ld` 1230.1 and Homebrew `ld64.lld` 23.1.0. Each row used identical inputs
and link arguments across linkers, with `-O2` for the LLVM links. We removed
the output before each sample, disabled Bald's cache and incremental layout,
and used its default fork mode. Times are medians of 11 rounds with rotating
linker order. Ratios divide the other linker's median by Bald's and include
95% paired bootstrap intervals. The README's Mach-O figures are geometric
means across these 14 rows.

| Program | Bald | Apple `ld` | `ld64.lld` 23.1.0 |
|---|---:|---:|---:|
| clang 21 | 137 ms | 1.51 [1.49, 1.53] | 2.08 [2.05, 2.09] |
| lld 21 | 82 ms | 1.44 [1.44, 1.48] | 2.06 [2.05, 2.09] |
| opt 21 | 74 ms | 1.48 [1.45, 1.50] | 2.12 [2.07, 2.15] |
| libLLVM.dylib 21 | 90 ms | 1.35 [1.34, 1.35] | 2.17 [2.15, 2.18] |
| swift-format, release (SwiftPM) | 74 ms | 1.53 [1.53, 1.55] | 2.31 [2.30, 2.32] |
| ruff, debug | 92 ms | 1.56 [1.45, 1.60] | 2.69 [2.50, 2.72] |
| ruff, release (ThinLTO) | 58 ms | 1.74 [1.72, 1.76] | 2.58 [2.53, 2.60] |
| typst, debug | 133 ms | 1.71 [1.68, 1.73] | 2.92 [2.89, 2.95] |
| typst, release (ThinLTO) | 48 ms | 1.64 [1.61, 1.66] | 2.35 [2.30, 2.37] |
| Bald (September 2026 source), debug | 263 ms | 1.59 [1.57, 1.62] | 2.91 [2.87, 2.93] |
| rust-analyzer, debug | 233 ms | 1.59 [1.58, 1.60] | 3.22 [3.19, 3.23] |
| rust-analyzer, release | 65 ms | 1.81 [1.74, 1.85] | 2.86 [2.80, 2.88] |
| ripgrep, debug | 28 ms | 1.87 [1.78, 1.92] | 2.83 [2.70, 2.85] |
| ripgrep, release | 16 ms | 2.01 [1.97, 2.04] | 2.56 [2.50, 2.57] |

The LLVM 21.1.0, rust-analyzer (`3332931`), and ripgrep 15.2.0 rows use
October captures. We rebuilt the other inputs from SwiftFormat 602.0.0
with Swift 6.2.1, Ruff 0.16.9 and Typst 0.14.2 with Rust 1.99.0, and
Bald `b205f7ac01` with Rust 1.97.1. Ruff and Typst release inputs use
ThinLTO. Each linker's output passed the same smoke check for its row.
The [September scorecard](https://github.com/kevinheavey/bald/blob/b205f7ac010535733b947e83be2f33cad8d6e56c/BENCHMARKS.md#real-programs)
has different input captures and cannot be used to calculate a
release-to-release speedup.

A separate check on the larger Bald 1.0.0 debug build is not in the table.
Medians of 5 runs were 1.09 s for Bald, 1.44 s for Apple `ld` and 2.61 s
for `ld64.lld`, and every output ran.

### ELF cross-links on macOS

On the M4 (2026-10-13), across static, PIE and shared synthetic x86-64 and
AArch64 links, Mold/Bald is 2.45–2.84 and LLD/Bald 2.13–2.81
(`scripts/bench-cross-elf.py`; screening only).

### WebAssembly and many-core

On 2026-12-03, Bald ran the 49-workload scorecard on an AMD EPYC 9454P
against LLD 23.1.4 and Wild `6a9928141e`: `87c01ff3f8` for 45 workloads and
`73abf59c8b` for the four its later changes affect (`core-lto-thin`,
`core-lto-full`, `rust-ripgrep`, `core-data-16mib`), re-measured as a
standard selection. The eight-thread confirmation pass measured these
geometric mean speedups across comparable workloads.

| Competitor | Workloads | Speedup | 95% interval |
| --- | ---: | ---: | ---: |
| LLD | 49 | 4.84× | 4.79–4.89× |
| Wild | 36 | 1.72× | 1.70–1.73× |

Bald won every comparable cell at every thread count: 196 against LLD and
144 against Wild. Wild failed the link or output checks on the other 13
workloads. At eight threads Bald took 0.87× LLD's time for full LTO and
0.76× for ThinLTO.

The [WebAssembly benchmark guide](../scripts/WASM-BENCHMARKS.md) defines the
49-workload Wasm scorecard; the [many-core scorecards](../scripts/bench-many-core.md)
cover Wasm and RISC-V scaling.

## How to read the results

- Small links can be dominated by process and output setup; very large links
  expose different scaling limits.
- A wall-time win does not imply lower CPU or memory. Early caller exit makes
  completion latency a distinct metric.
- LTO measurements include work the linker orchestrates.
- "Lower latency" is `1 - Bald/Wild`; speedup is `Wild/Bald`.

Rejected experiments are in [clanker-docs/performance-notes.md](performance-notes.md).

## Large-C++ corpus

The 21 workloads in
[Mold's README](https://github.com/rui314/mold/blob/99d79c429bda8630330c806b33ca724a770ac637/README.md#benchmark):
Blender, Chromium, Clang, ClickHouse, Firefox, Godot, LibreOffice, PyTorch
and TensorFlow in debug and release, plus Chromium debug/release ARM64 and
Firefox debug ARM64. PGO selection trains on some of them
([pgo/README.md](../pgo/README.md)).

Inputs are pinned to [Zenodo record 21882261](https://zenodo.org/records/21882261)
(archive MD5 `b0f80c0367464bc93df37dee8582ef9c`, 27,026,675,752 bytes;
inventory `scripts/corpora/mold-readme.json.gz`). The workloads are about
133.1 GiB; upstream recommends 200 GiB of free ext4 and 64 GiB of RAM. All 21
also complete sequentially with 16 GiB of RAM on a 20 GiB scratch volume.

```sh
uv run --script scripts/prepare-large-cpp-corpus.py \
  --archive /path/to/bench.tar.gz --destination /path/to/corpus --download

uv run --script scripts/bench-large-cpp.py \
  --inputs /path/to/corpus/bench --bald /path/to/bald \
  --bald-flavor ld.lld \
  --rival mold=/path/to/mold --require-wins \
  --json /path/to/results.json
```

The default matrix has 84 cases: 21 workloads × fresh/reused output ×
fork/no-fork, full links, warm inputs, cache off. `--suite article` selects
the older 16-case matrix; `scripts/bench-corpus.py` runs the captured and
large-C++ corpora together. `--workload NAME` and `--case fresh.fork` select
subsets (recompute family statistics across all cells before a full-suite
claim); `--resume` continues a report.

Things the runner does that are easy to get wrong by hand:

- `--bald-flavor` matters: GNU and LLD policies select different archive
  members and export sets (the source of twelve originally unqualified
  PyTorch and ClickHouse comparisons). `ld.lld` matches Mold/LLD. Mold's
  `--reproduce` accepts both dialects, so GNU-style options in a capture do
  not identify the original driver.
- Fresh outputs are removed after validation before the next arm links;
  retaining a rival's giant output caused memory pressure.
- Every byte of an existing output is poisoned and an untimed relink must
  reproduce the fresh output exactly, catching stale padding when the inode
  is kept.
- Exports are audited against a reference that supports CREL
  (`0x40000014`): LLD 22 does, LLD 18 silently ignores those relocations. A
  relocation probe checks every linker first. Keep an `ld.lld` wrapper path
  for Rust's bundled LLD, since the invocation name selects the flavor.
  Allowed export differences: `_end`, `_edata`, `__bss_start`, and
  TensorFlow's `__start_linkarr_upb_AllExts`/`__stop_linkarr_upb_AllExts`.
  Use `scripts/elf_exports.py`: readelf's columns shift for GNU-unique
  bindings and IFUNC types.
- Smoke runs (`--version`) cover Blender, Chromium, Clang, ClickHouse and
  Godot; ARM64 outputs run under `qemu-aarch64-static` with `--arm64-runtime
  DIR` (`scripts/fetch-arm64-runtime.sh DIR`). A `--version` run does not
  catch wrong code on unreached paths: a Chromium ARM64 build with misplaced
  16-byte constants still printed its version.

## Benchmark tools

- `scripts/bench-scorecard.py`: canonical Bald/Wild/Mold matrix.
- `scripts/bench-captured-apps.py`: captured real-application links.
- `scripts/bench-rustc.py`: the Rust compiler's `librustc_driver.so` link,
  captured from a Rust bootstrap and replayed against Mold.
- `scripts/bench-large-cpp.py`, `scripts/bench-corpus.py`,
  `scripts/bench-article.py`: large-C++ corpus.
- `scripts/bench-cold-inputs.py`: uncached-input timing.
- `scripts/bench-linker-showcase.py`: large non-LTO linker-heavy cases.
- `scripts/bench-macho.py`: macOS cold-link comparison.
- `scripts/bench-cpu.py`, `scripts/bench-perf.py`: resource and PMU studies.
- `scripts/bench-threads.py`: worker scaling.
- `scripts/bench-ab.py`: focused interleaved A/B comparisons.
- `scripts/bench-setup.sh`: local benchmark corpus setup.

[scripts/README.md](../scripts/README.md) catalogs the rest.

## Incremental coverage and cold setup costs

Measure cache-disabled, cache-producing, null, edited warm and declined paths
separately; do not average a warm regression away with other wins.

`scripts/bench-relink-vs-cold.py` compares incremental latency against a
cache-disabled full link in the same binary, since candidate/baseline parity
cannot catch a path that was already slower than a full link:

```sh
python3 scripts/bench-relink-vs-cold.py --bald /path/to/candidate \
  --baseline /path/to/baseline --work /new/scratch/directory \
  --json /path/to/report.json --rounds 32 --bytes 65536
```

Exit 1 flags an incremental/cold interval entirely above 1; exit 0 is not
proof of parity. Intervals are unadjusted across cases.

New incremental coverage may justify a small cold setup cost above the usual
1.5% threshold after feature-specific review (absolute and relative cost,
newly patchable cases, warm benefit, profile); there is no blanket allowance.
`scripts/incremental_perf_policy.py REPORT.json` classifies such ratios (exit
0 pass, 1 regression, 2 cold setup review).

The relink fuzzers double as a latency screen:
`BALD_RELINK_FUZZ_TIMING=FILE` records each step's cached and cache-disabled
link, and `scripts/relink-fuzz-timing.py FILE` reports per-verdict ratios
(see [scripts/README.md](../scripts/README.md#relink-fuzzing)).
