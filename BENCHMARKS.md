# Benchmarks

This document defines how Bald is measured and summarizes the current
results. Records under `scripts/results/` summarize provenance and losses;
raw benchmark evidence stays outside Git. Older rounds are in Git history
(`git show fea4df2e:BENCHMARKS.md` for rounds 1-375,
`git show 25de46c9:BENCHMARKS.md` for the macOS campaign).

Run the canonical scorecard with:

```sh
uv run --script scripts/bench-scorecard.py
```

It takes no workload, linker, run-count or thread-count options; a score is
comparable only when the complete fixed matrix runs. It rebuilds Bald from the
measured source tree and builds Wild and Mold, all as plain release
builds: PGO is switched off for every linker, so results compare unprofiled
builds with unprofiled builds. Results recorded before 2026-10-09 compared PGO
builds and are not comparable. Source and binary hashes are recorded in
provenance. Reld was dropped from the matrix on 2026-10-09: on ELF it is built
on Wild, so it mostly repeated Wild's result. Results recorded below that
include a Reld column are history.

## Development iteration

Use a short, targeted comparison while changing code. `bench-article.py`
defaults to three paired rounds, reused output, and ext4; specify the affected
workload explicitly. For example, with frozen baseline and candidate binaries:

```sh
uv run --script scripts/bench-article.py \
  --control /tmp/base/ld.lld --candidate /tmp/candidate/ld.lld \
  --workloads chrome-release-x86_64 --name iteration \
  --input-root /home/user/reference/mold-readme-21882261/bench \
  --output-dir /tmp/bald-iteration
```

For already prepared scorecard inputs, use the same short loop without
building binaries or preparing the suite:

```sh
uv run --script scripts/bench-scorecard-dev.py \
  --control /tmp/base/bald --candidate target/release/bald \
  --workloads shared-dso,musl --rival mold \
  --output-dir /tmp/bald-scorecard-iteration
```

This defaults to three paired rounds, fresh outputs, and four threads. It
checks warm-up and final output bytes and runtime behavior, requires byte
identity between source variants, and records binary hashes and commands.
Use a new output directory each time; `--threads 0` selects automatic width.

Choose the relevant fresh/reuse and fork modes, and run correctness checks
alongside the affected cases. These short runs guide development; their
intervals do not establish a qualified ranking. Reserve the complete scorecard
and Mold README suite for milestones. Do not use hundreds of confirmation
rounds, identical-copy parity studies, or the full regression matrix as the
routine edit/build/measure loop.

Use the following cost limits when choosing a run:

| Purpose | Workloads | Output/fork modes | Paired rounds | Arms |
|---|---|---|---:|---|
| Edit loop | One affected workload and one guard | One relevant combination | 3 | Baseline and candidate |
| Broader development sweep | All 21 README workloads | One common combination, normally fresh/fork | 3 | Baseline and candidate; optionally one rival instead of baseline |
| Qualification | Full declared matrix | All required combinations | Measurement contract below | Declared competitors |

Development runs use `bench-article.py`, without A/A campaigns. Aim for a
few minutes per edit; reduce the selected cases when setup or large links
make that impractical. Expand modes only when the change affects them. A
21-workload, one-mode, three-round sweep has one sixteenth of the timed
rounds per arm of the 84-case, twelve-round matrix; setup still costs time.
It is a diagnostic, not a qualified suite ranking.

Do not escalate a noisy development result into hundreds of observations
to obtain a passing confidence bound. Report it as inconclusive and move on
or investigate the mechanism. Expensive qualification and large A/A studies
require a separate, explicit request for that level of validation; a request
to run the README workloads alone does not authorize that escalation.
Historical reports record their chosen counts as provenance, not as run
templates. In particular, their 512-pair controls are not a recommended default.

The article runner uses the canonical suite's captured driver selection
(`--bald-flavor auto`), and records the selected flavor in each cell.
It supplies `--no-gc-sections` before the captured response file for every
arm and reference: captured GC options override that GNU/LLD default.
Older article rows without an explicit GC option compared Wild's enabled
default against Bald/Mold's disabled default; keep those policy observations
separate from matched comparisons.
Captures requesting `--icf=all` also require a successful functional folding
probe from both programs and the reference before any workload is timed.
A linker that accepts the flag without folding is feature-ineligible.
For a rival control, set `--control-linker mold` or `--control-linker wild`;
Wild then receives its `--thread-count` option. Use `--allow-layout-change`
for rival output layouts, retaining runtime, export, and determinism checks.

## Measurement contract

This contract covers ELF qualification. Other runners' methods are described
in their runbooks under [scripts/](scripts/README.md).

- Invoke each linker directly. Compiler-driver discovery and setup are outside
  the timed interval; linker-controlled LTO plugin and backend work is inside.
  Prepare a small ready/go launcher before starting the clock. Replacing an
  inherited Python driver image inside the sample adds driver-heap-dependent
  work; the canonical runner shares `bench_exec.launch` to avoid that cost.
- Cold links use a fresh output and `BALD_CACHE=0`. Warm null or patch relinks
  are a separate capability and never appear in a cold-link comparison.
- Headline links read warm inputs. Any change to input mapping, advice,
  readahead or read-versus-map policy must also be timed with uncached inputs
  using `scripts/bench-cold-inputs.py`, which evicts the workload's files
  before every link and checks with `mincore` that they left the cache. Warm
  harnesses hid a 5.5x cold regression for six weeks
  ([record](scripts/results/cold-inputs-2026-09-27/README.md)).
- Every comparison writes its outputs to a disk-backed filesystem, as a
  build directory is (ext4 on both hosts); the scorecard writes under the
  checkout's `target/` and refuses tmpfs. Record the filesystem type; `/tmp`
  is a path, not a filesystem. tmpfs hides the filesystem work linkers differ
  on, and switching the output from ext4 to tmpfs alone reversed some
  rankings ([record](scripts/results/loss-attribution-2026-09-19/README.md)),
  so it is only a development diagnostic (`bench-large-cpp.py --filesystem
  tmpfs`). Scorecard runs before 2026-10-07 wrote to tmpfs.
- Do not time outputs on a nearly full disk: at 94% full, fresh-output writes
  on the i9 slowed 20-40%. The harnesses refuse to run with less than 10% or
  20 GiB free on the output filesystem. That reserve must remain after the
  output is written; reserve its reference/warm-up size before accepting
  samples, and record actual output sizes.
- State the fork mode. Match it across arms: both linkers use their
  fork-enabled defaults, or both get `--no-fork`.
- Wall, CPU, completion and memory accounting start at the same pre-exec
  release boundary. Caller wall stops when the linker parent exits; completion
  and process-tree resources continue until descendants drain.
- Trace an untimed provenance link and content-address every regular file the
  linker opens, including library-search results, scripts, plugins and thin
  archive members. Rehash inputs after the suite and reject changed inputs.
- Remove ambient linker, allocator, Rayon, compiler and loader tuning from all
  arms. Record host, toolchain, affinity, cgroup controls, source and binary
  hashes, load, and the seeded arm order. Do not measure while compilers
  run; the corpus runners reject detected compiler interference.
- Execute every executable output; load and call shared-library outputs. Say
  so explicitly when verification is structural only.
- Report the geometric mean of the paired ratios, `exp(mean(log(B/A)))`, over
  order-balanced rounds, with a Student-t interval on the log ratios
  (`scripts/bench_stats.py`). Multi-arm rounds use cyclic and reverse orders.
- A verdict needs the interval to clear a 1% practical margin: a win lies
  wholly above 1.01, a loss wholly below 0.99, parity wholly inside, and
  anything else is inconclusive.
- The large-C++ runner and scorecard may stop after round 4 only
  on a 99.5% interval and after round 8 on a 99% one, and the final verdict
  uses 96.5%. Looks fall at the end of an order-balanced block.
  Alternatively, predeclare `bench-large-cpp.py --fixed-rounds N` (even,
  at least 12): every planned round runs, there are no early statistical
  looks, and the sole final interval is 95%. The practical margin and joint
  family correction remain unchanged; never extend a failed run.
- Suite-wide claims ("no losses", "wins every row") use Holm-adjusted
  verdicts across all comparisons (`family_verdict`), at a 5% family-wise
  error rate. Adjust selected-look p-values for the predeclared stopping
  budgets, and test win/loss directions in one joint family. Report individual
  interval verdicts separately from these stricter suite-wide conclusions.
- The qualification runner includes A/A controls: Bald against a byte-identical
  copy of itself on three workloads, with eight pairs by default. Development
  diagnostics do not require these controls. Report control estimates and
  uncertainty. An inconclusive control does not establish equivalence, but it
  also does not establish bias or make the retained timings invalid. A control
  reporting a win or loss warrants investigation before a qualified ranking.
  Keep inconclusive results inconclusive; do not increase the count merely to
  obtain a passing verdict. A larger predeclared study belongs only to explicitly
  requested qualification work, not the routine development loop. The formal
  `all_wins` flag still requires both A/A parity and family-adjusted wins.
- A fixed-count diagnostic may use `--isolate-rival-failures`. Each rival
  first gets an untimed link/runtime check. A failing rival stays explicitly
  unqualified in every case of that workload while the other arms are timed;
  it never counts as a win. Bald failures and measured-round failures still
  invalidate the workload. Resume preserves rejected rivals without retrying
  them or discarding scored samples.
- Time no link while other processes keep more than one CPU busy: the
  harnesses wait (up to two minutes) and record the busy CPUs with every
  sample. Where a wide rival's link leaves the clocks down for the next, as
  on the i9 after Mold's ClickHouse links, `--settle SECONDS` pauses before
  each link for as long as the previous link ran, up to that cap (the
  ClickHouse investigation used 1.5 s); a short link earns a short pause. It
  is off by default, as that effect slows only the link that follows.
- A published large-C++ result must hold in two independent sessions on the
  reference host (devbox), ideally one after a reboot; publish both and their
  spread rather than the better one. A second host (the i9) runs one session
  as a cross-host check, and the scorecard runs once per host. Routine runs
  that judge a change are one session per host. `scripts/bench-qualify.sh`
  runs a host's share (`SESSIONS=2` for publication on devbox).
- The i9 leaves TensorFlow debug out (`--exclude-workload`): its links with
  an existing output are swap-bound there (8-15 s against about 4 s fresh),
  which measures the host, not the linkers, and took half the session.
  Devbox measures it.
- Keep non-LTO, ThinLTO, full-LTO and unknown-LTO populations separate; there
  is no latency aggregate across them.
- Report per-case losses. Report reused-output full links separately from
  cached or null relinks.
- Inputs used for PGO training or tuning are regression cases, not evidence
  of generalization. Keep unseen inputs for that.
- Do not mix results across report schemas, launcher boundaries, or between
  PGO and plain builds of the linkers.

Memory uses cgroup `memory.peak` when available; the fallback is sampled
aggregate RSS, labelled as such because it can miss transients and
double-count shared pages.

No single corpus establishes a ranking. Most captured links are Rust, and its
non-Rust non-LTO outputs are much smaller than the large-C++ inputs. Broad
performance claims need the captured-application corpus and the large-C++
corpus together, including
large C++ debug/release links with section GC disabled, dynamic exports, and
fresh and reused ext4 outputs
([why](scripts/results/article-gap-diagnosis-2026-09-20/README.md)).

## Current results

These are dated snapshots, not promises about an arbitrary checkout or host.
The scorecard, large-C++ and captured-application results were measured
under the current measurement contract: on the EPYC devbox on 2026-10-09,
the scorecard and large-C++ suite also on the i9 on 2026-10-07. The others
(PE/COFF, Mach-O, WebAssembly) predate it: their intervals are bootstraps of the
median, some cases stopped after two rounds, verdicts used no practical
margin, and suite-wide claims were not adjusted for multiple comparisons.
Treat those as provisional until re-measured.

### ELF canonical scorecard

The scorecard fixes every linker at four threads over 14 workloads: six
PGO-trained and eight held out (C++ release with function sections, Rust
release, shared-library, custom-output-section and archive-extraction cases).
The custom-section row keeps 12,288 distinct allocated sections with GC
disabled for every linker. Every row is a cold full link, fresh output on
the checkout's disk (ext4 on reference hosts, disk-backed OverlayFS on cloud;
runs before 2026-10-07 used tmpfs), `BALD_CACHE=0`,
warm inputs. Five representative workloads also record
native-default thread policy and 1/4/all-CPU scaling as diagnostics. There is
no incremental comparison because no rival has a compatible incremental mode.

On 2026-10-20 the `w6-nogc` and `w8-gc` rows (and the perf gate's W6, W8
and w6null) changed program: they used to link the C++ Mold, and now link
[`perf/workloads/llvm-driver.cpp`](perf/workloads/llvm-driver.cpp) against
LLVM's static libraries. The same day, Wild and Mold began building with
Bald's pinned Rust toolchain. Results recorded before then are not directly
comparable on those rows.

On 2026-10-26, `w6-nogc` began passing `--no-gc-sections` explicitly to every
linker. Wild enables GC by default, so earlier rows with only an absent GC flag
did not compare equal GC policy. Their raw observations remain historical;
do not pool those Wild comparisons with the corrected no-GC row. The `w8-gc`
response file already enables GC explicitly and is unchanged.

The [2026-10-17 corrected-launcher check](scripts/results/archive100-launcher-2026-10-17/README.md)
completed the full plain-build matrix on EPYC 9V74 (five visible CPUs,
four-CPU quota, 16 GiB RAM, disk-backed OverlayFS). Its measured source is
`4f5bcab62`: **28 individual wins**, zero individual losses. Archive-100 now
qualifies individually against Wild at **1.168 [1.061, 1.286]**, and against
Mold at **1.615 [1.493, 1.747]** (96.5% intervals). The joint, look-adjusted
suite calculation establishes **10 wins, zero losses, 18 not established**;
archive-100/Wild is not established under that stricter suite adjustment.

| Population | Wild/Bald | Mold/Bald |
| --- | ---: | ---: |
| Trained (6) | 1.683 [1.594, 1.765] | 2.036 [1.912, 2.159] |
| Held out (8) | 1.584 [1.513, 1.674] | 1.966 [1.898, 2.035] |

These are equal-workload geomeans with 95% conditional run-noise intervals.
Overall point ratios across all 14 are 1.625 versus Wild and 1.995 versus
Mold. This is one cloud-host scorecard, not qualification of all 84 Mold
README cells or of a later integrated main build. The accepted change corrects
benchmark accounting; no new Rust optimization from these follow-ups was retained.

Earlier canonical runs replaced the Python driver image inside the timed
interval. Their absolute times include that driver work and are not directly
comparable with the corrected small-launcher method. A same-binary diagnostic
and a failing-then-passing heap-boundary regression test are in the linked record.
Historical family labels also need selected-look and joint-direction reanalysis.
The earlier [recovery record](scripts/results/archive-recovery-2026-10-17-cloud/followup/README.md)
and [rejected sparse-resolution screen](scripts/results/archive100-sparse-screen-2026-10-17/README.md)
remain available with their original source, controls and protocol limits.

Wild `6a992814`, Reld `f9ca82ac` and Mold 3.0.0 `8de38c35` (all PGO; Mold
with its default mimalloc and no LTO), against the PGO build of `2c2b86da` on
the EPYC (2026-10-09) and of `35949f297` on the i9 (2026-10-07, the first
scorecard on ext4 and under the current statistics). One session per host.
Those archived runs reported 42 headline wins on each host, individually and
under their then-current Holm adjustment:

| Host | Population | `Wild/Bald` | `Reld/Bald` | `Mold/Bald` |
|---|---|---:|---:|---:|
| [AMD EPYC 9454P](scripts/results/scorecard-2026-10-09-devbox/README.md), 96 threads | PGO-trained (6) | **1.543** [1.511, 1.577] | **1.711** [1.680, 1.745] | **1.464** [1.437, 1.494] |
| | Held out (8) | **1.565** [1.524, 1.607] | **1.695** [1.642, 1.747] | **1.532** [1.492, 1.574] |
| [Intel i9-14900K](scripts/results/scorecard-2026-10-07-i9/README.md), 32 threads | PGO-trained (6) | **1.334** [1.292, 1.372] | **1.468** [1.426, 1.513] | **1.345** [1.302, 1.388] |
| | Held out (8) | **1.396** [1.359, 1.430] | **1.417** [1.373, 1.459] | **1.464** [1.423, 1.505] |

The closest rows are cxx-release against Mold on the EPYC (lower bound 1.171)
and w8-gc against Wild on the i9 (1.064). Bald's peak memory is above Wild's on
12 of 14 rows on the EPYC and 11 on the i9, and below Mold's on every row on
both.
Wild and Reld default to all CPUs without a jobserver, while Mold caps its
default at 32 threads, so the native-default diagnostic is not aggregated into
the headline.

On a 4-vCPU Claude Code cloud VM (Xeon @ 2.10GHz, 2026-10-09,
[record](scripts/results/scorecard-2026-10-09-cloud/README.md)), the same PGO
`2c2b86da` build against PGO rivals won 37 of 42 with no losses:
1.410x/1.428x/2.529x trained and 1.418x/1.386x/2.605x held out. rust-release
leaned to Wild and Reld at four threads (0.921x, 0.933x; inconclusive). That
run relaxed the free-space fraction to the session's allowance, measured
memory by sampled RSS, and used its own ripgrep capture, so it is not a third
reference host.
A plain-build run on the same VM after PGO was switched off
([record](scripts/results/scorecard-2026-10-09-cloud-plain/README.md),
`cd3ea2d` against plain Wild and Mold) won 26 of 28 with no losses: Wild/Bald
1.380x trained and 1.418x held out, Mold/Bald 2.453x and 2.504x;
w10-rust-dbg and rust-release against Wild were inconclusive.

The [2026-10-11 ARM run](scripts/results/scorecard-2026-10-11-scaleway-arm/README.md)
on a Scaleway VM with 32 Neoverse-N1 vCPUs used native ARM inputs and plain
builds of all three linkers. It won 27 of 28 comparisons: all 14 against Mold,
13 against Wild, with a 2.9% loss to Wild on `w8-gc`. Wild/Bald geomeans were
1.226x trained and 1.338x held out; Mold/Bald were 1.154x and 1.271x. The
run includes an ARM RELRO mapping fix and records its regression and source
patch; memory uses sampled aggregate RSS because this kernel cannot reset
the per-link cgroup peak counter.

Moving the outputs from tmpfs to ext4 (same day, same binaries) slowed every
linker: Bald's medians by 3.6% on the EPYC and 0.5% on the i9, the rivals' by
2.5-6.2%; the margins moved by between -3% and +5%. The records keep both
runs.

The EPYC's [2026-10-07 run](scripts/results/scorecard-2026-10-07-devbox/README.md)
(`35949f297`, same rivals) was 1.541x/1.693x/1.440x trained and
1.538x/1.711x/1.516x held out. Earlier runs, all on tmpfs and under the
earlier statistics: [2026-10-03](scripts/results/scorecard-2026-10-03/README.md), Bald `4cea8a81`
against Mold `b7d67b02` and the same Wild and Reld (1.547x/1.787x/1.450x
trained, 1.542x/1.778x/1.476x held out; the i9
[the same day](scripts/results/scorecard-2026-10-03-i9/README.md):
1.406x/1.483x/1.465x and 1.396x/1.449x/1.437x),
[2026-10-02](scripts/results/scorecard-2026-10-02/README.md)
(1.536x/1.765x/1.459x trained, 1.564x/1.770x/1.468x held out),
[2026-10-01, current pins](scripts/results/scorecard-2026-10-01-newpins/README.md)
(1.507x/1.750x/1.445x trained, 1.583x/1.762x/1.499x held out),
[2026-10-01, previous pins](scripts/results/scorecard-2026-10-01-final/README.md)
(1.523x/1.779x/1.444x trained, 1.564x/1.764x/1.473x held out),
[2026-10-01](scripts/results/scorecard-2026-10-01/README.md)
(before the small-link fix, with three single-thread rows at or below parity),
[2026-09-30](scripts/results/scorecard-2026-09-30/README.md)
(same rivals) was 1.498x/1.740x/1.445x trained and 1.544x/1.761x/1.469x held
out; [2026-09-28](scripts/results/scorecard-2026-09-28/README.md), Bald
`34bdcc09` against Wild `dc695e66`, Reld `92436c0a` and Mold `99d79c42`, was
1.431x/1.429x/1.420x trained and 1.533x/1.498x/1.457x held out.

### Captured applications

The captured corpus has 144 final links from 133 projects: 135 non-LTO and
nine full-LTO. It is primarily an acceptance gate for source changes, not a
single performance headline. The harness times the recovered direct linker
invocation, validates every output, then runs 12 pairs per link and 30-pair
confirmation of every row that does not establish a win.

[2026-10-09](scripts/results/captured-qualification-2026-10-09/README.md),
the PGO build of `2c2b86da` on the EPYC devbox, ext4, default fork mode,
against the scorecard's Mold 3.0.0 and Wild `6a992814` PGO builds, 95% t
intervals with the 1% margin and Holm adjustment across all 288 comparisons:

| Rival | Wins | Losses | Inconclusive | Unavailable | Non-LTO `rival/Bald` | Full-LTO |
|---|---:|---:|---:|---:|---:|---:|
| Mold | 140 | 0 | 4 | 0 | 2.140 | 1.062 |
| Wild | 142 | 0 | 1 | 1 | 2.838 | 1.076 |

Every win holds after Holm adjustment. The inconclusive rows are full-LTO
links whose wall time is mostly the compiler's LTO backend (ccache, htop,
iotop and Redis against Mold, 1.007-1.019; ccache against Wild, 1.013): all
favour Bald, none clears the margin. Wild fails its own Valkey full-LTO
link. Outputs are verified structurally (valid ELF, application exports
against GNU ld), and three are run.

The [2026-09-27 run](scripts/results/captured-qualification-2026-09-27/README.md)
(`4e1f2169`, the frozen 09-19 rivals, earlier statistics) was 143 of 144 won
against each, 2.078 and 2.818 non-LTO.

### Large C++ (Mold README corpus)

The [Oct 18 integrated-main Ryzen matrix](scripts/results/mold-readme-main-v3-2026-10-18-ryzen/report.txt)
(source `15ccbb05`, plain release) passes A/A equivalence and establishes
14 Bald wins, one Mold win and 69 not established across 84 cells. Chrome ARM
debug reuse/fork is the remaining family-established loss.

A [focused cloud confirmation of compact adaptive GDB batches](scripts/results/compact-gdb-batches-2026-10-18-cloud/report.md)
compares main `925e36505` with the recorded source patch on a four-CPU-quota,
16 GiB VM. LibreOffice debug fresh/no-fork and fresh/fork establish Mold/Bald
ratios **1.088** and **1.104**, and main/Bald **1.135** and **1.106**.
All four joint-family comparisons win; 464 fixed A/A pairs establish +/-1%
equivalence. Cold-input and native correctness checks pass. The small-input
guard remains statistically inconclusive. This is two modes of one workload,
not an updated 84-cell ranking or a Chrome ARM debug fix.

A [focused cloud confirmation of shared version-script searches](scripts/results/version-script-literal-set-2026-10-18-cloud/report.md)
compares measured main `c25ad0349` with the frozen source patch. TensorFlow
release fresh/no-fork and fresh/fork establish Mold/Bald ratios **1.128** and
**1.176**, and baseline/Bald **1.025** and **1.034**. All four joint-family
comparisons win; 528 fixed A/A pairs establish +/-1% equivalence. Native
loader and ELF checks pass. Cold-input and small-input guards are inconclusive.
These two cases do not update the full suite or the deferred Chrome loss.

A [Linux ARM prefetch follow-up](scripts/results/arm-prefetch-2026-10-12/README.md)
reduces LibreOffice release fresh/fork time another **2.7% against incumbent
Bald**; the same-session Mold/Bald ratio is **1.225** (18.4% less time).
A fixed 24-round, sixteen-case qualification establishes nine incumbent wins,
zero incumbent losses, and sixteen Mold wins after Holm adjustment. Structural,
stability and poisoned-reuse checks pass, with no false A/A verdicts.
Applications were not executed. EPYC and Ryzen loaded code/data are identical;
Apple ARM keeps its original path. This focused run does not replace the
previous full-suite geomean.

A [focused LibreOffice follow-up](scripts/results/arm-lo-2026-10-12/README.md)
closes the remaining Linux ARM fresh/fork case: **1.155 Mold/Bald**, or
**13.4% less caller link time**, and **11.8% less time than incumbent Bald**.
Both hold after Holm adjustment across the 24 comparisons in a fixed
24-round, twelve-case qualification including TensorFlow release and native
ARM Firefox debug. All twelve cases beat Mold; no incumbent regression is
established. Structural/stability and poisoned-reuse checks pass, and three
A/A controls have no false win or loss. Applications were not executed.
The route narrows eligible automatic 32-worker decisions only for fresh
Linux ARM outputs; existing outputs retain the previous width. EPYC and Ryzen
executable code is identical, and Apple ARM retains its old call path.
This focused run does not replace the full-suite geomean below.

A [Linux ARM merge follow-up](scripts/results/arm-followup-2026-10-11/README.md)
completed 84 cases with twelve fixed rounds against both incumbent Bald and
Mold: **83 Mold wins, zero losses, one not established**, at **1.410
Mold/Bald**, or **29.1% less link time**. Against incumbent Bald in the same
session it establishes 19 improvements and no losses, with **5.2% less
geomean link time**. These counts use Holm adjustment over all 168 comparisons.
All structural, stability and poisoned-reuse checks pass; three A/A controls
are inconclusive with no false win or loss. Applications were not executed.
LibreOffice release fresh/fork remains inconclusive. The Linux ARM route uses
existing precomputed hashes for giant merge scans; Apple ARM retains its old
route, and independent EPYC and Ryzen builds retain identical x86 code.


An [ARM AES follow-up on the same host](scripts/results/arm-aes-2026-10-11/README.md)
completed all 84 cases: **81 wins, 0 losses, 3 not established**, at a
Mold/Bald geometric mean of **1.325** after Holm adjustment. All three
previous losses and 23 previous inconclusive cases became wins; all 55
previous wins remained wins. The change adds runtime-detected ARM hardware
AES for build-ID hashing while preserving digest bytes and the x86 path.
Both linkers remain plain builds. All structural/stability and poisoned-reuse
checks passed, and all three A/A controls gave no false win or loss. The
remaining inconclusive cases are fresh LibreOffice release (both fork modes)
and fresh TensorFlow debug without fork. Application execution is not claimed.

A [full 2026-10-11 session on the Scaleway ARM host](scripts/results/mold-readme-2026-10-11-scaleway-arm/README.md)
completed all 21 workloads and 84 cases: 55 wins, 3 losses and 26 not
established after Holm adjustment, at a Mold/Bald geometric mean of 1.203.
The established losses are fresh Clang debug without fork and fresh Godot
debug with and without fork. Both linkers use plain release builds; the
suite includes 18 x86 output workloads cross-linked on ARM and three native
ARM output workloads. All qualification checks passed, with no false A/A
win or loss. Outputs received structural checks rather than application
execution. The EPYC/i9 figures below use PGO Bald builds.

A [2026-10-11 native ARM subset](scripts/results/large-cpp-2026-10-11-scaleway-arm/README.md)
on 32 Neoverse-N1 vCPUs covers Chromium debug/release and Firefox debug,
with plain Bald and Mold builds. Of its 12 fork/reuse cases, 10 won after
Holm adjustment, two were inconclusive and none lost. The two inconclusive
cases are fresh Chromium debug outputs; all three A/A controls gave no
false win or loss. Wild could not link these pinned ARM inputs. This is one
session on three workloads, not a qualification of the full 21-workload suite.

Historical results under the then-used statistics, against Mold 3.0.0
`8de38c35`: the PGO build
of `2c2b86da` on the EPYC (2026-10-09), of `35949f297` on the i9
(2026-10-07). Published results need two sessions on the reference host; the i9 runs one as a cross-host check and leaves out
TensorFlow debug, whose reused-output links are swap-bound there.

| Host | Session | Cases | Won | Lost | Inconclusive | `Mold/Bald` | Record |
|---|---|---:|---:|---:|---:|---:|---|
| AMD EPYC 9454P, Linux 6.8, 96 threads | 1 | 84 | 84 | 0 | 0 | 1.673 | [2026-10-09](scripts/results/mold-qualification-2026-10-09-devbox/README.md) |
| | 2 | 84 | 84 | 0 | 0 | 1.632 | |
| Intel Core i9-14900K, Linux 6.17 | 1 | 80 | 79 | 0 | 1 | 1.295 | [2026-10-07](scripts/results/mold-qualification-2026-10-07-i9/README.md) |

The [Oct 17 plain-release Ryzen run](scripts/results/mold-readme-2026-10-17-ryzen/report.txt)
completed 84 cells with descriptive labels of 19 wins, 35 losses, 18 unclear
and 12 export-unqualified. Its A/A controls failed the current +/-1%
equivalence requirement; the historical PGO runs above also did not establish
that stronger control requirement. These are different source/build/host
comparisons. The [loss investigation](scripts/results/mold-losses-2026-10-17-cloud/report.md)
maps all 35 losses, compares the older winning source with a plain build on
the same cloud host, and links the accepted archive and mapping-overlap
fixes. Their source confirmations do not replace the full 84-cell ranking.

Each historical win above holds after Holm adjustment across its suite. No EPYC case changed
verdict between sessions, but 19 of 84 first-session estimates lie outside
the second session's interval (a median shift of 1%, up to 29% for one case):
read one session's intervals as within-session noise, not the whole
uncertainty. The narrowest cases are reused outputs of Chrome release and
ClickHouse release on the EPYC (1.15-1.17) and Chrome debug arm64 on the i9 (1.05-1.16; the fresh,
no-fork case is inconclusive at 1.052 [0.964, 1.147]). On the i9 the A/A
control (Bald against a copy of itself) measured 0.982 [0.969, 0.995] on one
workload: about 2% of order or position effect survives there, which the 1%
margin keeps from becoming a verdict.

The EPYC has 96 threads, while the i9 has 24 hybrid cores. These separate-source
runs do not isolate topology as the cause of the difference. On the
i9, Blender's missing `libjack.so.0` is supplied through
`--runtime-library-dir`, and each link waits as long as the previous one ran,
up to 1.5 s, against the clock drop that follows a wide Mold link there
([investigation](scripts/results/mold-qualification-2026-10-06-i9/README.md)).

Mold 3.0.0 leaves the margin about where 2.42.1 had it: in the same i9 rounds
([check](scripts/results/mold-v3-check-2026-10-05-i9/README.md)), Bald won 63
of 72 cases against 3.0.0 and lost none, at 1.341 against 1.358 for 2.42.1.
Mold 3.0.0's clear gain is Chrome release arm64 (5-7%). It also links
`chrome-debug-arm64`, a valid input whose call to a static function needs a
thunk to a section offset; Bald wins those four cases at 1.15-1.42. The Mold
pinned from 10-01 refused that input, and the one used before it silently put
one branch at the wrong address
([2026-10-03](scripts/results/mold-qualification-2026-10-03/README.md) shows
Bald and `ld.lld` linking it correctly), so the earlier 84-case runs compared
Bald against one wrong branch in that workload.

Earlier runs:

- [2026-10-07, EPYC](scripts/results/mold-qualification-2026-10-07-devbox/README.md),
  PGO build of `35949f297`, current statistics: 84 of 84 in both sessions,
  1.666 and 1.623.

Under the earlier statistics:

- [2026-10-06](scripts/results/mold-qualification-2026-10-06-devbox/README.md),
  PGO build of `34e06395` against Mold 3.0.0: 84 of 84 won, 1.706; the i9
  [the same day](scripts/results/mold-qualification-2026-10-06-i9/README.md):
  77 won, 7 inconclusive, 1.341 (its weakest case, ClickHouse debug reused
  with fork at 0.777, was the clock drop the settle pause now absorbs).
- [2026-10-05, i9](scripts/results/mold-qualification-2026-10-05-i9/README.md),
  PGO build of `34c75483`: 64 of 72 won, none lost, 1.359.
- [2026-10-04, i9](scripts/results/mold-qualification-2026-10-04-i9/README.md):
  51 won, 5 lost, 1.171.
- [2026-10-03, i9](scripts/results/mold-qualification-2026-10-03-i9/README.md),
  before the hybrid-CPU fixes: 37 won, 31 lost, 1.043.
- [2026-10-03](scripts/results/mold-qualification-2026-10-03/README.md), PGO
  build of `4cea8a81` against Mold `b7d67b02`: 80 of 80 completed cases won,
  1.676, lowest interval bound 1.106 (Chrome release x86-64, reused output, no
  fork).
- [2026-10-02](scripts/results/mold-qualification-2026-10-02/README.md): 80 of 80, 1.525.
- [2026-10-01, current Mold](scripts/results/mold-qualification-2026-10-01-newpins/README.md):
  80 of 80, 1.491.
- [2026-10-01, previous Mold](scripts/results/mold-qualification-2026-10-01-final/README.md):
  84 of 84, 1.467 (1.476 over the same 80 cases).
- [2026-10-01](scripts/results/mold-qualification-2026-10-01/README.md): 1.475.
- [2026-09-30](scripts/results/mold-qualification-2026-09-30/README.md): 1.487.
- [2026-09-27 evening](scripts/results/mold-qualification-2026-09-27-evening/README.md):
  1.470 against Mold 2.42.1 `99d79c42`.

### PE/COFF (Windows)

Native Windows links of public applications, replayed from captured link
commands with `scripts/bench-windows-apps.py`. Each is a fresh full link with
a full PDB, `BALD_CACHE=0` and warm inputs. Every output passed native runtime
and LLDB debugger checks. Medians of eight balanced rounds; ratios are
rival/Bald with 95% bootstrap intervals.

[2026-09-30](scripts/results/windows-2026-09-30/README.md), Bald `6320add1`
against RAD 0.9.28-alpha (ordinary and large pages) and LLD 22.1.8 on a Ryzen
9 9900X (24 logical CPUs). "Fastest RAD" is RAD's faster configuration for
each workload. Bald wins every row, and 47 of 48 rounds against the faster RAD:

| Program | Bald | Fastest RAD/Bald | LLD/Bald |
|---|---:|---:|---:|
| SQLite 3.50.4 | 32.4 ms | 1.66 [1.65, 1.71] | 2.22 [2.17, 2.27] |
| ripgrep 15.1.0 | 88.8 ms | 1.44 [1.42, 1.46] | 2.05 [2.04, 2.06] |
| Godot 4.4.1 | 0.822 s | 1.49 [1.48, 1.52] | 2.83 [2.82, 2.87] |
| Clang 22.1.8 | 0.958 s | 1.44 [1.41, 1.47] | 2.15 [2.09, 2.18] |
| LLD 22.1.8 | 0.578 s | 1.45 [1.44, 1.47] | 2.12 [2.09, 2.13] |
| Blender 4.5.3 | 1.878 s | 1.28 [1.24, 1.46] | 1.78 [1.74, 2.04] |

Blender's one lost round is a slow sample: both large-page linkers varied on
that workload. Chromium is not in this run. In the
[2026-09-09 comparison](scripts/results/windows-2026-09-09/final-full-link-summary.md)
(Bald `b1594806`, Ryzen 9 7950X) it linked in 16.02 s against 28.29 s for RAD
with large pages and 23.91 s for LLD. See the
[Windows runbook](scripts/windows-perf.md) for workloads and rules.

### Mach-O

The macOS protocol unlinks the output before every sample, disables Bald's
cache, resolves the Xcode linker with `xcrun`, and executes every result.
Measured on an Apple M4 (4P+6E, APFS), default fork mode, medians of 11
order-balanced rounds with 95% bootstrap intervals. Ratios are rival/Bald.

| Program | Bald | Apple `ld` | `ld64.lld` 23.1 |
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

Bald uses the four performance cores, or all ten once a link has 20,000
input sections. The C++ rows are final links from an LLVM 21 build; the LLVM
links pass `-O2`, so both linkers fold identical functions and discard
unchosen weak copies. Bald's `__text` is within 0.3% of Apple `ld`'s on
clang, lld and opt, and 1% on libLLVM. Every output ran: the Bald-linked
clang compiles to the same objects as Apple `ld`'s build, lld and opt
report their versions, swift-format, ruff and typst match Apple `ld`'s
builds on their own inputs, and ripgrep's and ruff's test suites (about 1,200
and 5,186 tests) pass with every test binary linked by Bald.

A synthetic 2,000-object corpus (`scripts/bench-macho.py`) measures Bald at
about 28 ms median against 63 ms for Apple `ld` and 70 ms for `ld64.lld`. It
did not predict real Rust links, so use the programs above. The unchanged-input
null link is separate, about 3 ms median.

Mac source comparisons use a 0.5% cumulative slowdown budget per workload,
with simultaneous 95% bounds and A/A equivalence controls.

### ELF cross-links on macOS

A [2026-10-13 M4 screening refresh](scripts/results/elf-macos-m4-2026-10-13/README.md)
compares the current plain release Bald build with Homebrew Mold 2.41.0
and LLD 23.1.0 on x86-64 and AArch64 synthetic corpora. Across static,
PIE and shared links, Mold/Bald is 2.45–2.84 and LLD/Bald is 2.13–2.81.
This is a screening result with console summaries, not the canonical
scorecard. The tables below retain the earlier macOS campaign.

Homebrew Mold 2.41 has no Mach-O backend but runs on macOS as an ELF
cross-linker. `scripts/bench-cross-elf.py`, same host, 11 rounds of fresh
`--no-fork` links with `BALD_CACHE=0` and default thread policies. Synthetic
rows are freestanding `generate-cross-elf-corpus.py --cc "clang --target=..."`
workloads; outputs were checked structurally, not executed.

| Workload | Bald | Mold | Mold/Bald |
|---|---:|---:|---:|
| x86-64 static / pie / shared / dyn | 16.3 / 16.2 / 20.1 / 3.6 ms | 43.1 / 43.4 / 50.8 / 18.6 ms | 2.66 / 2.69 / 2.51 / 5.11 |
| aarch64 static / pie / shared / dyn | 18.5 / 18.9 / 23.9 / 3.7 ms | 54.0 / 54.3 / 64.7 / 18.9 ms | 2.90 / 2.86 / 2.71 / 5.06 |
| riscv64 static / pie / shared / dyn | 31.9 / 31.9 / 33.7 / 3.8 ms | 76.2 / 75.8 / 82.6 / 19.0 ms | 2.41 / 2.37 / 2.45 / 4.95 |

Real Rust programs cross-built for `*-unknown-linux-musl`, default fork mode
for both linkers, Mold/Bald with 95% intervals. ripgrep 15.2.0 (`3fce3b5`)
has its musl-only jemalloc allocator removed. Every aarch64 GOT relaxation
was checked against its target symbol.

| Program | x86-64 debug | x86-64 release | aarch64 debug | aarch64 release |
|---|---:|---:|---:|---:|
| ripgrep | 2.33 [2.24, 2.36] | 2.67 [2.58, 2.72] | 2.44 [2.39, 2.49] | 2.60 [2.48, 2.67] |
| rust-analyzer (`1ad44dc`) | 1.99 [1.84, 2.10] | 1.76 [1.51, 1.83] | 1.68 [1.66, 1.74] | 1.87 [1.86, 1.89] |
| Bald | 1.70 [1.60, 1.78] | 2.48 [2.35, 2.74] | 1.50 [1.45, 1.63] | 2.48 [2.41, 2.63] |

In fork mode a macOS Bald child keeps the mapped output open until it exits,
because closing it writes back dirty pages after the parent has returned.

### WebAssembly and many-core

The [WebAssembly benchmark guide](scripts/WASM-BENCHMARKS.md) defines the
standard 49-workload Wasm scorecard. The
[many-core scorecards](scripts/bench-many-core.md) cover Wasm and RISC-V
scaling at matched physical-core widths, all-logical-CPU SMT and automatic
policy (1/4/8/16/32/48/96/auto on the EPYC host). The
[2026-09-17 follow-up](scripts/results/many-core-fixes-2026-09-17/summary.md)
supersedes the [2026-09-16 publication](scripts/results/many-core-2026-09-16/summary.md)'s
96-thread losses: Wasm candidate 30 wins every supported comparison against
Wild and LLD, and RISC-V candidate 29 has no losses, with one inconclusive
cell against Mold (96 threads with SMT).

## How to read the results

- Bald targets many-input links. Small links can be dominated by process and
  output setup; very large links expose different scaling limits.
- A wall-time win does not imply lower CPU or memory, so the scorecard reports
  all three. Early caller exit makes completion latency a distinct metric.
- A PGO-trained result is not evidence of generalization.
- LTO measurements include work the linker orchestrates and are not
  comparable with non-LTO links.
- Best-of-N shows low-noise latency; medians and paired intervals show
  whether a result survives run variation.
- "Lower latency" is `1 - Bald/Wild`; speedup is `Wild/Bald`. They are
  different percentages.

Lessons that shaped the design:

- Fusing copy and relocation pays consistently; parallelizing
  sub-millisecond bookkeeping loops usually does not.
- Worker width must follow workload shape. More workers can amplify
  file-open, page-fault and inode-lock contention.
- Input expansion and output paging are first-class phases.
- Reusing validated parse-derived data transforms edit-link latency, but warm
  relinks must never be presented as cold links.
- Allocator swaps and speculative work need end-to-end measurement; local
  instruction or phase wins often do not reach caller latency.

Rejected optimization experiments are in
[docs/performance-notes.md](docs/performance-notes.md).

## Large-C++ corpus

The corpus is the 21 workloads in
[Mold's README](https://github.com/rui314/mold/blob/99d79c429bda8630330c806b33ca724a770ac637/README.md#benchmark):
Blender, Chromium, Clang, ClickHouse, Firefox, Godot, LibreOffice, PyTorch
and TensorFlow in debug and release, plus Chromium debug/release ARM64 and
Firefox debug ARM64. Artifact names use `chrome-{debug,release}-{x86_64,arm64}`
and `libmergedlo.so-{debug,release}`. PGO selection trains and scores on some
of them (see [pgo/README.md](pgo/README.md)), so they are tuning workloads,
not unseen holdouts.

Inputs are pinned to [Zenodo record 21882261](https://zenodo.org/records/21882261)
(archive MD5 `b0f80c0367464bc93df37dee8582ef9c`, 27,026,675,752 bytes). The
content inventory is `scripts/corpora/mold-readme.json.gz`; the files and the
bundled container image stay outside Git. The 21 workload directories hold
211,934 files and about 133.1 GiB. Upstream recommends 200 GiB of free ext4
space and at least 64 GiB of RAM (128 GiB recommended) for its benchmark
setup. This is not a measured per-link minimum: a link can finish with less RAM
while reclaiming input and output file pages. A successful constrained-memory
link also does not establish warm-input timing conditions. The runner supports
verified workload subsets, whose inputs can be removed after saving the report
(see below). The [sequential 16 GiB resource audit](scripts/results/mold-readme-memory-2026-10-17-cloud/report.md)
completed all 21 workloads with Bald, Mold and LLD using compressed inputs and
one fresh output at a time on a 20 GiB scratch volume.

Prepare into a new empty destination; preparation extracts only the workload
directories:

```sh
uv run --script scripts/prepare-large-cpp-corpus.py \
  --archive /path/to/bench.tar.gz --destination /path/to/corpus --download
```

Compare Bald with explicitly selected rivals:

```sh
uv run --script scripts/bench-large-cpp.py \
  --inputs /path/to/corpus/bench --bald /path/to/bald \
  --bald-flavor ld.lld \
  --rival mold=/path/to/mold --require-wins \
  --json /path/to/results.json
```

The default matrix has 84 ext4 cases: 21 workloads × fresh/reused output ×
fork/no-fork. All are full links with warm inputs and Bald's cache off.
`--suite article` (on both the preparer and the runner) selects the older
four-workload, 16-case regression matrix and its
`scripts/corpora/large-cpp.json.gz` inventory. `scripts/bench-corpus.py` runs
the captured corpus and the large-C++ group together (`--large-cpp-suite
article` selects the older group); neither group is optional there.

The runner:

- times until the original process exits in either fork mode, and drains any
  teardown descendants outside the timed interval; a retained stderr pipe
  cannot extend timing;
- verifies the input inventory before and after measurement and records
  binary hashes and balanced round orders;
- passes the original response files, including ICF and GC flags, unchanged;
- runs Bald (and any rival that is a Bald build) using the selected
  `--bald-flavor`, including in A/A controls. The command above selects
  `ld.lld` to match Mold/LLD archive selection. Bald is invoked through an
  `ld.lld` link in the scratch directory;
  `--bald-flavor ld` selects GNU policy. The default `auto` infers LLD policy
  from LLD-only response-file options and otherwise falls back to GNU.
  Mold's `--reproduce` accepts both dialects, so GNU-compatible options,
  including GCC's `-plugin`, do not establish the original driver's identity.
  The report records the chosen policy and inference evidence in
  `linker_flavors`, and resume rejects a changed policy. GNU and LLD policies
  can select different implementations and export sets: the
  [PyTorch and ClickHouse investigation](scripts/results/mold-readme-investigation-2026-10-17-ryzen/report.txt)
  explains the twelve original unqualified comparisons. Matching policies
  restores their required exports; the original timings remain unqualified;
- uses the first case of each workload for the warm-up round, which is also
  the traced provenance link;
- removes every fresh output after validation, before linking the next arm,
  including at interim and final looks and in A/A controls. Reuse cases seed
  missing outputs with unscored links before measurement. Schema v3 records
  this lifecycle and cannot resume a v2 report. Retaining a rival's giant
  output only at statistical looks caused memory pressure on the Ryzen host;
- poisons every byte of an existing output and requires an untimed full
  relink to reproduce the fresh output exactly, which catches skipped
  clearing of stale padding when the inode is kept;
- records whether each linker keeps or replaces the output inode (Mold
  normally replaces shared libraries). Reuse means the output path exists
  before the invocation; it does not override the linker's replacement
  policy;
- checks same-arm output stability, and validates each arm's first output per
  case; an output byte-identical to one already validated carries that
  validation;
- audits ELF class, endianness, machine, output type and numeric dynamic
  export names against a reference linker;
- smoke-runs `--version` of the Blender, Chromium, Clang, ClickHouse and Godot
  outputs (Clang also compiles and runs a C program). Chromium ARM64 outputs
  run under `qemu-aarch64-static` when `--arm64-runtime DIR` (or
  `BALD_ARM64_RUNTIME`) names an ARM64 library root, which
  `scripts/fetch-arm64-runtime.sh DIR` builds from Ubuntu's ports archive;
  the corpus sysroots hold link-time files only. Shared-library bundles
  (Firefox, LibreOffice, PyTorch, TensorFlow) and ARM64 outputs without a
  runtime record `runtime.status = "not-run"` with a reason; their
  qualification covers link, ELF and export checks only. A `--version` run
  catches loader, relocation and startup failures, not wrong code on paths it
  does not reach: Chromium ARM64 built with the misplaced 16-byte constants
  fixed in d5d223bd7 still printed its version;
- records unsupported inputs and reference failures per workload and keeps
  going; any failure leaves the report incomplete and exits nonzero;
- with `--resume`, keeps completed cells only after checking the input
  inventory, resolved inputs, binaries, host and measurement settings.

The export reference defaults to the pinned Rust toolchain's `ld.lld`
(`scripts/reference_lld.py`, LLD 23.1.1 today), which can cross-link ARM64;
the report records its version. `--reference PATH` selects another. It must
support LLVM's CREL section type (`0x40000014`): LLD 22 does, while LLD 18
silently ignores these relocations. A relocation probe checks every
candidate, rival and reference before any corpus link, so a zero exit status
cannot qualify an unsupported linker. When passing Rust's bundled LLD
yourself, keep an `ld.lld` wrapper path, since the invocation name selects
the ELF flavor. Article mode uses GNU ld. Missing
exports cannot qualify as wins. Reports list explicit export exceptions:
`_end`, `_edata`, `__bss_start`, and, for the two TensorFlow inputs,
`__start_linkarr_upb_AllExts` and `__stop_linkarr_upb_AllExts`, which their
version script localizes in GNU ld, Mold and Bald but LLD 22 exports.

A case runs up to twelve rounds. After two, four and eight rounds (each block
puts every arm in every position equally often), a case whose paired 95%
interval against every rival clears parity by 25%, 10% or 5% respectively,
in either direction, stops; the report records `early_stop_round`. Close
cases run every round. Output stability is checked at interim looks and on the
last round run, before a fresh output is removed.

`--require-wins` fails unless every case has a paired 95% interval favoring
Bald. There is no aggregate that hides a losing output mode.
`--filesystem tmpfs --output-root /dev/shm` runs a separate diagnostic matrix.

To measure the suite in pieces, repeat `--workload NAME` to select workloads.
The runner verifies every file of the selected workloads against the full pinned
manifest; other workload directories may be absent. Keep the unchanged
`bald-mold-readme.json.gz` manifest beside the workload directories. Reports
record `input_inventory_workloads`, and a completed subset report qualifies only
its listed cases. Recompute family-wide statistics across all collected cells
before making a full-suite claim.

`--minimum-output-free-gib N` records a smaller byte reserve for constrained-host
diagnostics; the default remains 20 GiB and the 10% free-space guard always
applies. Such runs should retain their storage and memory limits in the result
description rather than being presented as the default host qualification.

`--case fresh.fork` selects the README's fresh-link comparison; repeat `--case`
to select other output/fork modes. A report records its selected cases and counts
only those toward completion. The legacy `--discard-fresh-outputs` flag remains
accepted for fresh-only diagnostics; removing fresh outputs before the next arm
is now unconditional. It cannot be combined with reused-output cases. The
default remains the full 84-case matrix. Older reports retain their original
lifecycle and must not be pooled with v3 samples.

`scripts/bench-article.py` is the same-output candidate/control
microbenchmark for individual changes. It defaults to `--no-fork` for both
arms; `--fork` selects fork mode for both.

Export audits use `scripts/elf_exports.py`. Do not parse readelf's
whitespace columns: GNU-unique bindings and IFUNC types can shift them under
System V OSABI.

## Benchmark tools

A [compact Codex Cloud diagnostic from 2026-10-11](scripts/results/codex-cloud-2026-10-11/README.md)
records 14 selected workloads at one and four threads, including real ripgrep
debug and release links, on a four-core/16 GiB session. It preserves raw
timings and reproduction scripts. All three identical-binary controls were
inconclusive for 1% parity, so this is a workflow diagnostic rather than a
qualified scorecard result. The full large-C++ corpus does not fit that
session; the compact inputs can be retained in a prepared environment snapshot.

- `scripts/bench-scorecard.py`: canonical Bald/Wild/Mold fixed matrix.
- `scripts/bench-captured-apps.py`: captured real-application links.
- `scripts/bench-large-cpp.py`, `scripts/bench-corpus.py`,
  `scripts/bench-article.py`: large-C++ corpus (above).
- `scripts/bench-cold-inputs.py`: uncached-input timing.
- `scripts/bench-linker-showcase.py`: large non-LTO linker-heavy cases.
- `scripts/bench-macho.py`: macOS cold-link comparison.
- `scripts/bench-cpu.py` and `scripts/bench-perf.py`: resource and PMU studies.
- `scripts/bench-threads.py`: worker-scaling studies.
- `scripts/bench-ab.py`: focused interleaved A/B comparisons.
- `scripts/bench-setup.sh`: reproducible local benchmark corpus setup.

[scripts/README.md](scripts/README.md) catalogs the rest. Published summaries
live under `scripts/results/`; keep large raw reports in external durable
storage.

## Incremental coverage and cold setup costs

Measure incremental-disabled (`no-cache`), initial cache-producing
(`cold-cache`), null, edited warm, and declined/full-link paths separately.
Existing paths retain their strict performance checks, including the native
instruction gate. Do not average a warm regression away with other wins.

`scripts/bench-relink-vs-cold.py` additionally compares incremental latency
against a cache-disabled full link in the **same binary**. Candidate/baseline
parity alone cannot catch a path that was already slower than a full link.
For example:

```sh
python3 scripts/bench-relink-vs-cold.py --bald /path/to/candidate \
  --baseline /path/to/baseline --work /new/scratch/directory \
  --json /path/to/report.json --rounds 32 --bytes 65536
```

This Linux ELF synthetic screen measures null links, timestamp churn, single and
bulk body edits, resizing, and mixed edits. `--relocations 32` adds relocated
contributions. `--settle-ms 50` waits outside timing before each seed link to
exercise settled input identities; the default also covers freshly written
inputs. `--cpu` pins measurement to an allowed Linux CPU, and repeatable
`--case` selects focused cases. Both arms use warm inputs, the same paths and arguments, an
existing output and no fork; seed links and edits are outside timing. Randomized
Williams blocks balance positions and ordered within-round predecessor pairs
over complete blocks. Blocks contain one round per role for even role counts,
twice that for odd counts; a trailing partial block may be unbalanced. Reports
retain binary hashes, untimed route probes, every timed route/log, paired wall/CPU
samples, output hashes, role positions, input ages and child page-fault counts.
Wall time uses the shared ready/go launcher, excluding driver subprocess setup;
child CPU accounting includes the small launcher setup. Every timed invocation
uses `--stats`. Earlier reports that timed Python subprocess setup or omitted
timed route logs retain their original protocol and must not be pooled with
these observations. Reports also retain user/system CPU, context switches,
disk headroom, selected-CPU `/proc/stat` counters (including steal time), and
the root `/sys/fs/cgroup/cpu.stat` counters where available. Resource snapshots
bracket launcher setup and descendant draining, outside wall timing. Host/CPU
and root-cgroup counters can include other work; missing sources remain null.
They are diagnostic context, never a timing correction or a reason to silently
exclude a loss. `--cold-cache`
adds a cache-producing full-link reference by removing
cache files outside timing; it retains the cache-disabled reference and gate.
All reference arms use the same existing output. Outputs must agree across all
arms. Exit 1 flags a candidate
incremental/cold interval entirely above 1; exit 0 can include inconclusive
results and is not proof of parity. Intervals are unadjusted across cases. Use
A/A controls and representative application workloads before making broad
performance claims; this screen does not cover other formats or cold file pages.

New incremental coverage may require a small, unavoidable cold setup cost to
record proofs or reusable state. A cold-cache result above the usual 1.5%
regression threshold calls for feature-specific review when that cost enables
new coverage; it does not automatically block the feature. Record both absolute
and relative costs, the newly patchable cases, the warm-link benefit, profiling
of the extra work, and the reason the remaining cost is justified. Investigate
avoidable overhead and larger regressions before accepting a tradeoff. There
is no blanket higher cold-link allowance.

The relink fuzzers double as a latency screen over generated C programs:
`BALD_RELINK_FUZZ_TIMING=FILE` records every step's cached and cache-disabled
link, and `scripts/relink-fuzz-timing.py FILE` reports per-verdict ratios
(see [scripts/README.md](scripts/README.md#relink-fuzzing)). The
[cached full relink record](scripts/results/relink-cached-full-2026-10-26/README.md)
also measures declined patches on Bald's own link.

`scripts/incremental_perf_policy.py REPORT.json` classifies measured candidate /
baseline ratios without changing their raw values or prior verdicts. Each row
needs a `mode` and `ratio`; a cold review also needs a `coverage` description.
Preserve source and binary identities, measurement protocol, uncertainty,
absolute costs, and raw evidence alongside the rows. The command exits 0 for
strict passes, 1 for held regressions, and 2 for cold setup review. Exit 2 is
not automatic merge clearance: document the feature-specific acceptance or
remaining optimization work. Missing measurements are still missing checks.
