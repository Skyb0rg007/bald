> Raw audit artifacts referenced here are archived outside Git. See [archive retrieval](../../../../docs/audit34/ARTIFACTS.md).

# Optimized ELF link-time check for AArch64 inputs

Compared initial pulled main `bb60f0066a` with completed repair
snapshot `6649d61f6f`. The candidate includes concurrent
upstream changes, so a speed difference cannot be attributed solely to the fixes.
A complete manifest of 3,602 first-party production/build files
and root manifests matches the committed candidate tree. The full manifest,
aggregate digest and executable hashes are in `final-production-identity.json`.

Both standalone `bald-elf` binaries were built in the same scratch worktree
path and target directory with Rust 1.99.0:

```sh
cargo build --locked -p bald-elf --no-default-features --profile ci-test
```

The optimized profile inherits release semantics, with ThinLTO disabled and
16 codegen units. Build concurrency was adjusted to the four-vCPU cgroup
(two/eight jobs for the baseline cache build, four for the final candidate);
compiler flags, profile and paths were unchanged. This build disables GNU/LLVM LTO input support. Build/runtime
versions and paths are recorded in `environment.json`. No competing project
build was active during timing; shared cloud-host contention is uncontrolled.

## Corpus and protocol

`generate.py` assembles 257 corpus objects with LLVM MC 19.1.7: 32,768 named
functions and 65,536 GOT relocations in 256 small objects, plus a data object
with an unrelated local absolute constant at 8 GiB. The three cases are:

- GNU mode, ordinary small static image;
- GNU mode, the same image plus a near implicit-script alias used through GOT;
- LLD mode, the same pure native image plus an unmatched `OVERWRITE_SECTIONS`
  description; there are no init arrays.

The local constant exercises the performance-sensitive AArch64 file filter.
The near alias checks its script exception, while the unmatched overwrite
checks the added ownership helper on ordinary inputs. Every output executes
under qemu-aarch64 and must exit 42.

Timing uses CPU 0 on the x86-64 host, explicit `--threads=1`,
`RAYON_NUM_THREADS=1`, cache disabled and `--no-fork`. Each timed interval
includes process startup, link completion and teardown; output execution is
outside the interval. Explicit foreground mode avoids overlapping background
link children. Default forked-mode latency is outside this assessment.

The main run has 100 seeded balanced AB/BA pair blocks per workload. Each arm
averages three checked links after five warmups. All three independent
executable-copy sets were planned before seeing data; each uses
`cp --reflink=never`, 40 balanced blocks per workload, the same three-link
means and five warmups. The original two-workload plan and subsequent
scope-driven revisions, all made before any timings, are retained in
`plan-original-two-workloads.json` and `plan.json`.

All **3,960 timed outputs** passed their runtime check. The statistic is the
median of paired block-level candidate/baseline mean-time ratios; intervals
use 10,000 paired-block bootstrap resamples, conditional on each executable
set. No pooled interval hides executable-copy variation.

## Results

| Link | Baseline median block mean ms | Candidate median block mean ms | Paired B/A (95% interval) |
|---|---:|---:|---:|
| GNU local large constant | 18.440 | 18.815 | 1.020 (1.003–1.035) |
| GNU near script alias | 19.430 | 19.776 | 1.018 (0.992–1.042) |
| LLD unmatched OVERWRITE | 20.744 | 20.250 | 0.989 (0.970–1.031) |

| Independent copy set | GNU local constant B/A (95% interval) | GNU near script B/A (95% interval) | LLD overwrite B/A (95% interval) |
|---|---:|---:|---:|
| 0 | 1.009 (0.982–1.070) | 1.027 (1.003–1.072) | 1.012 (0.939–1.097) |
| 1 | 0.996 (0.972–1.025) | 1.008 (0.974–1.030) | 1.026 (1.011–1.044) |
| 2 | 1.007 (0.983–1.040) | 0.999 (0.940–1.037) | 1.011 (0.958–1.049) |

Three of the twelve workload/set intervals are entirely above parity, each
in a different workload: plain GNU in the main run, near-script GNU in copy 0,
and LLD overwrite in copy 1. Across all four sets each workload has three
positive point estimates and one negative one. Point estimates range from
about 1.1% faster to 2.7% slower. These results do **not** establish performance
parity or exclude a small cost around 1–3%.

`crossset-analysis.json` is a clearly labeled post-hoc summary using the same
samples, with no new measurements. Its fixed-set stratified interval for the
near-script workload is above parity; intervals that resample the four sets
are wider and include parity for all workloads. Four sets are too few to
resolve a small systematic difference. These exploratory intervals are not an
equivalence test and do not replace the preplanned results above.
No result was removed or selected for a favorable outcome. Raw individual
samples, block means, pair orders and console logs are retained. No
outcome-based rerun is part of this preplanned assessment.

## Correctness and scope

The optimized snapshot's native runtime checks are recorded in
`optimized-native-smoke.log`; the unified binary's broader audit and cross-
architecture validation are recorded in the parent repair report.

These timings qualify three static ELF workloads with AArch64 input objects
on an x86-64 host. They do not qualify LTO inputs, incremental links, shared
links, other targets/thread counts, production ThinLTO, default forked mode,
or the unified binary's mimalloc constructor. No universal zero-regression
guarantee follows from this sample.

To reproduce, place binaries matching the recorded hashes as `baseline-ld`
and `patched-ld` beside the scripts, then run:

```sh
python3 generate.py
taskset -c 0 python3 measure.py
taskset -c 0 python3 confirm-copies.py
```
