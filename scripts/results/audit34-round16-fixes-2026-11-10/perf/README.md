> Raw audit artifacts referenced here are archived outside Git. See [archive retrieval](../../../../docs/audit34/ARTIFACTS.md).

Latest native ELF refresh: [ff0a147a75 results](elf-ff0a147a75/README.md)
includes the final `ce2cf9746d` fixes and preplanned independent-copy checks.
The report below retains the historical `5e34fdb011` evidence, including the
initial slower run; its samples are unchanged.

# Final optimized native ELF performance check

Compared exact task-start main `561bf7433f` with the frozen native ELF production snapshot
`5e34fdb011`, including incoming repairs through the `eb667045e9` scope cutoff
and the final script fixes. `source-identity.json` records hashes of all 83
changed source/manifest files, verified to match the final shared tree before
timing. `binaries.json` records executable hashes and build settings.
The fresh standalone binary also passed all six current R34script runtime
tests, including the chained PROVIDE and self-default cases; see
`final-optimized-script-runtime.log`. Subsequent PE, Mach-O, and WASM-specific
repairs are outside this benchmark snapshot and assessment.

Both standalone `bald-elf` binaries were built in the same scratch worktree
paths and target directory using Rust 1.99.0:

```sh
cargo build --locked -p bald-elf --no-default-features --profile ci-test
```

The profile uses optimized release semantics without ThinLTO. LLVM LTO input
support is disabled in both arms. These timings exclude the unified `bald`
binary's mimalloc constructor. Its finite-address-space behavior was verified
separately by the full `audit34_perf` matrix (15 limits from 640 through 1536
MiB at 64 MiB intervals); see the round16 repair report. This is not a
production release or full application-corpus qualification.

## Corpus and first final run

`generate.py` creates 257 x86-64 objects with 32,768 named functions, merge
strings, writable data, and an extra section. `measure.py` compares an ordinary
static full link and a GNU INSERT link with an inner ALIGN that causes reflow.
Every timed link output executes and must exit 42. The cache is disabled,
`RAYON_NUM_THREADS=1`, and the harness is pinned to CPU 0. No competing task
build was active during timing; shared cloud-host contention is uncontrolled.

Each workload has 100 seeded, balanced AB/BA pair blocks. Each arm in a block
averages three timed process invocations, giving 600 verified links per
workload. Each binary receives five warmups before timing. Timings include
process startup and link completion, excluding execution of the output.
The paired statistic is the median of block-level patched/baseline ratios;
its interval bootstraps the 100 paired blocks (10,000 resamples).

| Link | Baseline median block mean ms | Patched median block mean ms | Median paired B/A | Paired bootstrap 95% interval |
|---|---:|---:|---:|---:|
| Full | 22.933 | 23.805 | 1.035 | 0.994–1.073 |
| INSERT reflow | 25.700 | 27.496 | 1.062 | 1.038–1.091 |

This first run **flags an INSERT slowdown**. It is retained in `results.json`
and `measurement.log`, not discarded or replaced by the follow-up samples.

## Independent executable-copy check

The first-run intervals describe two fixed executable files. To check whether
the observed 6.2% INSERT loss is stable across executable copies,
`confirm-copies.py` creates three sequential independent copy sets using
`cp --reflink=never`, runs the same two fixtures, and removes the temporary
executables after each set. Every set uses 40 balanced pair blocks with three
checked links per arm, its own deterministic seed, the same five warmups,
CPU pinning, and disabled cache. All 1,440 timed outputs in this follow-up
also exited 42. No source or build settings changed between measurements.

| Copy set | Full paired B/A (95% interval) | INSERT paired B/A (95% interval) |
|---|---:|---:|
| 0 | 0.968 (0.928–1.060) | 1.001 (0.973–1.057) |
| 1 | 0.982 (0.954–1.004) | 1.014 (0.996–1.041) |
| 2 | 0.996 (0.964–1.016) | 1.001 (0.961–1.030) |

The original 6.2% loss was **not reproduced across these fresh copies**.
This indicates substantial executable-copy or host variability; its cause
was not established. These results do not prove that a small slowdown is
absent. No pooled interval is presented that would ignore copy-level variation.
Raw follow-up samples and orders are in `copy-block-*.json`; console output
is in `copy-confirmation.log`. The initial failed run remains part of the
assessment.

## Phase diagnostics

`profile-stats.py` ran 60 additional balanced INSERT pair blocks, with three
`--stats` links per arm, on CPU 0 using the original executable pair. This
instrumented diagnostic is separate from the uninstrumented acceptance samples.
All 360 measured diagnostic outputs exited 42. `stats-phases.json` preserves the parsed
per-link phase times; `stats-profiling.log` contains the summary.

The table shows startup and the four largest phases; all ten phase summaries
remain in the raw diagnostic files.

| Phase | Median paired B/A | Paired bootstrap 95% interval |
|---|---:|---:|
| Startup | 1.167 | 1.051–1.302 |
| Expand | 1.011 | 0.936–1.071 |
| Resolve | 0.992 | 0.948–1.047 |
| Layout | 1.025 | 1.002–1.067 |
| Write | 1.059 | 1.001–1.097 |

The diagnostics show several dispersed costs on the original pair rather
than isolating a repeatable INSERT algorithm cost. The startup median block
means were 0.976 and 1.059 ms, layout 5.890 and 6.435 ms, and write 4.526 and
4.855 ms. Instrumentation, short phase durations, and the copy sensitivity
limit attribution. Two earlier unpinned one-off `--stats` probes are retained
under `diagnostics-unpinned/`; they are not used in the tables or assessment.

## Scope and reproduction

The combined evidence does not establish a repeatable 6% code slowdown on
these fixtures, and does not establish the absence of smaller regressions.
It does not qualify other targets, thread counts, incremental links, LTO
inputs, the unified allocator, or production ThinLTO builds. Read-only source
review found no new INSERT-dependent whole-symbol scan active in this fixture;
no additional performance patch was made on the basis of the non-reproducing
first result.

To reproduce, generate the corpus beside these scripts, place the executable
files as `baseline-ld` and `patched-ld`, then run:

```sh
python3 generate.py
taskset -c 0 python3 measure.py
taskset -c 0 python3 confirm-copies.py
taskset -c 0 python3 profile-stats.py
```

`baseline-default-bounds.log` establishes that
`explicit_vmas_and_default_statement_bounds` already fails on exact main
`561bf7433f`: actual `0x600028`, expected `0x60000b`. The test ran with the
required tools and was not skipped. Earlier benchmark versions are retained
in Git history; this report supersedes their source snapshot with the final
cutoff-qualified tree.
