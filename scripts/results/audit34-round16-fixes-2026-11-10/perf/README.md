# Optimized native ELF performance check after cc0cb27d49

Compared exact task-start main `561bf7433f` with final production sources at
`555114568f`. The final tree also includes upstream performance changes
`a8462df4` and `6d8f55ae68`; this comparison measures the aggregate final tree.
`source-identity.json` records hashes of all 43 changed source/manifest files,
verified to match the final shared tree before timing. `binaries.json` records
executable hashes and build settings.

Both standalone `bald-elf` binaries were built in the same scratch worktree
paths and target directory using Rust 1.99.0:

```sh
cargo build --locked -p bald-elf --no-default-features --profile ci-test
```

The profile uses optimized release semantics without ThinLTO. LLVM LTO input
support is disabled in both arms. These timings exclude the unified `bald`
binary's mimalloc constructor. Its finite-address-space behavior was verified
separately by the full `audit34_perf` matrix (15 limits from 640 through 1536
MiB at 64 MiB intervals); see the parent round16 repair report. This is not a
production release or full application-corpus qualification.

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
| Full | 21.984 | 22.746 | 1.010 | 0.991–1.035 |
| INSERT reflow | 24.136 | 24.370 | 1.019 | 0.985–1.036 |

No timing difference is established. The intervals permit a small slowdown
(up to approximately 3.6% here), so they do not prove the absence of a small
regression. They do not establish performance for other targets, thread
counts, incremental links, LTO inputs, the unified allocator, or production
ThinLTO builds. Independent executable-copy blocks were not measured.
`results.json` preserves all individual link times, block means, and orders.

To reproduce, generate the corpus beside these scripts, place the executable
files as `baseline-ld` and `patched-ld`, then run:

```sh
python3 generate.py
taskset -c 0 python3 measure.py
```

`baseline-default-bounds.log` establishes that
`explicit_vmas_and_default_statement_bounds` already fails on exact main
`561bf7433f`: actual `0x600028`, expected `0x60000b`. The test ran with the
required tools and was not skipped.
