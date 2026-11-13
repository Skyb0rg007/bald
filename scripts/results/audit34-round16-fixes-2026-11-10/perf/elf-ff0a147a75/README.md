> Raw audit artifacts referenced here are archived outside Git. See [archive retrieval](../../../../../docs/audit34/ARTIFACTS.md).

# Native ELF refresh through ff0a147a75

Compared exact task-start main `561bf7433f` with the final production snapshot
`ff0a147a75`, including the three `ce2cf9746d` ELF regressions and the conditional
PROVIDE chronology correction. All 108 changed source/manifest files were
verified to match that commit; hashes are in `source-identity.json`.
Executable hashes and build settings are in `binaries.json`.

Later upstream cache changes `01ae9261a9` arrived after this measurement and
are outside its scope. These results qualify the completed repair snapshot
`ff0a147a75`, not a subsequent main HEAD.

The historical `5e34fdb011` dataset, including its initial slower INSERT run,
independent-copy follow-up, and phase diagnostics, remains unchanged in the
parent directory. This is a separate new dataset; no historical samples were
removed or replaced.

## Method

Both are standalone `bald-elf` binaries built in the same scratch worktree paths
and target directory with Rust 1.99.0:

```sh
cargo build --locked -p bald-elf --no-default-features --profile ci-test
```

The optimized `ci-test` profile omits ThinLTO. LLVM LTO input support and the
unified binary's mimalloc constructor are outside this standalone build.
PE, Mach-O, WASM, incremental links, other thread counts, and production
ThinLTO performance are not qualified by this measurement.

The unchanged corpus has 257 x86-64 objects, 32,768 named functions, merge
strings, data, and an extra section. Cases are a static full link and a GNU
INSERT with an inner ALIGN causing reflow. Cache is disabled,
`RAYON_NUM_THREADS=1`, and all measurements run on CPU 0 with no competing
project build. Shared cloud-host contention is uncontrolled. Every timed
output executes and must exit 42.

The first run uses 100 seeded balanced AB/BA pair blocks per workload. Each
arm averages three checked link processes after five warmups. Three independent
executable-copy sets were **planned before seeing this run's results**
(`plan.json`), each using `cp --reflink=never`, 40 balanced pair blocks per
workload, and the same three-link means and warmups. No source changed between
sets. Temporary copies are removed after each set. All 2,640 timed outputs
passed.

The ratio is the median of block-level patched/baseline mean-time ratios.
Each interval uses 10,000 paired-block bootstrap resamples conditional on
that executable set. No pooled interval hides copy-level variation.

## Results

| Link | Baseline median block mean ms | Patched median block mean ms | Paired B/A (95% interval) |
|---|---:|---:|---:|
| Full | 23.170 | 22.745 | 0.968 (0.951–1.010) |
| INSERT reflow | 25.317 | 25.037 | 0.992 (0.961–1.014) |

| Independent copy set | Full paired B/A (95% interval) | INSERT paired B/A (95% interval) |
|---|---:|---:|
| 0 | 1.008 (0.966–1.041) | 0.989 (0.957–1.014) |
| 1 | 0.986 (0.943–1.041) | 1.000 (0.965–1.013) |
| 2 | 0.994 (0.958–1.038) | 1.004 (0.978–1.045) |

None of these sets establishes a slowdown or speedup. The evidence shows no
repeatable slowdown on these two native ELF fixtures. Small regressions remain
possible within the uncertainty; this is not a guarantee about every workload
or build configuration. No outcome-based rerun or additional performance patch
was made for this refresh. All raw individual times, block means, pair orders,
and console logs are retained.

## Optimized runtime smoke

Before timing, the new standalone binary passed these three current native
`audit34_elfregress` tests without skips:

- hidden reference after a common-to-shared-to-weak replacement;
- conditional PROVIDE with an undefined untaken branch and `--as-needed`;
- prior/later DSO and prior-script predicate chronology neighbors.

See `optimized-native-guard-smoke.log`. The IR/LTO test is excluded from this
standalone smoke because LTO support is disabled here; the unified binary's
separate final 32-test validation covers it.

## Reproduction

Place the recorded binaries as `baseline-ld` and `patched-ld` beside the
scripts, then run:

```sh
python3 generate.py
taskset -c 0 python3 measure.py
taskset -c 0 python3 confirm-copies.py
```
