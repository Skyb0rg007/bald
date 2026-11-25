# PGO profiles

**PGO is switched off.** `scripts/build-release.sh` makes the plain release
build that the gate and benchmarks measure, and rivals are built plain. The
committed profile is stale, and `build-pgo.sh` refuses it until
`pgo-select.sh` accepts a new one. Do not benchmark PGO against plain builds
of other linkers.

## Storage

Each host has three committed files, committed together:
`bald.<host>.profdata.gz`, `bald.<host>.source-key` and
`bald.<host>.toolchain-key`. Only x86-64 Linux has a profile.
`scripts/build-pgo.sh` decompresses the archive into an ignored `.profdata`
cache and checks any existing cache against it, so switching branches cannot
reuse a different profile. Do not edit the cache.

The profile is sparse (`llvm-profdata merge --sparse`), which drops the ~90% of
records whose counters are all zero and shrinks the archive tenfold (each
retrain adds an incompressible blob to history). LLVM optimizes a function
with no record normally, but an all-zero record marks it cold and
size-optimized, so the dense profile built a 15.6 MB `.text` against 25.6 MB
sparse with level wall time. Do not compare profiles across the two forms on
size or cold-start behavior.

## Selection

`scripts/pgo-select.sh` is the only way to accept new counters on x86-64
Linux:

```sh
BALD_LARGE_CPP_ROOT=<mold-readme bench root> scripts/pgo-select.sh <control> 4
```

The first argument is the perf-gate control binary, the second the number of
candidates (default 3). Without `BALD_LARGE_CPP_ROOT` selection scores
instruction counts only, which is not enough: the gate runs small links on one
thread, and a profile that passed it made Chrome links 2-5% slower than a
plain release build.

- Even-numbered candidates train without retained counters, so old layouts
  are not carried forward indefinitely; others keep the incumbent's counters
  for functions whose symbol and control-flow hash still match.
- Candidates are timed on Chrome release x86-64, TensorFlow release, Blender
  release and Chrome arm64 release. Debug-info links are not scored: none
  told profiles apart from a plain build beyond noise.
- A candidate is eligible when its worst gate row is at most +1.5%, or +2.5%
  when it is at least 3% faster on those links; it replaces the incumbent only
  when at least 2% faster. Selection never installs counters that fail, and
  exits 1 restoring the committed profile.

These large-C++ workloads are therefore tuning workloads, not held-out ones.

## Training

Each candidate's corpus runs as three parallel shards (`BALD_PGO_SHARDS`,
`BALD_CORPUS_SHARD` in `scripts/pgo-corpus.sh`); counters are additive, so
merged shards match a sequential run. Instrumented large links are slow
because every worker increments the same counters (Chrome arm64 release about
50 s instead of 0.8 s).

Keep full counters. LLVM's `-sampled-instrumentation` halved selection time,
but sampled candidates scored +3.1-3.6% on the instruction gate against
+1.0-1.8% for full counters and were no faster on large links. A sampled link
must also write its profile before the fast `_exit` path, or it leaves an
empty raw profile.
