# PGO profiles

**PGO is switched off.** Nothing builds with the profile by default:
`scripts/build-release.sh` makes the plain release build the gate and the
benchmarks measure, and rivals are built plain by
`scripts/build-reference-linker.sh`. The committed profile is stale for the
current source, and `build-pgo.sh` refuses it until `pgo-select.sh` accepts a
new one. The machinery below stays for when PGO comes back; do not benchmark
PGO against plain builds of other linkers.

## Storage

Each host has three committed files: `bald.<host>.profdata.gz`,
`bald.<host>.source-key` and `bald.<host>.toolchain-key`. Commit them together.
Only x86-64 Linux has a profile today.

The gzip archive holds the exact bytes of the qualified LLVM profile.
`scripts/build-pgo.sh` decompresses it atomically into an ignored `.profdata`
cache and checks any existing cache against the archive, so switching branches
cannot reuse a different profile. Profile hashes and PGO build stamps refer to
the uncompressed bytes. Compression is deterministic gzip; it neither drops
counters nor retrains.

The profile is sparse: `llvm-profdata merge --sparse` omits functions whose
counters are all zero, which is about 90% of the records the corpus emits and
takes the archive from 3.5 MB to 0.34 MB (each retrain adds a new incompressible
blob to history). LLVM optimizes a function with no record normally, where an
all-zero record marks it cold and size-optimized, so the dense profile built a
15.6 MB `.text` against 25.6 MB sparse. Paired against the dense profile it was
level on large-link wall time (three draws, 0.98-1.02), on cold-input links and
on the instruction gate (0.03-0.49% fewer instructions). Do not compare
profiles across the two forms on size or on cold-start behavior.

`scripts/pgo-train.sh` and `scripts/pgo-select.sh` install the archive and keys
when they accept a profile, and restore them when selection rolls back. Do not
edit or replace the cache: the next build restores the committed archive.
Training collects linker runs separately from profiles written by build
scripts and procedural macros during compilation.

## Selection

`scripts/pgo-select.sh` is the only way to accept new counters on x86-64 Linux.
Other hosts use `scripts/pgo-train.sh` plus a host-native comparison. Run
selection with the large-C++ corpus:

```sh
BALD_LARGE_CPP_ROOT=<mold-readme bench root> scripts/pgo-select.sh <control> 4
```

The first argument is the perf-gate control binary (see
[scripts/README.md](../scripts/README.md)); the second is the number of
candidates (default 3). Without `BALD_LARGE_CPP_ROOT`, selection scores
instruction counts only, which is not enough: the gate runs small links on one
thread, and a profile that passed it made Chrome links 2-5% slower than a
plain release build
([record](../scripts/results/mold-qualification-2026-09-27/README.md)).

With the corpus set, selection:

- trains on `scripts/pgo-corpus.sh`: the canonical benchmark workloads, a
  giant-symbol DSO, the incremental ladder, and cache-disabled full links of
  Clang release and Blender release (fresh, then reused output), Blender debug,
  Godot debug, and Chrome arm64 release (the only AArch64 link), which run once;
- trains every even-numbered candidate without retained counters, so old
  layouts are not carried forward indefinitely. Other candidates, across
  same-toolchain source edits, keep the incumbent's counters for functions
  whose normalized symbol and LLVM control-flow hash still match; changed
  functions get fresh counters;
- times the incumbent and every candidate with `scripts/pgo_wall_score.py` on
  Chrome release x86-64 (reused output), TensorFlow release and Blender
  release (fresh ext4 outputs, default fork mode), and Chrome arm64 release
  (reused output, `--no-fork`). Debug-info links are not scored: none told the
  profiles apart from a plain build beyond noise;
- makes a candidate eligible when its worst gate row is at most +1.5%, or at
  most +2.5% when it is at least 3% faster on those links. The fastest
  eligible candidate replaces a current incumbent only when at least 2%
  faster.

The large-C++ workloads, including Chrome and TensorFlow, are therefore
tuning workloads, not held-out ones.

## Training time

A four-candidate selection takes about 5 minutes. It builds one instrumented
binary and trains every candidate at once, and each candidate's corpus runs as
three parallel shards (`BALD_PGO_SHARDS`, `BALD_CORPUS_SHARD` in
`scripts/pgo-corpus.sh`): the canonical workloads with the fast large links,
Blender debug, and Chrome arm64. Counters are additive, so the merged shards
match one sequential run (3,193 against 3,171 functions, 6.8 and 6.6 billion
counts), and training finishes in about 95 seconds with all twelve processes
running, against 111 seconds for one candidate's sequential corpus alone. The
incumbent's build and gate overlap the training, and the candidates' builds and
callgrind gates run concurrently after it, since neither needs a quiet
machine. The paired wall-time scoring of the incumbent and all candidates
cannot overlap anything and is now about half of the run (about 2 minutes;
noisy Blender release runs 16 rounds and the others 8, since repeated links vary
by 2-3% and 12%). A candidate whose worst gate row is over 2.5% is left out of
it, because it cannot be chosen.

Selection never installs counters that fail the gate. If the incumbent is stale
for the current source and no candidate is eligible (worst gate row over 1.5%,
or over 2.5% without a clear wall-time win), or an instruction-only selection's
best candidate is over 1.5%, `pgo-select.sh` exits 1 and restores the committed
profile, which then stays stale and blocks `build-pgo.sh` until a selection
passes. `pgo-select.sh` prints how far into the run each
phase ends.

Instrumented large links are slow because every worker increments the same
counters: Chrome arm64 release takes about 50 s instead of 0.8 s, Blender debug
32 s, Godot debug 14 s. The canonical workloads take under a second each.
Before training ran concurrently a selection took 25 minutes.

Keep full counters. LLVM's `-sampled-instrumentation` cut a selection to about
13 minutes, but sampled candidates scored +3.1-3.6% on the instruction gate
against +1.0-1.8% for full counters, and were no faster on large links. A
sampled link must also write its profile before the fast `_exit` path, or it
leaves an empty raw profile.
