# Reproducible PGO inputs

Commit each host's `bald.<host>.profdata.gz`, `.source-key` and `.toolchain-key`
together. The gzip archive preserves every byte of the qualified LLVM profile.
The uncompressed `.profdata` is an ignored cache materialized by
`scripts/build-pgo.sh`; it is checked against the archive on every build.
Profile hashes and PGO stamps refer to the uncompressed bytes.

Training and selection install archives automatically. Selection restores the
archive as well as the keys when it rolls back. Do not edit or replace the
cache directly: the next build restores the committed archive. Use
`scripts/pgo-select.sh` to qualify new counters.

The September 20 storage migration retains the previously measured profile
and executable exactly. Its source key was revalidated after a clean rebuild
because the storage/training scripts participate in that fingerprint; no new
counters were collected. See
[the storage record](../scripts/results/symbol-ideas-2026-09-20/profile-storage.json).

The article follow-up refreshes the x86-64 Linux profile for the expanded-input
worker refinement. It retains structurally matching unchanged counters and
trains changed functions on the existing corpus; the article inputs remain
held out. See the [qualification](../scripts/results/article-improvements-2026-09-20/README.md).


The large-C++ corpus refresh additionally trains fresh and reused cache-disabled full links
for each of Clang release, Blender release, Godot debug and Blender debug.
Set `BALD_LARGE_CPP_ROOT` to the prepared corpus root when invoking selection.
These are known training/tuning cases. Structurally unchanged functions retain
qualified counters; changed functions receive fresh counters. See the
[large-C++ record](../scripts/results/large-cpp-optimization-2026-09-20/README.md)
for the final executable and per-case results; instruction-count acceptance
alone does not establish wall-time wins.

The subsequent large-C++ refresh includes cleanup, partitioned archive
indexing, inline first branch edges and automatic physical-core placement.
Its matching source/profile build passes the original seven-row instruction
gate (worst +1.36%). The full article matrix still contains losses; see
`placement-pgo-vs-mold.json` in the large-C++ record. All 144 older captured
correctness replays pass, but the old timing report belongs to an earlier
executable.


The shared-mapping refresh retains per-occurrence input semantics while
sharing repeated read-only file mappings within a link. It also refines
multi-GiB non-GC links from sixteen to at most 32 physical-core workers.
The matching profile passes the original instruction gate and all 144
captured correctness replays. See `shared-workers-pgo-vs-mold.json` and the
large-C++ record for competitive results; the all-wins requirement remains
separate from instruction-count and correctness acceptance.

The retained-cleanup refresh reuses existing workers for input-page cleanup
and removes identical repeated lazy-member candidates from large expansions.
It passes the original instruction gate (worst +1.4357%), all 144 captured
correctness replays and the full large-C++ validation matrix. Wall-time results
are 11 wins, zero clear losses and five inconclusive cases against frozen Rust
Mold; this is not an all-wins qualification. See `retained-final-pgo-vs-mold.json`
in the large-C++ record. Old captured wall-time reports use earlier binaries.

The single-pool/prefetch refresh passes the original instruction gate (worst
+1.4874%), 144 captured correctness replays and the complete 24-pair large-C++
matrix. It records 12 wins, no clear losses and four inconclusive reused-output
cases against frozen Rust Mold; the all-wins goal remains open. See
`combined-pgo-vs-mold.json` in the large-C++ record. This executable has no
new old-corpus wall-time qualification.

The reuse-aware placement refresh passes the unchanged original instruction
gate (worst +1.4886%), all 144 captured correctness replays, 25 route checks
and the full 32-pair large-C++ matrix. All sixteen required cells now win
against frozen Rust Mold; `--require-wins` exits 0. The matrix and exact
profile/source/executable identities are in `reuse-final-pgo-vs-mold.json`
and the large-C++ record. These are known tuning workloads on the recorded
host. The same executable’s twelve-round old-corpus replay records all 135
non-LTO cases as wins, and full LTO as six wins plus three inconclusive cases,
with no clear losses. See `reuse-final-captured-summary.json`; this does not
establish all 144 individual cases as wins.

The main-integration refresh incorporates the crate splits and copy safety
changes from `284e8ca0`, reuses the validated source slice in fresh copy jobs,
and passes the unchanged instruction gate (worst +1.4008%). Its fixed
32-pair article matrix has 15 wins, no clear losses and one inconclusive
Godot reused/fork case; it does not renew the prior binary's all-wins result.
See [main integration](../scripts/results/large-cpp-main-merge-2026-09-21/README.md)
for the exact source/profile/binary identities and validation evidence.

The direct-merge-table refresh qualifies all sixteen large-C++ cells in one
fixed 64-pair matrix against frozen Rust Mold. Godot reused/fork is now a
clear win at 1.0332 [1.0117, 1.0440]. The original instruction gate, 144
captured correctness replays and 126 ELF integration tests pass. See the
[Godot reuse record](../scripts/results/godot-reuse-2026-09-21/README.md) for
source/profile/executable identities, matched-fork syscall audit, and evidence.

## Selection on large-link wall time (2026-09-27)

The instruction gate runs small links on one thread. By 09-27 the profile it
selected made Chrome links 2-5% slower than a plain release build (the full
[Mold qualification](../scripts/results/mold-qualification-2026-09-27/README.md)
lost its first case to this). Run selection with the large-C++ corpus:

```sh
BALD_LARGE_CPP_ROOT=<mold-readme bench root> scripts/pgo-select.sh <control> 4
```

Training then also links Clang release, Blender release and debug, Godot
debug and Chrome arm64 release (the only AArch64 link, added on 09-27 when the
profile ran it 2% slower than a plain build). Every other candidate is trained without retained counters, and
`scripts/pgo_wall_score.py` times the incumbent and all candidates on
Chrome release x86-64 (reused output), Chrome debug x86-64, TensorFlow release
and Blender release (fresh ext4 outputs, default fork mode) and Chrome arm64
release (reused output, `--no-fork`). A candidate is
eligible with a worst gate row up to +1.5%, or up to +2.5% when at least 3%
faster on those links. The fastest eligible candidate displaces a current
incumbent only when at least 2% faster. Chrome and TensorFlow are therefore
tuning workloads for the profile, not held-out ones.

## Training time (2026-09-27)

A selection with four candidates takes about 20-25 minutes, three quarters
of it in the training corpus. The large-C++ links dominate: instrumented,
Chrome arm64 release takes about 50 s against 0.8 s (Blender debug 30 s,
Godot debug 13 s), because every worker increments the same counters and
their cache lines bounce between cores. The eight canonical workloads take
under a second each.

LLVM's sampled instrumentation (`-sampled-instrumentation`) cut Chrome arm64
to 6.5 s (0.3% sampling) or 8.1 s (10%) and a selection to about 13 minutes,
but produced worse profiles: fully sampled candidates scored +3.1-3.6% on
the instruction gate against +1.0-1.8% for full counters, and were no
faster on the large links. Keep full counters. A sampled link also needs its
profile written before the fast `_exit` path, which otherwise leaves an
empty raw profile once workers finish early.
