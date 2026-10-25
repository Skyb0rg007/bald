# DWARF name-index emission

Baseline: `c452586100d91460e36b6459cac18eaa5dda39a1`.

The writer's existing size preflight now sizes one final output allocation.
Entries are emitted directly after the abbreviation table, removing the
separate entry-pool allocation and copy. The name-list offset vector reserves
its known length. Sorting uses an in-place algorithm: names have already been
coalesced by spelling, so the bucket/hash/bytes key defines a total order.
All output bytes, abbreviation IDs and parent offsets match the frozen writer.
A debug assertion checks that final output length equals the preflight capacity.

## Evidence

Twelve balanced A/B rounds per fixture on CPU 0, Rust 1.99 release profile.
Input generation and output fingerprinting are outside the Rust timer.
`bump.json` uses the existing bump-allocator benchmark; `system.json` uses the
same fixture and timer under the system allocator. Binaries are frozen copies;
the JSON records hashes, every sample, affinity and paired intervals.

With the production-style bump allocator, small/tiny/empty cases take 0.95,
0.76 and 0.85 times baseline time. Diverse and non-ASCII cases take 0.97 and
0.98; most larger cases are within noise. With the system allocator, rich,
diverse, small, long64, empty and tiny cases take 0.99, 0.98, 0.98, 0.98, 0.73
and 0.73 times baseline. The one-name/many-entry system case measures 1.012
(95% 1.001–1.023), while its bump-allocator counterpart is neutral. This is
primarily an allocation and memory improvement, with modest timing gains;
no end-to-end speedup is claimed.

Valgrind 3.24 Massif, `merge_system rich 1`, reports peak live heap falling
from 10,027,211 to 8,945,493 bytes (10.8%). Callgrind reports whole-process
instructions falling from 202,486,145 to 198,044,066 (2.2%). These profiles
include fixture creation, initial merge, re-merge and one timed merge. Their
output fingerprints and sizes match. Raw profiles are compressed alongside
logs and a machine-readable resource summary. Callgrind reported its brk
segment limitation in both arms. Memcheck could not start because the host
loader lacks required strcmp debug symbols; its failed logs are retained and
are not a successful memory-error check. The change introduces no unsafe code.

## Reproduction

Build/freeze each revision's executables from:

```
cargo bench --locked -p bald-output-debug-names --bench merge --bench merge_system --no-run
python3 scripts/bench-components.py --suite debug-names --before DIR --after DIR --rounds 12 --cpu 0 --output FILE
python3 scripts/bench-components.py --suite debug-names-system --before DIR --after DIR --rounds 12 --cpu 0 --output FILE
valgrind --tool=massif --time-unit=B --massif-out-file=FILE DIR/merge_system rich 1
valgrind --tool=callgrind --callgrind-out-file=FILE DIR/merge_system rich 1
```

The system-allocator wrapper and shared benchmark module are included in this
change. To reproduce the baseline system build, keep those harness files but
restore the baseline `src/write.rs`. No new dependencies are required.

## Validation and rejected experiments

Debug and release-semantics crate tests pass, including frozen-reference byte
comparisons across both endiannesses, hash collisions, bucket boundaries,
shared entries, parent references, abbreviation shapes and CU-width changes.
All-target clippy and the repository's crate-size, wildcard-import and
path-attribute guards pass.

Two balanced-partition scratch-reuse experiments were rejected. Full vector
reuse regressed families by about 3% and disjoint sets by 1%; sharing only the
result buffer still regressed disjoint sets by 3%. Neither change is included.
