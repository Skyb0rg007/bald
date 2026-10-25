# Coalesced merge-fragment liveness initialization

Baseline: `ec3d2e58d61608ee64c3f7577d071898bd64f4b0`.

`bald-merge-fragment-live` packs fragment occurrences into atomic words. During
construction, all-live input ranges arrive in offset order. Many short input
sections therefore update the same word repeatedly. Initialization now combines
those boundary masks in a local u64 and stores the word when the ranges advance
to another word. Complete interior-word fills retain their existing code.

The words start zero, and input ranges do not overlap, so each pending mask is
the complete initial value of its word. Masks preserve dead gaps and unused
trailing bits. A boundary word is stored once instead of read/modified/stored
for each range touching it. For 4096 alternating one-bit inputs, that changes
2048 partial-word updates to 64 final stores. Zeroed allocation, metadata,
capacity, representation and subsequent atomic get/mark operations are retained.
No allocation, unsafe code, dependency or runtime dispatch is added.

## Native component measurements

Sixteen balanced A/B rounds of the existing `fragment-live` matrix, CPU 0,
Rust 1.99 release profile, identical argv[0] (`live`). Every fixture verifies
all initial bits and an output fingerprint outside the timer. Construction
and destruction are timed. `measurements.json` retains every sample, binary
hashes, compiler, affinity, identities and paired intervals.

| Shape / inputs | After/before time | 95% paired interval |
|---|---:|---:|
| one-bit / 16 | 0.925 | 0.896–0.954 |
| one-bit / 4096 | 0.853 | 0.842–0.865 |
| short fragments / 4096 | 0.971 | 0.961–0.981 |
| mixed fragments / 4096 | 0.973 | 0.945–1.002 |
| no initially live ranges / 4096 | 0.989 | 0.973–1.007 |
| large fragments / 128 | 0.981 | 0.869–1.108 |

The 4096-input one-bit case improves about 15% (5.7 to 4.9 microseconds);
short-fragment inputs improve about 3%. Most controls are neutral or
inconclusive. The mixed-one-input control moves from roughly 23 to 24 ns
(1.026, 95% 1.003–1.050); that fixture has zero fragments and never enters the
changed helper. These are component results, not end-to-end linker claims.

## Resource diagnostics

Valgrind 3.24, `live bits-4096 1000`, includes fixture validation plus 1000
constructor/destructor calls. Equal-length executable paths avoid changing
argument-allocation sizes. Output identities match. Callgrind whole-process
instructions fall from 171,878,381 to 170,274,779 (about 0.93%). Massif peak
live heap is exactly 132,276 bytes in both arms. Raw compressed profiles,
logs, outputs and `resources.json` are included.

The unit oracle also verifies exact word-vector length/capacity, every initial
bit, neighboring bits after marks, and clear trailing padding. The exhaustive
three-range cases cover zero lengths and boundaries around 64-bit words;
large randomized ranges and concurrent shared-word marking retain their tests.

## Reproduction and validation

Build/freeze each revision's existing `live` executable in separate directories:

```
cargo bench --locked -p bald-merge-fragment-live --bench live --no-run
python3 scripts/bench-components.py --suite fragment-live --before DIR --after DIR --rounds 16 --cpu 0 --argv0 live --output FILE
valgrind --tool=callgrind --callgrind-out-file=FILE DIR/live bits-4096 1000
valgrind --tool=massif --time-unit=B --massif-out-file=FILE DIR/live bits-4096 1000
```

Debug and release-semantics tests, downstream `bald-layout-bin-merge-finish`
tests, all-target clippy, formatting and the repository's crate-size,
wildcard-import and path-attribute guards pass.

An earlier streamed-word constructor reduced large-case native times by
14–38%, but replaced the zeroed-allocation path with uninitialized allocation
and explicit gap fills. Its large-case Callgrind instruction diagnostic rose
about 60%, with the allocator/fill paths changing what work was exposed. The
narrower accepted change preserves zeroed allocation and coalesces boundary
updates. The alternative's source patch and full native measurements remain
in `streamed-rejected.*.gz`; it is not included in production code.
