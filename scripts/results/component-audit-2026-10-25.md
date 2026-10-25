# Component performance audit, 2026-10-25

Code inspection and focused benchmarks on an AMD EPYC 9V74 VM (five exposed
CPUs), Rust 1.99.0, ordinary Cargo release/bench profile; no PGO. Started from
`1b7e1e96b`, then rebased the compression commit onto concurrent main changes
through `9c2fb6629`. Measurements below compare frozen before/after executables,
using five rounds with alternating execution order and median nanoseconds per
operation. These are synthetic component measurements, not end-to-end speedups.
Input generation is outside the timer; allocation and result destruction are
inside it. Compression benchmarks use one Rayon worker.

## Retained changes

### bald-debug-compress

Level-zero zlib streams of at most one 1 MiB shard now write directly into the
final, exactly sized allocation. This removes shard collection, worker dispatch,
temporary output storage and its final copy. Other levels and multi-shard
compression retain their existing paths and parallelism. Output block boundaries,
header, trailer and bytes are unchanged.

| Input | Before ns/op | After ns/op | Change |
| --- | ---: | ---: | ---: |
| Empty | 114 | 115 | +1.0% |
| 64 bytes | 143 | 92 | -35.9% |
| 64 KiB pseudorandom | 11,350 | 10,199 | -10.1% |
| 1 MiB pseudorandom | 151,894 | 127,111 | -16.3% |
| 2 MiB + 1 pseudorandom, unchanged path | 386,616 | 390,199 | +0.9% |

The existing differential suite compares complete output bytes and bounds output
capacity against its reference encoder for levels 0/1/6/9, random and repetitive
bytes, block and shard boundaries, and one/four workers. It passes, as do cached
compression and decompression tests. Commit: `cda472b52`.

### bald-layout-dyn-strings

Undeclared `.symver` definitions previously deduplicated each version name with a
linear search over earlier unique names. A borrowed-name hash set now performs
membership checks; the ordered vector still assigns indices by the first global
that defines each version. Adjacent repeats skip hashing. Deduplication becomes
expected linear work after the existing global-order sort, instead of work
proportional to symbols times distinct versions. The additional set uses space
proportional to the number of distinct names and does not clone their bytes.

| Symbols / distinct versions | Before ns/op | After ns/op | Change |
| --- | ---: | ---: | ---: |
| 1 / 1 | 248 | 280 | +12.9% (32 ns) |
| 65,536 / 1 | 4,036,969 | 4,022,892 | -0.3% |
| 65,536 / 8 | 4,685,372 | 4,172,630 | -10.9% |
| 65,536 / 1,024 | 105,237,078 | 4,643,340 | -95.6% |
| 65,536 / 4,096 | 397,127,046 | 5,134,611 | -98.7% |
| 32,768 / 16,384 | 819,265,246 | 5,316,796 | -99.4% |

All benchmark output sizes and fingerprints matched. New tests independently
check first-global ordering with repeated names, script-defined versions, hidden
and default bindings, and rejection of namespace exhaustion before dynstr grows.
The large version counts are scaling stress cases, not a claim about typical
application version distributions. The single-symbol case pays for the new set;
the material improvement is removal of the scaling problem.

## Reproduction and checks

Freeze a baseline benchmark executable before applying each source change, build
the candidate with the same toolchain/profile, then alternate the executables.
The version benchmark was added in this audit and should be present in both
source variants. Representative commands:

```sh
cargo bench -p bald-debug-compress --bench streams -- zlib0-1048576-random 100
cargo bench -p bald-layout-dyn-strings --bench definitions -- 65536 1024 3
cargo test --profile ci-test -p bald-debug-compress -p bald-layout-dyn-strings
cargo clippy --profile ci-test -p bald-debug-compress -p bald-layout-dyn-strings --all-targets -- -D warnings
cargo fmt -p bald-debug-compress -p bald-layout-dyn-strings --check
python3 scripts/check-crate-size.py
python3 scripts/check-path-attributes.py
python3 scripts/check-wildcard-imports.py
```

All listed checks passed. No CI workflows were dispatched.

## Other audit findings

Inspected the ELF hash, RELR, merge radix/dedup, Wasm string merging, dynamic
symbol ordering and PDB section/global lookup paths. These already contain
substantial specialized implementations or need workload evidence before a
change is justified. A bulk-fill experiment in `bald-merge-radix` improved long
runs but regressed dense inputs by roughly 13–31% even after refinement; it was
reverted. Broad single-shard shortcuts for nonzero zlib levels and zstd were also
dropped: gains were small/noisy and their retained capacity could increase.
No changes from those experiments remain.
