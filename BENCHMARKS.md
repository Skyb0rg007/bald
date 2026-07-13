# Benchmarks

Run `scripts/bench-vs-all.sh [num_objects] [runs]`. Every linker runs with
its production defaults (fork tricks included), best-of-N wall time, and
every output binary is **executed and its exit code verified** — a fast but
broken link fails the row.

## Results — 2026-07-13

Environment: 4-core container, Linux 6.18, ext4. Competitors: GNU ld 2.42,
gold 1.16, LLD 18, mold 2.41 (built from source, `-O2`; the Ubuntu apt
mold 2.30 "+dfsg" package is ~3x slower than the source build and listed
separately), wild @ aa5b3a2 (built from source, release).

### Workload 1: synthetic many-object link (cross-file calls + data)

| Linker  | 1000 objects | 2000 objects |
|---------|-------------:|-------------:|
| **bald**| **15.1 ms**  | **27.7 ms**  |
| wild    | 24.5 ms      | 35.4 ms      |
| gold    | 57.3 ms      | 107.7 ms     |
| mold (source) | 69.5 ms | 116.4 ms   |
| lld     | 80.8 ms      | 144.2 ms     |
| mold (apt) | 195.3 ms  | 387.5 ms     |
| GNU ld  | 194.3 ms     | 428.8 ms     |

### Workload 2: real musl libc.a static link (1342-member archive)

| Linker  | time |
|---------|-----:|
| gold    | 7.9 ms |
| **bald**| **9.2 ms** |
| GNU ld  | 10.0 ms |
| wild    | 13.4 ms |
| mold (source) | 13.7 ms |
| mold (apt) | 14.0 ms |
| lld     | 29.5 ms |

## Reading the numbers honestly

- **bald wins the many-object regime outright** — 1.6x over wild, ~4x over
  gold and mold at 1000 objects — and the lead holds at 2000.
- **gold still edges bald on the small-archive workload** (7.9 vs 9.2 ms):
  its lazy armap reader never parses the ~1150 libc members the link
  doesn't use, while we parse all members up front (mold's trade, which
  pays off as links grow). Closing this means lazy member parsing —
  deferring full parse + realignment until extraction.
- wild narrows the gap as object counts grow (1.6x → 1.3x from 1000 →
  2000): its sharded symbol machinery amortizes. Worth re-measuring on
  16+ core hardware where both scale differently.
- This container adds ~2.3 ms of process-spawn overhead to every linker
  and has only 4 cores; absolute numbers are conservative for everyone.
- mold's own `--perf` reports ~17 ms of internal work on workload 1 while
  its wall time is ~70 ms; the difference is user CPU spent outside its
  timed passes. Its design targets much larger links than these.

## What bald doesn't do yet

bald is static-ELF-x86-64 only: no dynamic linking, no PIE, no
--gc-sections, no string dedup (SHF_MERGE), no linker scripts. The
comparison is fair in the sense that every linker performed the same
static link with its defaults, but the competitors carry feature weight
bald doesn't have yet. Numbers must be re-run as features land.
