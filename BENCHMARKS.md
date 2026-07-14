# Benchmarks

Run `scripts/bench-vs-all.sh [num_objects] [runs]`. Every linker runs with
its production defaults (fork tricks included), best-of-N wall time, and
every output binary is **executed and its exit code verified** — a fast but
broken link fails the row.

## Results — 2026-07-14

Environment: 4-core container, Linux 6.18, ext4. Competitors: GNU ld 2.42,
gold 1.16, LLD 18, mold 2.41 (built from source, `-O2`; the Ubuntu apt
mold "+dfsg" package is several times slower and listed separately as
`mold (apt)`), wild built from source (release).

### Workload 1: synthetic many-object link (cross-file calls + data)

| Linker         | 1000 objects | 2000 objects |
|----------------|-------------:|-------------:|
| **bald**       | **9.9 ms**   | **16.0 ms**  |
| wild           | 14.8 ms      | 23.5 ms      |
| gold           | 24.9 ms      | 56.7 ms      |
| mold (source)  | 52.5 ms      | 89.5 ms      |
| lld            | 68.0 ms      | 122.4 ms     |
| GNU ld         | 103.6 ms     | 214.8 ms     |
| mold (apt)     | 140.4 ms     | 274.7 ms     |

### Workload 3: dynamic PIE link against the system libc

Each object is PIC and the program calls into libc; the link is a
position-independent executable with the real crt objects, `-lc`, GOT/PLT,
`.dynsym`/`.gnu.hash`, and dynamic relocations. Every output is executed.

| Linker         | 500 objects | 1000 objects |
|----------------|------------:|-------------:|
| **bald**       | **11.1 ms** | **14.1 ms**  |
| wild           | 14.9 ms     | 25.4 ms      |
| gold           | 23.3 ms     | 41.6 ms      |
| mold (source)  | 38.9 ms     | 69.1 ms      |
| lld            | 55.7 ms     | 81.2 ms      |
| GNU ld         | 52.9 ms     | 137.8 ms     |
| mold (apt)     | 79.4 ms     | 146.4 ms     |

bald leads the dynamic regime too — 1.3–1.8x over wild, ~2–3x over gold —
so the win isn't confined to the static path.

### Workload 2: real musl libc.a static link (1342-member archive)

| Linker         | time    |
|----------------|--------:|
| gold           | 5.9 ms  |
| GNU ld         | 6.5 ms  |
| **bald**       | **6.8 ms** |
| wild           | 8.5 ms  |
| mold (source)  | 10.3 ms |
| mold (apt)     | 11.0 ms |
| lld            | 15.6 ms |

## Reading the numbers honestly

- **bald wins the many-object regime outright** — 1.5x over wild, ~2.5x
  over gold, ~5x over mold-from-source at 1000 objects — and the lead holds
  at 2000 (1.5x over wild, 3.5x over gold). This is bald's design target:
  parse zero-copy, fan out over cores, fuse copy+relocate, and hand the
  caller a finished file the instant it's written (teardown happens in a
  forked child).
- **gold still edges bald on the small-archive workload** (5.9 vs 6.8 ms):
  its lazy armap reader never fully parses the ~1150 libc members the link
  doesn't use. bald parses member summaries lazily too, but the fixed
  per-link overhead (mmap, output setup) is a larger share at this size.
- The wall-clock lead over mold overstates the steady-state gap: mold's
  design targets links orders of magnitude larger than these, where its
  internal passes dominate and process-spawn overhead vanishes. On tiny
  links, startup and teardown — which bald hides via its early-exit fork —
  are a big fraction of the total.
- This container has only 4 cores and adds process-spawn overhead to every
  linker; absolute numbers are conservative for everyone, and the ranking
  is what matters.

## Feature parity note

These runs are static ELF links so every linker does comparable work. bald
now also does dynamic linking, PIE, shared libraries, symbol versioning,
`.gnu.hash`, RELRO/BIND_NOW, `--gc-sections`, SHF_MERGE dedup, COMDAT,
TLS, IFUNC, `-E`/`--export-dynamic`, and Mach-O (arm64 + x86-64) — so it
no longer carries a feature deficit against the competitors on the common
paths. Workload 3
above already exercises the full dynamic path; a Mach-O benchmark is worth
adding once a comparable macOS toolchain is available here.
