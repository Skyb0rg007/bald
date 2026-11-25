# Performance notes

Rejected or bounded experiments, kept so they are not retried blindly. The
numbers are historical; measurement rules are in
[BENCHMARKS.md](../BENCHMARKS.md).

## Relocation and output copying

| Candidate | Observation | Decision |
|---|---|---|
| Software-prefetch relocation entries 16 ahead | W6 write ratio 0.970, control 0.960; W10 1.034, control 1.032 | Keep the sequential walk |
| Store section bytes in each output job | Jobs grew from 32 to 48 bytes; 63,011 fewer last-level reads but 63,790 more writes | Keep compact jobs |
| Cache the last symbol resolution | Ripgrep instructions +0.53%; W10 instructions +0.16% and cycles +2.0% | Keep dense per-file array lookups |
| Hoist PC32/PLT32 dispatch | Unchanged instruction and branch-miss counts | Keep the match |
| Non-temporal output stores | Only 7.7% of output bytes were copies of at least 8 KiB; 0.5% also relocation-free | Keep ordinary stores |
| Hash build-ID chunks alongside copy jobs | None of 30 one-MiB chunks in the mold self-link were written solely by copy jobs | Hash after all writers finish |

Symbol bounds checks and the early NONE-relocation skip are semantic, not
tuning candidates: non-allocated relocation targets are not index-validated by
the parser, and NONE relocations must not resolve symbols.

## Merge-fragment lookup windows

`FRAG_BUCKET_SHIFT`, one-worker total link instructions:

| Shift | W5 | W6 | W8 | W10 |
|---:|---:|---:|---:|---:|
| 4 | 47,724,859 | 377,321,713 | 446,377,776 | 571,213,960 |
| 5 | 46,769,048 | 377,208,146 | 446,254,161 | 562,001,359 |
| 6 | 46,292,092 | 377,269,763 | 446,326,200 | 559,688,300 |
| 7 | 46,159,427 | 377,523,239 | 446,572,134 | 562,809,615 |
| 8 | 46,324,130 | 378,071,582 | 447,145,371 | 571,913,751 |

Six favored the most merge-heavy workload; the others were flat. Retuning
needs more than one workload.

## Worker counts and allocation

- On an i9-14900K, 16 workers instead of 32 reduced wall time on six
  workloads (0.72–0.86): idle workers compete with serial work. The policy is
  in [elf-workload-routing.md](elf-workload-routing.md).
- A count-only estimate undersized a Rust link with 74 arguments but 58 MiB of
  archive contents; byte-aware estimation took it from 26.26 to 21.52 ms.
- A pure bump allocator reduced allocation instructions but lost reuse and
  touched more cold pages; the magazine allocator combines bump allocation
  with size-class free lists. Compare end-to-end links when changing it.

## Chrome-scale links

Mold README corpus, 96-thread EPYC, ext4; ratios are candidate/current.

| Candidate | Observation | Decision |
|---|---|---|
| Read cutoff 512 KiB or 1 MiB instead of 256 KiB below 4 GiB of input | 512 KiB geomean 0.988, recheck 0.991-1.009; 1 MiB about 1.02 | Keep 256 KiB |
| Read cutoff 64, 16 or 4 KiB on Chrome release | 1.04, 1.10, 1.20 | Keep reading medium inputs |
| Read cutoff 64 or 256 KiB instead of 16 KiB at 4 GiB of input | Chrome debug x86-64 1.005 and 1.136, arm64 reused 1.079 and 1.224 | Keep 16 KiB |
| Explicit `--threads` 40/48/64 on Chrome release | 1.057-1.069 over 12 rounds (an 8-round run suggested the opposite) | Keep the automatic policy |
| 32 name shards instead of 16 | Chrome release x86-64 0.972-0.977, Chrome debug 1.068, seven other release links 1.004-1.025; nothing on the i9 | Keep 16 |
| Skip `lazy.retain` when no table is deferred | No change | Keep |
| A process-wide mutex around each input `mmap` | expand 418-438 ms against 250-288 ms | Keep the kernel's `mmap_lock` |

The name-shard loop is memory-latency bound, not short of threads: a Chrome
debug shard takes 76 ms with 4 threads and 105-117 with 16 or more.

`--stats`, `--time-trace` and route recording once made every arena
allocation update one shared atomic, overstating allocation-heavy phases
(relocation parsing about 5x on Chrome). Phase timings from that era are not
comparable.

Chrome debug's resolve phase allocates 2.9 GB. When the page cache holds most
memory, `/proc/buddyinfo` shows few free huge-page blocks, so
`bald-memory-advice` caps huge-page advice and resolve spends much of its
time in the kernel's LRU lock. Large-link timings on such hosts vary with
free high-order memory.

Deferring allocated COMDAT members' CREL tables to first use (a third of
Chrome debug's allocated relocations belong to discarded copies) saved 840 MB
and 35 ms in extract, but relocation scanning and the writer then decoded the
winners and layout rose by 110 ms. A separate parallel decode beside
resolution was worse. Decoding at parse reads the table while the object's
bytes are hot; later decoding re-reads cold tables and faults fresh arena
pages. Keep eager decoding.

## Output page dirtying on Linux 6.8 ext4

ext4 on Linux 6.8 dirties output pages one 4 KiB page at a time under one
per-file lock, peaking around 4.3 GB/s from 4 threads up. A reused output's
cost depends on whether its pages are still dirty from the previous link:
ClickHouse debug (6 GB) took 1.22 s a second after a previous link but 1.73 s
after `sync`. Back-to-back benchmark rounds see the dirty case; a relink after
the kernel's 30 s writeback sees the clean one.

- Building `.gdb_index`'s symbol table beside the write cut the post-write
  phase on Chrome debug arm64 from 400 to 270 ms but saved nothing end to
  end: the output's background unmap re-dirtied its pages under the same lock
  and the index tail's faults queued behind it.
- `pwrite` instead of a shared mapping (4.6 GB probe, write plus unmap):

  | Output | Shared mapping | `pwrite` |
  |---|---:|---:|
  | fresh | 2.39-2.45 s | 3.02-3.20 s |
  | reused, pages dirty | 1.10-1.13 s | 1.04-1.09 s |
  | reused, pages clean | 1.57-1.59 s | 1.32-1.41 s |

  A mapping pays the lock twice per page (dirtying, and unmapping re-marks
  it), but `pwrite` cannot start before the bytes exist, while the mapping is
  prepopulated beside the input phases. Fresh outputs lose outright, so it was
  not adopted.

## AArch64 range-extension thunks on Chrome

Thunk work beyond one address assignment is 33 ms (release arm64) and 176 ms
(debug arm64), against Mold's 56 ms on release. Only about 2.1M of 9.1M calls
need planning, but all are collected because routing re-checks every call
against the final layout.

- A sorted boundary list replacing `boundary_below`'s per-query scan (tried
  twice, per output section and per calling section) left layout unchanged:
  sorting costs what the scans did.
- A single-pass placement could remove at most the planning assignment (about
  2%); planning without symbol values would duplicate `resolve_general`'s
  IFUNC, `.eh_frame`-label and merge cases. Neither is worth the risk.

`--gc-sections` removes only 6% of `w8-gc`'s allocated sections, so building
GC edges lazily from the roots would save little.

## ICF

With both linkers at 32 CPUs, Bald's user CPU is close to Mold's; kernel time
accounts for most of the lead, so user-space wins decide CPU-bound hosts.

- ICF's `build_candidate` is memory-latency bound (dependent loads per
  relocation). Trusting the 64-bit seed instead of exact comparisons saved
  nothing on x86-64 and 25 ms on arm64, and changed outputs: the seed alone
  merges sections the exact comparison keeps apart.
- A dense per-global target table cut candidate building by 4-7 ms but cost
  2-5 ms to build, mostly for globals no candidate references; whole-ICF
  times overlapped the baseline.

## Scheduler time in profiles

In 40-worker pools, profiles put 16-20% of large release links in Rayon and
crossbeam. That is the wide pools' deliberate 256-round idle search (see
`third-party/rayon-core/BALD-PATCH.md`), not lost work. Holding one epoch pin
across a steal sweep, or `skip_empty_stealers` for ELF pools, did not change
wall time. Read this share as idle spinning before trying to remove it.

## Large-C++ candidates against Mold

| Candidate | Observation |
|---|---|
| Relocation prefetch; XXH3 merge hashing | All twelve comparisons inconclusive |
| Prefetch plus XXH3 together | Godot reused improves, Blender debug reused regresses |
| Select that bundle for a 2–8 GiB input census | Godot reuse regresses |
| Archive-scan sharing, 48-worker placement, stored-string prefetch (all combinations) | None passes the no-regression rule; archive sharing's ~0.9% aggregate gain hides a Blender release reuse/fork regression |

Selective distinct-count sizing of merge tables was kept: 492 MiB (3.30%) less
peak RSS on Blender debug with no clear latency change.

## Instruction counts versus wall time

Measure single-thread `instructions:u` pinned to one P-core (`taskset`,
`cpu_core` counter only: summing hybrid counters unpinned mis-scales by up to
20%), then confirm with paired wall time. Instruction cuts mostly did not
become time:

| Change (not shipped) | Instructions | Wall time |
|---|---|---|
| Plain-relocation fast loop in `apply_section`, inline section/relocation fast paths, `.eh_frame` cursor | Godot -2.7%, Clang -4.9%, Chrome debug arm64 -6.7% | Neutral to +1-3% |
| Merge scan: sampled sketch, inlined second hash, pointer scatter, sized radix | Godot -7.7% | Neutral |
| Inline short `memcmp`; dynamic-relocation and CREL tweaks | <0.1% or worse | Not run |
| Relocation-apply prefetching; page-indexed aarch64 veneer-route table | Halved apply-section stall samples | Neutral to +1% |
| ICF candidate, refinement and partition prefetches | Stalls -20-75% | Flat or higher cycles: that work already overlaps its misses |

Godot debug and Clang release are memory-latency bound and did not move for
anything; Clang release's A/A spread alone was 0.90-1.20.

Skipping the merge scan's second hash for pipelined links (archives of 1 GiB
or more) was neutral where the hash is unused and cost 15-26% on Godot debug,
ClickHouse debug and Firefox debug, which use it. A better predictor (merge
bytes per member byte) exists, but its best case is neutral, so the 1 GiB rule
stays.

Ranking functions by `cycle_activity.stalls_l2_miss` rather than cycles finds
loops waiting on scattered loads; prefetching those paid. Per-symbol stall
samples need `-c 1000003` or more on 16 threads (`perf_event_max_sample_rate`
is 5000); smaller periods throttle and track wall time instead.

## Component experiments

- C³: a stable-to-unstable sort (node IDs make stability unnecessary)
  regressed mixed graphs about 5%.
- APS2 length scanning: earlier bulk scans regressed 64-bit relocations or
  extreme-width values before the word-at-a-time SLEB counter.
- Build-ID digest: 256-bit VAES is faster in isolation, but full-link screens
  stayed inconclusive. A repeated-discarded-symbol COMDAT cache was rejected.
- PDB source names: several table-buffer and record-padding experiments were
  rejected.
- Empty zlib streams: the component matrix showed code-layout-sensitive
  shifts in unchanged controls; use fixed-alignment builds to isolate them.
- Four-worker whole-link campaigns on the Ryzen 7950X3D failed their A/A
  parity checks and remain unqualified.

## LLD-order archive extraction

Chrome links run as `ld.lld`, whose order Bald replays on one thread
(`lld_order::settle`). What remains of that drain is `append_references`
(2.78M symbols, about 11 ns each, almost all doing work). Not kept:

| Candidate | Observation |
|---|---|
| Prefetch the state of the symbol eight ahead | No change; the 3 MB of states stay in L2 |
| Prefetch the provider record eight ahead | No change |
| Skip the unused-definition check for unresolved definitions | No change |

A per-member list of resolved definitions and references would shorten the
walk but costs 8 bytes a symbol for every lazy member, extracted or not.

Serial stretches left in that link:

| Where | Time | Why it is left |
|---|---:|---|
| Digest and discard of the output's last chunks (`write_parallel`) | 45-50 ms | Bound by the page-cache lock; executable chunks cannot be hashed before code fill ends |
| `gc_pre::precompute_pipelined` assembling per-file pieces | 10-15 ms | The other side of its join finishes first; a parallel version must scatter FDE vectors by file |
| Building the drain's read list | 5 ms | Order-dependent |

Profiles taken while other jobs load the machine mislead: page-fault waits on
evicted linker text (`folio_wait_bit_common` under `filemap_fault`) and
direct reclaim (`ext4_es_scan`) look like serial stretches and are not.

## Huge-page advice when free huge memory runs out

Advice budgets from one `/proc/buddyinfo` snapshot at startup outlived the
free blocks when a test suite ran beside the link: Chrome release's write
phase took 844 ms instead of 127 ms, with 5.3 CPU-seconds in
`__alloc_pages_direct_compact`. `bald_memory_advice::pressure` therefore
resamples (at most every 8 ms) and below 128 MiB grants no more advice and
marks the rest of the allocator's reservation `MADV_NOHUGEPAGE`. With no free
blocks at all, Chrome release takes about 1.05 s instead of 0.75 s (its 2 GiB
of input copies fault 600,000 small pages); smaller read cutoffs did not help
(64, 16, 4 KiB: 1.33, 1.05, 1.14).

## Fully cold inputs

`bench-cold-inputs.py` evicts file data, but dentries and inodes stay cached.
A loop-mounted ext4 copy (`losetup --direct-io=on`, remounted before every
link) makes all three cold: Chrome release then takes 1.26-1.91 s against
Mold's 3.96-4.27 s, and reading every file with 48 `cat` processes takes
0.54 s, so the input phases are near what the device allows. Without direct
I/O the loop device itself serializes reads, which says nothing about a disk.
