# Retained performance experiments

Rejected or bounded experiments, kept so they are not retried blindly. The
numbers are historical, not current scorecards; current measurement rules are
in [BENCHMARKS.md](../BENCHMARKS.md). Original comments and workload context
are recoverable with `git show 25de46c9:<source-path>`.

## Relocation and output copying

Experiments in `bald-output-apply` and `bald-output-bytes` found:

| Candidate | Observation | Decision |
|---|---|---|
| Software-prefetch relocation entries 16 ahead | W6 write ratio 0.970, control 0.960; W10 1.034, control 1.032 | Keep the sequential walk |
| Store section bytes in each output job | Jobs grew from 32 to 48 bytes; 63,011 fewer last-level reads but 63,790 more writes | Keep compact jobs |
| Cache the last symbol resolution | Ripgrep instructions +0.53%; W10 instructions +0.16% and cycles +2.0%, despite frequent repeated symbols | Keep dense per-file array lookups |
| Hoist PC32/PLT32 dispatch | Essentially unchanged instruction and branch-miss counts | Keep the match |
| Non-temporal output stores | Only 7.7% of output bytes belonged to copies of at least 8 KiB; only 0.5% were also relocation-free | Keep ordinary stores |
| Hash build-ID chunks alongside copy jobs | None of 30 one-MiB chunks in the mold self-link were written solely by copy jobs | Hash after all writers finish |

Symbol bounds checks and the early NONE-relocation skip are semantic
requirements, not tuning candidates. Non-allocated relocation targets are
not index-validated by the parser; NONE relocations must not resolve symbols.

## Merge-fragment lookup windows

`FRAG_BUCKET_SHIFT` trades lookup scan length against bucket construction.
A one-worker sweep of matched plain builds measured total link instructions:

| Shift | W5 | W6 | W8 | W10 |
|---:|---:|---:|---:|---:|
| 4 | 47,724,859 | 377,321,713 | 446,377,776 | 571,213,960 |
| 5 | 46,769,048 | 377,208,146 | 446,254,161 | 562,001,359 |
| 6 | 46,292,092 | 377,269,763 | 446,326,200 | 559,688,300 |
| 7 | 46,159,427 | 377,523,239 | 446,572,134 | 562,809,615 |
| 8 | 46,324,130 | 378,071,582 | 447,145,371 | 571,913,751 |

Six favored the most merge-heavy workload. The other workloads were flatter;
retuning this constant requires more than one workload.

## Worker counts and allocation

On an i9-14900K, 16 workers instead of 32 reduced wall time on six workloads
(ratios 0.72–0.86). Idle workers compete with serial work for CPU, so the
automatic policy accounts for workload size and SMT topology. The current
policy is in [elf-workload-routing.md](elf-workload-routing.md).

A count-only estimate undersized a Rust link with 74 input arguments but
58 MiB of extracted archive contents. Byte-aware estimation improved the
measured minimum from 26.26 to 21.52 ms. Estimation stops once the policy can
decide or its filesystem-probe budget is exhausted.

A pure bump allocator reduced allocation instructions but lost memory reuse
and touched more cold pages. The magazine allocator combines bump allocation
with size-class free lists; compare end-to-end links when changing it.

## Chrome-scale links

Mold README corpus, 96-thread EPYC, ext4, default fork mode, paired rounds;
ratios are candidate/current.

| Candidate | Observation | Decision |
|---|---|---|
| Read cutoff 512 KiB or 1 MiB instead of 256 KiB below 4 GiB of input | 11 release links: 512 KiB geomean 0.988, 1 MiB about 1.02; 16-round recheck of the best 512 KiB rows 0.991-1.009 | Keep 256 KiB |
| Read cutoff 64, 16 or 4 KiB on Chrome release | 1.04, 1.10, 1.20 | Keep reading medium inputs |
| Explicit `--threads` 40/48/64 on Chrome release | 1.057-1.069 against the automatic policy over 12 rounds (an 8-round run had suggested the opposite) | Keep the automatic policy |
| 32 name shards (`NAME_SHARDS`, `SHARD_SHIFT` 27) instead of 16 | Chrome release x86-64 0.972-0.977 (resolve 102 to 87 ms), arm64 1.003; Chrome debug 1.068 (resolve about 470 to 650 ms); seven other release links 1.004-1.025 | Keep 16 |

With `--stats` and Mold's `--perf` on Chrome release with a reused output,
Bald's work up to GC is 301 ms against Mold's 311 ms for reading through GC
(excluding ICF), and Bald is ahead there on Blender and Clang release too.
The remaining input-phase gap is Godot debug (169 against 148 ms), almost all
debug-string deduplication. Bald writes the output in 90 ms against Mold's
139 ms. ICF is about 115 ms, of which the dependency graph build is 15 ms and
the refinement rounds 12 ms.

Phase timings from before `2ea39386` overstate allocation-heavy input phases
(relocation parsing about 5x on Chrome): `--stats`, `--time-trace` and route
recording made every arena allocation update one shared atomic.

Chrome debug's resolve phase allocates 2.9 GB. With the page cache holding
most of this host's memory, `/proc/buddyinfo` showed only about 4 GiB free in
huge-page-sized blocks, so `bald-memory-advice` caps huge-page advice and most
of those allocations fault 4 KiB pages; resolve then spends much of its time
in the kernel's LRU lock (`folio_lruvec_lock_irqsave`). Timings of large links
on this host therefore vary with free high-order memory.

Deferring allocated COMDAT members' CREL tables to first use (the lazy path
non-allocated tables use) was tried: a third of Chrome debug's allocated
relocations belong to discarded copies (21.6M records; a quarter on Chrome
release, 36% on Clang debug). Expand and extract allocated 840 MB less and
extract fell from about 320 to 285 ms, but relocation scanning and the writer
then decoded the winners and layout rose from about 230 to 340 ms. A
separate parallel decode pass for the winners, run beside resolution after
COMDAT dedup, was worse still: resolve rose by about 130 ms while extract and
layout each fell by about 15. Decoding at parse reads the table while the
object's bytes are hot; decoding later re-reads cold tables and faults fresh
arena pages. Keep eager decoding.

Other Chrome debug input-phase experiments, measured the same way:

| Candidate | Observation | Decision |
|---|---|---|
| Skip `lazy.retain` when no table is deferred yet | extract 312-332 ms against 314-318 ms | Keep; the hot line is store misses on the per-section slot |
| Read cutoff 64 or 256 KiB instead of 16 KiB at 4 GiB of input, after removing `MADV_RANDOM` | Chrome debug x86-64 1.005 and 1.136, arm64 reused 1.079 and 1.224 | Keep 16 KiB |
| A process-wide mutex around each input `mmap` | expand 418-438 ms against 250-288 ms | Keep the kernel's own `mmap_lock` serialization |

## Output page dirtying on Linux 6.8 ext4

Devbox's ext4 (Linux 6.8) dirties output pages one 4 KiB page at a time under
one per-file lock. A probe that dirtied a clean, cached 6 GB file through a
shared mapping peaked at about 4.3 GB/s from 4 threads up, with
`MADV_POPULATE_WRITE` or plain stores alike. A reused output's cost then
depends on whether its pages are still dirty from the previous link:
ClickHouse debug (6 GB) took 1.22 s after a Bald link a second earlier,
but 1.73 s after `sync` (write 0.7 against 1.3 s). Mold took 1.8 and 2.25 s.
Back-to-back benchmark rounds see the dirty case, while a relink after the
kernel's 30 s writeback sees the clean one. In the clean case both
prepopulation (0-450 ms) and the writers (500-1500 ms) keep the lock busy, so
Bald is within about 0.3 s of the 1.4 s floor. (On the i9 the slow ClickHouse
links after Mold were a clock drop; see `--settle`.)

Building `.gdb_index`'s symbol table beside the write instead of after it
(provisional unit numbers, relabelled once the output's units are parsed;
byte-identical) cut the post-write phase on Chrome debug arm64 from about
400 to 270 ms, but saved nothing end to end. Paired against a plain build of
the same source, libmergedlo debug fresh was 1.11-1.15 and every other case
inconclusive; Chrome debug arm64 reused leaned 0.96. Beside a short reused
write, the table outlasted the write. After a long one, the output's
background unmap still re-dirtied its 4.8 GB under the same lock
(`zap_pte_range` -> `block_dirty_folio`), and the index tail's page faults
queued behind it; the 220 ms build used to hide that. The patch is kept on the
local branch `experiment/gdb-index-early-symbols`.

Writing the output with `pwrite` instead of a shared mapping was probed
outside Bald on a 4.6 GB file (`MADV_HUGEPAGE` anonymous buffer or 2 MiB
per-thread buffers, 16-32 threads; times are write plus unmap):

| Output | Shared mapping | `pwrite` |
|---|---:|---:|
| fresh | 2.39-2.45 s | 3.02-3.20 s |
| reused, pages dirty | 1.10-1.13 s | 1.04-1.09 s |
| reused, pages clean | 1.57-1.59 s | 1.32-1.41 s |

A mapping pays the lock twice per page: once to dirty it, and again when
unmapping re-marks it dirty (about 360 ms for 4.6 GB, the same from 1 to 16
threads and with the folio already dirty). `pwrite` pays once but cannot start
before the bytes exist, while Bald's mapping is prepopulated beside the input
phases. For clean ClickHouse debug that is about 0.45 + 0.3 + 1.33 s against
today's 1.73 s, and fresh outputs lose outright, so it was not built into
the writer. Mold also unmaps before notifying its parent.

## AArch64 range-extension thunks on Chrome

Chrome arm64 release spends about 84 ms on thunks beyond one ordinary
address assignment: a planning assignment without symbol tables (20 ms),
`veneer::plan` (35 ms: collecting 9.1M branch calls 8 ms, binning 7 ms, four
groups 12 ms), the island rebuild (30 ms), routing (12 ms) and finalization
(9 ms). Mold 2.42.1 spends about 56 ms on the same link (section sizing with
thunks 29 ms, redundant-thunk removal 22 ms, address gathering 5 ms). Only
about 2.1M of the 9.1M calls are far enough to need planning; the rest are
still collected because routing re-checks every call against the final
layout.

A sorted boundary list built once per output section, replacing
`boundary_below`'s per-query scan of every placement, left layout unchanged
(363-372 ms against 350-386 ms) and was not kept.

Remeasured on 2026-10-08 (devbox, plain build of `705a1bff`), the steps are:

| Step | Chrome release arm64 | Chrome debug arm64 |
|---|---:|---:|
| Planning assignment | 12 ms | 48 ms |
| `veneer::plan` | 9 ms | 74 ms |
| Island rebuild (the real layout) | 21 ms | 73 ms |
| Routing | 5 ms | 18 ms |
| Finalization | 7 ms | 36 ms |

That is 33 and 176 ms beyond one assignment, against Mold's 56 ms on
release. In the planning assignment, symbol values take about three
quarters (`resolve_general` and the per-file local pass). On debug,
`boundary_below` is 22% of `plan`. Finalization is mostly building the
sharded site-to-veneer map (`VeneerRoutes::from_parts`). Routing is
mostly `far_parts`.

The sorted boundary list was retried for the debug link (one sorted list per
calling section, binary-searched): outputs identical, layout 373-378 ms
against 347-424 ms, release 292-303 against 279-290. Sorting every `.text`
boundary costs what the repeated scans did, so it was dropped again. A
single-pass placement can remove at most the planning assignment, about 2%
of either link. Planning without symbol values would need the call
targets' values computed separately, duplicating `resolve_general`'s IFUNC,
`.eh_frame`-label and merge cases. Neither is worth its risk at that size.

The 4-thread `w8-gc` scorecard row (closest rival Reld at 1.149x) is
CPU-bound in resolve and layout; Bald's lead there comes from writing
(21 against Wild's 43 ms). `--gc-sections` removes only 6% of that link's
allocated sections, so building GC edges lazily from the roots would save
little.

## Where Bald's lead comes from, and ICF

With both linkers limited to 32 CPUs (devbox, `--no-fork`), Bald's user CPU is
close to Mold's: Chrome release x86-64 9.4-10.1 against 11.2-11.4 s, ClickHouse
release 5.7-5.9 against 5.9-6.2 s, Chrome debug arm64 29.5-30.0 against
33.4-34.0 s. Kernel time accounts for most of the lead: 2.8-5.5 against 6.2-10.9 s, 2.8
against 8.8-9.2 s, 11.6-12.1 against 37.5-38.3 s. Chrome release x86-64 was only
0.64-0.78 against 0.67-0.82 s at that width. User-space wins therefore decide
CPU-bound hosts like the i9.

The user-cycle profile of Chrome release x86-64 is flat. The largest item is
ICF (`build_candidate` 8%, with `merge_fragment`, `streams_equal` and
`fde_index` about 12%). In wall time ICF takes 100-110 ms of the x86-64
link (candidates 9 ms, indexes 6 ms, building 26-30 ms, refinement
60-64 ms) and 135-150 ms on arm64. Mold's `icf` is 140 ms real, 4.1 CPU-s.
`build_candidate` is bound by memory latency, with dependent loads per relocation
(file globals, definition, defining symbol's `st_shndx`, candidate ID).
About a quarter of refinement samples are rayon stealing and waiting. Its
real work is the initial partition's exact comparisons.

Skipping those comparisons (trusting the 64-bit seed, a diagnostic only)
saved nothing on x86-64 and about 25 ms on arm64, and changed both outputs:
the seed alone merges sections that the exact comparison keeps apart.
Matching Mold's trusted digest would need one covering everything the
comparison checks.

Resolving each global's target once into a dense table (definition section,
value, candidate ID and merge flag) shortened candidate building by 6-7 ms
on Chrome release x86-64 and 4-6 ms on arm64, with identical outputs. Building
the table for every global cost 2-5 ms, most of it for globals no candidate
references. Whole-ICF times then overlapped the baseline (x86-64 128-134
against 127-135 ms), so it was not shipped (local branch
`experiment/icf-global-targets` in the `bald-gdb` worktree, commit `94c1cc8c`).

## Resolution's name shards

Resolution's shard phase (`resolve_mid`) runs one serial walk per name shard,
so it is 16 wide while the pool has 40 workers. On devbox, Chrome release
x86-64's shards take 22-33 ms (phase 33-38 ms), and Chrome debug x86-64's take
116-124 ms. With 32 shards, Chrome release's phase fell to 25-26 ms (resolve
77-88 against 94-96 ms), but Chrome debug's rose to 146-179 ms. The shard loop
is memory-latency bound, not short of threads: a Chrome debug shard takes 76 ms
with 4 threads, 95 with 8 and 105-117 with 16 or more. Its samples are almost
all user code (symbol, name, map and per-file table reads), with no faults.
More shards only pay on huge release links, where the earlier screen also
found other release links 0.4-2.5% slower.

On the quiet i9 (load below 1), 32 shards gave no gain anywhere. Paired
ratios against 16 shards over fresh/reuse and fork/no-fork were: Chrome
release x86-64 0.998-1.013, ClickHouse release 1.004-1.020, Clang release
0.974-1.053 (wide intervals) and Chrome debug x86-64 0.979-1.024. Godot
debug was 0.994-1.030. Chrome debug reuse (2.1-2.4%) and Godot debug reuse
with fork (3.0%) were slower with intervals above 1. The same run's A/A
controls reached 0.993-1.030 (Chrome release) and 0.974-1.053 (Godot debug),
though, so treat those slowdowns as unconfirmed. The shard count stays at
16 on both hosts.

Gated on single-thread `instructions:u` (repeatable to 0.01%), the ICF table
removes 1.01% of Chrome release x86-64's instructions; the other gate links
do not use ICF. Single-thread cycles did not move (23.27 against 23.30 G, on a
loaded host): building the table adds about the misses it saves.

## Scheduler time in profiles

In 40-worker pools, user-cycle profiles put 16-20% of large release links in
Rayon and crossbeam: ClickHouse release 20.2% (12.9% `crossbeam_epoch` pinning),
Chrome release x86-64 16.5% (11.1%). Debug links are 3-6%. That is the wide
pools' deliberate 256-round idle search (see `third-party/rayon-core/BALD-PATCH.md`),
with every steal pinning the epoch. It is not lost link work. Holding one pin
across a steal sweep, or using `skip_empty_stealers` for ELF pools, did not
change wall time. In 20 interleaved rounds on a loaded host all intervals
included 1, and CPU time changed 0.97-1.03. Read this share as idle spinning
before trying to remove it.

## Large-C++ candidates against Mold

Each was screened on the large-C++ matrix with matched fork modes and
rejected; runtime source and PGO stayed unchanged.

| Candidate | Observation |
|---|---|
| Relocation prefetch; XXH3 merge hashing | All twelve plain-build comparisons inconclusive |
| Prefetch plus XXH3 together | 64 pairs per case: Godot reused output improves, Blender debug reused output regresses |
| Select that bundle for a 2–8 GiB input census | Both dispatch implementations regress Godot reuse |
| Archive-scan sharing, 48-worker placement and stored-string prefetch, all eight combinations | No bundle passes the no-regression rule. Wider workers regress Blender debug fresh/no-fork; archive sharing's ~0.9% aggregate gain hides a Blender release reuse/fork regression |

Selective distinct-count sizing of merge tables was kept: it saves 492 MiB
(3.30%) peak RSS on Blender debug with no clear latency change.

## Profile-tail campaign on the i9 (2026-10-08)

Every item of devbox's profile list was tried on the quiet i9, judged first by
single-thread `instructions:u` pinned to one P-core (`taskset`, `cpu_core`
counter only: summing the hybrid counters unpinned mis-scales by up to 20%)
with byte-identical output, then by paired wall time (`bench-large-cpp.py`,
fresh/reuse x fork/no-fork). Instruction cuts mostly did not become time:

| Change | Instructions | Wall time |
|---|---|---|
| ICF: lazily filled target cache for referenced globals, `memchr` fragment ends, one header walk, no `strlen` of relocation-section names; GC `.eh_frame` cursor and start/stop length mask | Chrome release -6.6% | Chrome release x86-64 -1.3 to -2.6%; neutral elsewhere |
| Prefetching in global resolution, `.dynstr` and `.gdb_index` grouping; folded-global records dropped in place; lazy empty-section placement walk | ~0 | libmergedlo debug -6 to -8%, Chrome debug arm64 reuse -4 to -5%, Chrome release -2%, ClickHouse release -1.5 to -2.5% |
| Both (shipped) | | Chrome release x86-64 and arm64 -3.2 to -4.6% in all cells, ClickHouse release about -2.5% |
| Plain-relocation fast loop in `apply_section`, inline `section_bytes`/`relas_for` fast paths, `.eh_frame` relocation cursor (not shipped) | Godot -2.7%, Clang -4.9%, Chrome debug arm64 -6.7% (with ICF) | Neutral to +1-3% (Godot reuse, ClickHouse) |
| Merge scan: sampled sketch, inlined second hash, pointer scatter, sized radix (not shipped) | Godot -7.7% | Neutral everywhere |
| Inline short `memcmp`; dynamic-relocation and CREL tweaks (not shipped) | <0.1% or worse | not run |

Godot debug and Clang release did not move for anything: those links are
bound by memory latency, and the A/A spread on Clang release alone was
0.90-1.20. Unshipped branches stay local on the i9 (`camp/reloc`,
`camp/parse`, `camp/merge`). The merge scan computes its second hash on
ClickHouse, Chrome and Chrome debug arm64 links that never read it; skipping it
saved a further 0.9% of ClickHouse's instructions, but needs a per-section flag
in the relink cache.

That lead does not pay. Pipelined scans record the second hash when archives
total 1 GiB or more, which also catches Chrome release and debug and ClickHouse
release (1.4-3.6M fragments, below the 8M giant-dedup threshold). With it
switched off for every pipelined link, those links were unchanged: ClickHouse
release 0.994-1.014, Chrome release x86-64 0.994-1.010, Chrome debug x86-64
0.977-1.026, all intervals including 1. The links that use it lost heavily:
Godot debug 15-24%, ClickHouse debug 19-26%, Firefox debug 5-9% slower. A
better predictor exists (merge bytes per member byte: 2-6% where the hash is
wasted, 33-69% where it is used), but its best case is the neutral result
above, so the 1 GiB rule stays.

## Stall-ranked prefetching (2026-10-08)

Ranking functions by `cycle_activity.stalls_l2_miss` samples (P-cores, nine
large links) instead of cycles pointed at loops that wait on scattered
loads. Prefetching their upcoming loads, and reading a few cold headers once
instead of per merge shard, shipped as 22 commits: resolution shards, COMDAT
dedup, lazy-table build (plus a Bloom-bit test before the atomic write),
member and section-name scans, object parsing, section classification, the
copy-job preflight, symbol output, address assignment, GC marking and
preparation. Paired wall time against main: ClickHouse release -3.5 to -4.9%
in all cells (A/A 0.972-1.003), Chrome release x86-64 and arm64 -1.2 to -2.3%
in all eight cells, Godot debug, Firefox debug and Chrome debug arm64 neutral.

Not shipped: relocation-apply prefetching and an aarch64 page-indexed
veneer-route table (`pf/output` on the i9) halved Chrome debug arm64's
apply-section stall samples but were neutral to +1% wall time everywhere.
ICF candidate, refinement and partition prefetches cut stalls 20-75% with
flat or higher cycles: that work already overlaps its misses. Per-symbol
stall samples need `-c 1000003` or more on 16 threads here
(`perf_event_max_sample_rate` is 5000); smaller periods throttle and track
wall time instead.

## Component audit: C³ survivor collection (2026-10-25)

Starting at `1b7e1e96b`, C³ now retains surviving leaders in its existing
participating-node order vector. This removes a second vector allocation and
replaces a scan over every input node with a scan over graph participants.
The final density/node-ID comparator still defines the same complete order.

Twelve balanced A/B rounds, Rust 1.99 release profile, five-CPU Linux container:
sparse graphs took 0.836 times baseline (95% paired interval 0.823–0.849).
Mixed and chain cases were neutral (0.997 and 0.994); isolated zero-weight
edges measured 1.026 (0.998–1.056). All fingerprints matched. These are component timings,
not end-to-end linker claims. The existing randomized C³ reference tests,
including saturating weights, rounded density ties and zero-size nodes, passed.

A separate stable-to-unstable sort experiment was rejected: although node IDs
make stability unnecessary for correctness, mixed graphs regressed about 5%.

## Component audit: APS2 length scanning (2026-10-25)

`bald-android-relocs::encoded_len` only needs integer boundaries, not decoded
values. It now counts complete SLEB integers in eight-byte words and carries
unfinished suffixes across word boundaries. Integers wholly within a word
cannot overflow i64. Cross-word integers retain the ten-byte limit and signed
tenth-byte check; long integers beginning at a word boundary use a direct
bounded check. The final partial word resumes the original bounded reader.
No extra allocation, unsafe code, architecture requirement, or dependency is
introduced. The header checks and error messages are preserved.

Sixteen balanced A/B rounds on CPU 0, Rust 1.99 release profile, against the
original scan at `1b7e1e96b`:

| Input | After/before time | 95% paired interval |
|---|---:|---:|
| short | 0.134 | 0.132–0.135 |
| rel32 | 0.199 | 0.196–0.202 |
| rel64 | 0.302 | 0.298–0.307 |
| wide | 0.640 | 0.629–0.650 |
| mixed | 0.503 | 0.493–0.513 |
| single | 0.863 | 0.853–0.874 |
| empty | 1.115 | 1.095–1.135 |

The empty-table cost rises about one nanosecond (6 to 7 ns); all nonempty
fixtures improve. Fixtures are built outside timers, and the driver verifies
identical output lengths and input fingerprints. Tiny cases run a million
iterations per sample. Reproduce by freezing the `scan`
executables from `cargo bench -p bald-android-relocs --bench scan --no-run`,
then running `scripts/bench-components.py --suite android-scan --before DIR
--after DIR --rounds 16 --cpu 0 --output FILE`.

Tests compare results and diagnostics against an independent i128 decoder:
mixed widths, every truncation, reservation padding, all word alignments,
redundant encodings and all possible terminal bytes in 9–12-byte encodings.
Both affected crates pass release-semantics tests and all-target clippy;
formatting and the crate-size, wildcard-import and path-attribute guards pass.
Earlier bulk scans were rejected or revised after showing regressions for
64-bit relocations or extreme-width values. No end-to-end claim is made.

## Component audit: direct DWARF name-index emission (2026-10-25)

`bald-output-debug-names` now uses its entry-size preflight to reserve one
complete output buffer and writes entries there directly. This removes the
entry-pool allocation/copy and output growth copies. Name-list offsets reserve
their known length, and the total name-order key permits an in-place sort.
On a 16,384-name rich index, measured peak heap falls 10.8% and whole-process
instructions fall 2.2%. Twelve balanced timing rounds show modest gains or
neutral results on larger cases and 15–27% gains on tiny/empty cases; one
system-allocator fixture regresses about 1%, with neutral bump-allocator time.
Exact output comparisons pass.

## Component audit: cardinality exponent construction (2026-10-25)

`bald-cardinality` now constructs each of its 512 exact inverse powers of two
from IEEE-754 exponent bits instead of calling `powi`. The full u8 register
range stays normal and exactly representable; estimates, summation order and
rounding are unchanged. Sixteen balanced component rounds show 3.5–4.5x faster
capacity queries across seven cases (about 1.5 microseconds to 0.41 microseconds
for typical sketches). No allocation or table is added. Differential tests
against the previous formula and dependent merge-sketch tests pass.

## Component audit: empty zlib streams (2026-10-25)

`bald-debug-compress` now emits miniz's exact `[3, 0]` final empty DEFLATE block
without constructing its dictionary and Huffman state. Level-zero stored
blocks retain their distinct encoding. All 256 compression levels match the
reference, with bounded retained capacity. Empty level-six stream time falls
from about 13 microseconds to 30 nanoseconds; whole-process diagnostic peak
heap falls 91% and instructions fall 98% for a 100-call benchmark. Nonempty
compression has no algorithm change. The ordinary component matrix exposed
code-layout-sensitive shifts in unchanged controls; fixed-alignment diagnostic
builds isolate that effect.

## Component audit: one-allocation PDB source-name normalization (2026-10-25)

`bald-pdb-model` replaces separators into the final String, then performs ASCII
lowercasing in place. The operations commute, preserving bytes and capacity
while removing one allocation per nonempty name. Sixteen paired component
rounds show typical-name normalization 1.6–2.7x faster; all 20 measured cases
improve. Allocation requests and requested bytes halve in the isolated
normalizer. Complete 64-source descriptor construction makes exactly 64 fewer
allocations, with identical stream bytes. Unicode/control-byte tests and
PE-PDB downstream tests pass. Several table-buffer and record-padding
experiments were rejected.

## Component audit: coalesced fragment-liveness masks (2026-10-25)

`bald-merge-fragment-live` combines initialization masks for ordered live ranges
that share an atomic word, then stores that word once. For 4096 alternating
one-bit inputs this replaces 2048 partial-word updates with 64 stores while
retaining zeroed allocation and the get/mark paths. Sixteen paired component
rounds show about 15% faster construction on that case and 3% on short-fragment
inputs; most controls are neutral. Peak diagnostic heap stays identical and
whole-process guest instructions fall about 0.93%. Exact-bit, padding and
concurrent-mark tests pass.

## Component audit: vector AES output digests (2026-10-25)

Runtime-gated 256-bit VAES hashes pairs of the existing build-ID digest lanes,
preserving their exact bytes and AES-NI/scalar fallbacks. On Ryzen 9 7950X3D,
eight paired component rounds measure 1 MiB chunks at 0.767 times old runtime
dispatch (95% interval 0.738–0.798), and 4 KiB at 0.689 (0.679–0.699).
Buffers below 1 KiB retain AES-NI. Full-link screens remain inconclusive,
including several slower point estimates; no whole-link gain is claimed.
A repeated-discarded-symbol COMDAT cache was rejected.

## Whole links: bound the packed output-name cache (2026-10-25)

The classification pre-pass now retains only the 251 output-name indices its
packed stream can address. Later names already use the overflow path, so
retaining them wasted hash-table growth and temporary memory. Sixteen
independent-copy blocks on Ryzen 9 7950X3D confirm 2.70% lower whole-link
latency on custom sections with one worker and fresh ext4 output; the adjusted
upper change bound is −2.59%. Ordinary-object and A/A controls pass the 1%
budget. Four-worker campaigns remain unqualified because their A/A parity
checks fail.

## Whole links: medium debug-string merge strategy (2026-10-25)

Medium merge populations now use the existing 128-bit hash deduplication path
without also taking on giant-link cardinality sketches and compressed lookup
maps. Thirty-two fixed independent-copy blocks on Ryzen 9 7950X3D confirm
1.56% lower Rust-debug whole-link latency at four workers with fresh ext4
output; the adjusted change interval is −2.46% to −0.86%. LLVM without GC and
both A/A equivalence controls pass the 1% budget. All 14 development scorecard
outputs remain correct and byte-identical. Rival screens favor Bald on the
affected case, but no new canonical aggregate score is claimed.

## LLD-order archive extraction on Chrome (2026-11-09)

Chrome's links run as `ld.lld`, whose archive members load in input order,
depth first. Bald replays that order on one thread (`lld_order::settle`),
and the rest of the extract phase had several serial stretches beside it.
On Chrome release x86-64 (devbox, plain builds, ten interleaved rounds) the
extract phase fell from 158 to 118 ms and the link from 763 to 712 ms
(0.927 ± 0.029); Chrome release arm64 0.965 [0.936, 0.995]. Outputs of all 21
Mold README links are byte-identical.

| Change | Before | After |
|---|---:|---:|
| Skip repeats of a pending plain reference to a name one archive provides (661,000 of 818,000 queued references) | drain 97-124 ms | 68-76 ms |
| Test a 4,096-bit address filter before the DSO binding map (2.8M lookups for 143 bound names) | 14 ms | about 2 ms |
| Join the lazy definitions LLD's version checks read (1.5M names) in parallel | parse phase 7-24 ms | 3-4 ms |
| Append file seeds to the queue in place instead of extending from a flattened copy (24 MB) | 6-10 ms | 3-6 ms |
| Fill the name table's 1.5M state and provider slots in parallel; key each shard's provider lists (41,590 names) on its own worker | 13 ms of 30 | about 2 ms |
| Fill the 40 MB of resolved-symbol slots in parallel | 4-6 ms | under 1 ms |
| Stamp the 23,821 extracted members' load order (a copy of each object record) in parallel | 10 ms | about 1 ms |
| After ICF, find the folds stricter than their kept member in parallel (two cold section headers a fold) | 10 ms | about 1 ms |

What remains of the drain is `append_references`: 2.78M symbols of the
23,821 extracted members, 30-43 ms, about 11 ns a symbol. Nearly every
symbol does work (1.45M definitions raise a state, 1.1M strong references
read one, 305,000 queue a reference). Tried on it and not kept:

| Candidate | Observation |
|---|---|
| Prefetch the state of the symbol eight ahead | 30-37 ms either way; the 3 MB of states stay in L2 |
| Prefetch the provider record eight ahead | 31-45 against 31-40 ms |
| Skip the unused-definition check for unresolved definitions | no change; Chrome release resolves every definition |

Branch misses are about 0.46 a symbol (two jump tables on the symbol kind).
A per-member list of resolved definitions and references, built in parallel
before the drain, would shorten the walk but costs 8 bytes a symbol for
every lazy member, extracted or not; it was not built.

Serial stretches that remain in that link, found by counting busy threads
in 5 ms slices of a profile (times include about 40% profiling overhead):

| Where | Time | Why it is left |
|---|---:|---|
| Digest and discard of the output's last chunks (`write_parallel`) | 45-50 ms | Bound by the page-cache lock every discarded page takes; executable chunks cannot be hashed before code fill ends |
| `gc_pre::precompute_pipelined` assembling per-file pieces | 10-15 ms | The other side of its join finishes first. Moving 43,000 pieces written by other workers costs a cache miss each; a parallel version must scatter the per-file FDE vectors by file |
| `append_references` in the ordered drain | 30-43 ms | See above; parsing overlaps it |
| Building the drain's read list (512,000 seeds, one pass) | 5 ms | Order-dependent |
| ICF's own serial steps, `got_reach::extend_far_targets`, `build_jobs` | about 5 ms each | Not examined |

Profiles taken while other jobs load the machine mislead here: the driver
thread then waits 8-27 ms at a time in `folio_wait_bit_common` under
`filemap_fault` (the linker's own text and mapped inputs, evicted and read
back), and allocating threads spin in direct reclaim (`ext4_es_scan`). Both
look like serial stretches of the link and are not.

## Huge-page advice when free huge memory runs out (2026-11-09)

Advice budgets come from one `/proc/buddyinfo` snapshot at startup. With
about 4 GiB in free huge-page blocks and a test suite running beside the
link, Chrome release's budget (half of what was free) outlived the blocks:
the write phase took 844 ms instead of 127 ms, and a profile showed 5.3
CPU-seconds in `__alloc_pages_direct_compact` under
`do_huge_pmd_anonymous_page`, for about 120 MB that the write phase
allocates. The link took 1.58 s against 0.74 s, and lost to Mold in
`bench-cold-inputs.py` (Mold/Bald 0.646).

`bald_memory_advice::pressure` now samples the free blocks again where a
priced link claims huge-page-backed memory (arena blocks, large buffers,
allocator chunks), at most every 8 ms, and below 128 MiB grants no more
advice and marks the uncarved part of the allocator's reservation
`MADV_NOHUGEPAGE`. With blocks to spare the links are unchanged (write 114
against 116 ms). With none at startup they are unchanged too: the budget was
already small, and the mark is then a quarter of what the link started with.

In that last state Chrome release takes about 1.05 s instead of 0.75 s: its
2 GiB of input copies fault 600,000 small pages. Mapping more inputs instead
of reading them does not help there either: read cutoffs of 64, 16 and 4 KiB
measured 1.33 (noisy), 1.05 and 1.14 against 256 KiB.

## Fully cold inputs (2026-11-09)

`bench-cold-inputs.py` evicts file data, but dentries and inodes stay
cached. A copy of Chrome release's inputs on a loop-mounted ext4 image
(`losetup --direct-io=on`, remounted before every link) makes all three
cold without touching the host's caches. There the link takes 1.26-1.91 s
against Mold's 3.96-4.27 s: startup 88-206 ms (the input-size sweep) and
expand 428-843 ms. Reading every file with 48 `cat` processes takes 0.54 s,
so the input phases are near what the device allows. Without direct I/O the
loop device itself serializes reads (3.9 s for the same `cat`), which says
nothing about a disk.
