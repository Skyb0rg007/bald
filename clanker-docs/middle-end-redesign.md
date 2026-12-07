# Middle-end redesign: what Wild does with less work

Status: plan, reopened 2026-12-05. The first draft (2026-11-09, Chrome and
ClickHouse) was never committed. Its two prototypes were slower and the work
stopped. Zed's debug link adds evidence, and the stages below are smaller.

## Evidence

Zed debug link on a 16-core/32-thread Ryzen 9 7950X3D, Bald `53b0fd642e`:
Bald ~956 ms, Wild 0.11 ~890 ms, Mold ~1830 ms. Wild is faster at equal
thread counts too (16 threads: 917 against 1012 ms before the GOTPCREL change;
8 threads: 1056 against 1132), so the lead is not just SMT.

Wild skips no work: every `.debug_*` section has the same size as Bald's, and
`.text` differs by 26 KB. Where its output differed, Wild did less: Bald kept
1.44M GOT slots and relative relocations for rustc's plain `GOTPCREL` calls.
`97f8a89e02` relaxes those as GNU ld and Wild do (Zed -7.3%).

At 8 threads (no SMT effects), stage times in ms:

| Work | Wild | Bald |
|---|---:|---:|
| Open inputs, read symbols | ~111 | ~136 (startup + expand) |
| Archive selection, symbol and section resolution | ~168 | ~349 (extract + resolve) |
| GC and layout | ~265 | ~316 |
| Write | ~497 | ~411 |

Bald CPU in extraction and resolution on Zed is ~5.2 s against at most ~1.3 s
for Wild:

- 0.93 s: the resolution shard tables (`bald-resolve-shards`), which intern
  every loaded global again.
- 0.77 s: the archive name table (`bald-resolve-lazy-table`), built over the
  same names first.
- 0.65 s relocation decoding, 0.49 s GC precomputation, 0.43 s section
  classification. All of these run for every loaded member before GC.

Wild hashes each defined name once into one table. Undefined symbols look
names up there. Wild reads raw relocations only when its GC walk reaches a
section, and sets GOT, PLT and dynamic-relocation demand in that walk.

## Constraints

- Output stays deterministic at every thread count. Behaviour stays LLD's or
  GNU ld's for the driver (see output-order-policy.md).
- Each stage ships on its own. It needs byte-identical README outputs,
  unless the stage changes layout on purpose, plus the full suite and paired
  timings on Zed and at least Chrome release, Chrome debug and ClickHouse.
- A stage that measures as noise is dropped, not stacked.

## Stages

### A. Resolve archive members through the archive table

Every loaded member's symbols already carry an `EntryRef` into the archive
name table (`ResolvedMembers`, computed in parallel). Resolution can map each
archive-table ordinal to its global ID in a dense array instead of hashing and
probing the name into a shard table again. Names the table lacks (eager
objects' own names, undefined-only names) keep the shard path.

Go/no-go first: measure what share of `resolve_mid_exclusions` is the probe,
as opposed to writing `Global` records and applying precedence. Global-ID
order must stay first-occurrence order within each shard, because output
order depends on it.

Result (2026-12-05): no-go. On Zed, `resolve_mid_exclusions` is ~500 ms of
CPU in total, 342 ms of it the loop's own code. The hash probe is ~25% of that
(~84 ms), and rebuilding names from the string table another ~21%. Even
removing both is ~100 ms of CPU: ~6 ms of wall time at 16 threads, ~25 ms at
4, before the cost of the extra archive-table lookup per symbol.

### B. Decode relocations on demand

Keep relocations in their input form until GC reaches a section. Then decode
them, reuse the decoded form in the layout scan, and skip unreached sections
entirely. The 2026-11-09 lazy-GC prototype was byte-identical but doubled GC
time (64 to 122 ms): its per-relocation target resolution lost to
precompute's dense target table. A retry has to keep a dense per-file target
table and decode in the GC worker that first reaches each section.

Measured 2026-12-05 on Zed: loaded members carry 32.3M relocations, and only
2.95M (9%) are in sections GC discards. Debug-section relocations are already
left until write. "Decoding" is in fact `bald-input-relocations` mapping
tables and validating symbol indices for allocated sections. Laziness alone
saves at most that 9%, so B is folded into C.

### C. One read of each allocated relocation before write

Bald reads each allocated relocation three times before write:

- validation at extraction: 0.65 s of CPU on Zed;
- GC precomputation of dense per-file targets: 0.49 s;
- the layout demand scan for GOT, PLT and dynamic relocations
  (`bald-reloc-scan-*`): ~0.35 s.

Wild reads them once, in its GC walk. The layout scan needs resolution
results (preemptibility, global flags), so it cannot simply move to
extraction. Instead, the extraction pass would emit one compact record per
allocated relocation: type class, dense target, offset. GC and the layout
scan would then read that record instead of the input tables. Go/no-go: build
the record in the existing validation pass, port the layout scan's x86-64
path to read it, and measure. Upper bound on Zed is ~0.6-0.8 s of CPU, about
40-50 ms of wall time at 16 threads.

Result (2026-12-05): no-go before building. Split by pass on Zed (CPU):
validation 376 ms, GC precompute 573 ms, GC mark 389 ms, layout scan 648 ms,
almost all user time (file-page faults ~90 ms in total). The cost is
per-relocation logic: classification, instruction checks and GOT bookkeeping,
which need resolution results and stay in any fused design. GC mark and the
layout scan both already run after resolution, so fusion saves only the second
read of live relocations and per-section setup: ~0.2 s of CPU, ~12 ms at 16
threads. Wild's equivalent pass ("merge strings and traverse reference graph",
~96 ms at ~30 threads) spends comparable CPU.

Measured afterwards (pass run twice, paired wall-time delta, Zed): layout
scan +80 ms at 16 threads and +47 ms at 4; GC precompute +48 ms at 16 (its
pipelining is already worth ~42 ms). In place, the scan runs ~35-45 ms at
full width with no serial tail. So fusion's ceiling is the scan's whole cost,
~40-50 ms, and it saves only part of that. A real prototype also has to move
global-flag computation, and the output-section facts the scan needs, ahead
of GC, and restore GOT order after GC's nondeterministic traversal: well over
a week before a first measurement.

The same scan costs ~3x the CPU at 16 threads (~648 ms) as at 4 (~190 ms).
Bald's passes inflate under high thread counts (fresh-memory faults, lock
and cache contention). That, rather than pass count, looks like the
structural difference from Wild, which scales to all 32 threads.

A cheaper variant of stage A was also examined. It would record each
definition's archive-table entry during the build to skip its later lookup.
It fails because entries carry provider flags (multi, duplicate) that change
as later members insert, so the recorded copies would need a fix-up pass that
costs about as much as the lookups. Only a unified table, which reads flags
from the table, avoids that: ~0.3-0.4 s of CPU on Zed (~20-25 ms at 16
threads, ~75-100 ms at 4).

## Diagnosis: memory traffic, not work (2026-12-05)

Whole Zed links with `--no-fork`, hardware counters:

| | Instructions | User cycles | IPC | DRAM fills | L2-miss fills | Peak RSS |
|---|---:|---:|---:|---:|---:|---:|
| Bald, 4 threads | 32.4 G | 23.5 G | 1.37 | 13.5 GB | 56 GB | |
| Wild, 4 threads | 30.5 G | 24.3 G | 1.25 | 10.0 GB | 39 GB | |
| Bald, 16 threads | 32.9 G | 57 G | 0.58 | 17.5 GB | 61 GB | 8.35 GB |
| Wild, 16 threads | 30.7 G | 37 G | 0.82 | 11.9 GB | 41 GB | 6.32 GB |

Bald executes no more instructions than Wild. Its IPC collapses at 16 threads
in every function, simple input-streaming routines (`memchr`, `strlen`)
included, which points to saturated memory bandwidth. Bald moves ~50% more
data through the caches and DRAM. The largest single DRAM consumer is the
kernel zeroing fresh anonymous pages (`clear_page_erms`, 1.9 GB, 11%). Bald's
peak RSS is ~2 GB above Wild's, with 37% more minor faults.

Pinning shows the same thing. At 8 threads on the 96 MB V-cache chiplet, Wild
leads by 11%. Wild's best placement (16 threads on that chiplet with SMT
siblings, 848 ms) makes Bald slower than spreading across both chiplets.

So the lever is bytes: how much fresh memory Bald allocates and how long it
lives. Fusing passes or shaving per-item work does not move it. Next step: a
census of Bald's anonymous memory by structure and lifetime on Zed. Then
shrink or recycle the largest transient structures between phases, and
measure DRAM fills and 16-thread wall time.

## Memory census (2026-12-05)

Fresh pages on Zed at 16 threads, from `kmem:mm_page_alloc` with call stacks
(tools: /root/scratch/rustlinks/tools/census2.py):

| | Anonymous | Page cache (mostly the output) |
|---|---:|---:|
| Bald | 3.25 GB | 1.35 GB |
| Wild | 0.52 GB (+0.46 GB uncategorized) | 1.39 GB |

Bald's anonymous memory is spread flat over about 30 structures, none above
7%. Largest, in GB: write jobs 0.22, archive summaries (`scan_member_impl`)
0.22, GC precompute 0.19, local symbol tables 0.18, address assignment 0.18
(+0.09 fast global records), resolution shards 0.17 (+0.07 phase 1, +0.09
merge), archive name table 0.17 (+0.13 provider metadata, +0.06 providers),
section packing 0.11 (+0.08 bins), `.eh_frame` records 0.09, relocation
tables 0.08, code fill 0.08.

Every structure lives until the link ends, because arenas never free. About
1.4 GB belongs to extraction, resolution and GC and is dead before layout. A
similar ~1.2 GB is then freshly allocated by layout and write. Two directions
follow:

1. Recycling: let layout and write reuse memory that front-end structures no
   longer need. This saves about a third of the fresh pages (kernel zeroing,
   faults). It needs those structures to stop borrowing for the whole link.
2. Diet: give the largest structures Wild-like compact forms (dense IDs,
   no copies of input data). This is per structure, and each is worth a few
   percent of the total.

Cost check: an experimental build that touched N MB of extra fresh memory
in parallel at the start of layout (written once, sequentially: the
cheapest pattern) made Zed slower by +33 ms for 512 MB and +52 ms for 1 GB
at default threads, and +52 ms for 1 GB at 4 threads. Fresh memory costs
at least ~50 ms per GB, ~5% of the link. Bald's ~2.3-2.7 GB excess over Wild
alone accounts for ~115-135 ms, more than the whole Zed gap (~70 ms).
Recycling the ~1.2 GB that layout and write allocate after the front end's
data is dead should be worth ~60 ms (~6%) or more.

### Recycling, step 1: magazine blocks across threads

Faults by address and phase (perf `exceptions:page_fault_user` against the
process's mappings) split layout's and write's ~1.4 GB of fresh anonymous
memory into ~0.47 GB of magazine heap, ~0.53 GB of arena blocks and ~0.42 GB
of large glibc blocks. Counting magazine free lists showed the heap problem
directly. At the end of GC, 866 MB of the 1032 MB carved was idle in free
lists: resolution's 252 MB of 16 MiB blocks, extraction's 138 MB of 4 MiB
blocks, and many smaller ones. Yet layout carved 285 MB fresh and write 193
MB, partly in the same 32 MiB class that sat idle on other threads, because
free lists were per thread.

On Linux, classes of 2 MiB and more now share mutex-protected lists (Windows
already shared from 32 KiB). A miss splits the smallest idle larger block,
and a thread's next 2 MiB carve chunk comes from those lists before the
region grows. Carving on Zed fell from 1.47 to 0.98 GB. Paired timings: Zed
-12 to -15 ms (-1.5%), Chrome release -0.9%, Chrome debug -0.7%, ClickHouse,
Godot and Clang -0.5 to -1%; small links and Bevy are neutral.

What is still fresh after GC: the 32 MiB class (~135 MB; idle 16 MiB blocks
cannot be joined into it) and the arena blocks (~0.55 GB), which must be
zeroed and are never freed.

### Recycling, step 2: arena blocks from idle heap blocks (rejected)

Arena blocks were taken from the shared idle lists before mapping new ones,
zeroed in 2 MiB steps ahead of use and given back on teardown. Zed got
slower: +9 ms (+1.1%) at default threads twice, neutral at 4 threads. Page
faults rose by ~22k and DRAM fills slightly. The idle pool is not spare.
After step 1 the heap reuses it for layout and write, so arenas taking it
only force the heap onto fresh pages, and the arena's memset is extra work.
The remaining fresh memory has to shrink at its source (the "diet"
direction), not be shuffled between allocators.

### Diet (2026-12-05)

After step 1, Zed's fresh anonymous memory is 2.69 GB (it was 3.25 GB).
Attributing it to source lines (the inline chain of the faulting address;
/root/scratch/rustlinks/tools/censuslines.py) shows two kinds of site.

Redundant copies, removed:
- `26064c5509`: LLD mode copied every global's layout record into symbol
  order before compacting them (~100 MB). Compaction now reads through the
  order. Zed -0.7%.
- `ebf40d87ae`: GC expanded each file's flat FDE stream into 24-byte tuples
  (~47 MB). It now reads the stream in place. Zed -0.5%.

Dense per-item tables, where a cut needs a format change:
- `LazySym` archive summaries: 155 + 76 MB.
- Symbol values: 8 bytes per input symbol, 100 MB.
- Section classes: 8 bytes per input section, 110 MB.
- Shard globals plus their merged copy: 106 + 91 MB.
- Archive name table: 67 + 67 MB.
- Write jobs: 114 MB.
- Compacted global symbols: 140 MB.

Merging shard globals into one table copies ~100 MB. A non-contiguous global
table would avoid it, but every user of `resolution.globals` indexes it as
one slice. Each remaining item is worth ~0.3-0.7% on Zed.

## Front-end gap to Wild, re-measured (2026-12-05, late)

The scorecard compares fresh outputs, where Bald trails Wild by ~4% on Zed
(929 vs 893 ms). Rebuilds usually overwrite the previous binary, and there
the gap is 19% (835 vs 701 ms). Both linkers reuse the old output's inode,
but overwriting makes the write cheap and exposes the front end. Per phase,
overwriting, in ms:

| Work | Wild | Bald |
|---|---:|---:|
| Open inputs, read symbols | ~80 | ~95 (expand) |
| Archive selection, symbol resolution | ~54 | ~170 (extract) |
| Section resolution | ~57 | ~77 (resolve) |
| GC and layout | ~163 | ~225 |
| Write | ~323 | ~240 |

Instructions (user, G) in extract + resolve: Bald 10.9, Wild 4.4 (resolve
plus sections). Bald's write executes fewer than Wild's, so whole-link
counts looked equal earlier. Wild also runs every phase on all 32 hardware
threads (~110 G cycles/s against Bald's ~70). Bald gains nothing past 16:
at 31 threads expand, resolve and GC take the same time on twice the CPU,
and extract, layout and write get slower, even with output prefaulting off.
DRAM fill bandwidth stays at 12-21 GB/s in every phase, so the limit is
miss latency and shared-core contention, not bandwidth.

Inside extract (Zed, 16 threads), from 100 to 285 ms:

- 110-150: archive table build.
- 150-170: member resolution.
- 170-285: member parsing (1.67 CPU-s) and the order-free drain on its own
  8-thread pool (0.5 CPU-s after `57e2c414af`), sharing 16 cores.

Of 2.24M strong references in loaded members, 133 are on names with several
providers and 506 depend on shared-library events; the rest are
order-independent. `57e2c414af` resolves each member's references once and
takes definers from the table build (-1.1%).

Tried and dropped as noise:
- Splitting large members in metadata counting and member resolution.
- Longer section-name prefetch.
- Conditional `fetch_min` in the drain.

The section-name first touch in `scan_sections` is the hottest parse line
(~60 ns per name, 1.1 GB of names in Zed's members). Doubling the
classification passes costs only ~7 ms.

### Fresh-output gap closed to noise (2026-12-05, night)

The scorecard links to a fresh output, where Zed trailed Wild by ~2.4%.
`ba2158d6e5` leaves GC links' allocated relocation-table proof to the GC
precompute, which walks those tables anyway (one cold read of 32M
relocations fewer; zed-debug 1.010x). The harness now has Zed at 924-926 ms
against Wild's 918-921 ms, inside run-to-run noise. Bevy dylib stays ahead
(1445 vs 1514 ms), and so do the small links.

Measured and dropped:

| Change | Result |
|---|---|
| Skip parse-time section placement hints | +15 ms on Zed |
| Output prefault workers 2, 6 or 8 instead of 4 | 4 is best |
| Resolve archive members on demand | +8.5 ms |
| Prefetch upcoming relocation sites in the layout scan | 0 |
| Planning pool of 4, 12 or 16 threads instead of 8 | 4 is worse; 12 and 16 are neutral |
| Doubling the layout `.eh_frame` parse | 0, so sharing GC's parse would not pay |
| 128 MiB magazine limit | Zed -1%, Chrome release -1.6%, Bevy dylib +2% |

A batch of serial-stretch fixes was measured as one change and dropped:
skipping `alloc_zeroed`'s memset for fresh magazine carves, zeroing GC's
target cache in parallel, allocating extracted members' object copies in
per-worker arenas instead of the shared retained list, and splitting the
drain's raise loop into symbol ranges. Zed 0.997x, Bevy 1.000x, and small
links up to 6% slower (shared-dso 0.936x). Wild's own harness median moves
by ~2% between sessions (898-921 ms), so single changes below 1% cannot be
told apart there.

The doubled layout relocation scan costs +26 ms, so the scan is worth
~25-35 ms. It cannot move into GC mark: it needs final global flags,
output-section facts and `.eh_frame` liveness, and GC mark reads only
compact edges.

### Layout relocation scan, examined (2026-12-06)

On Zed the x86-64 scan visits 10.25M allocated relocations:

| Type | Count |
|---|---:|
| `R_X86_64_GOTPCREL` (rustc's `-Z plt=no` calls and loads) | 5.58M |
| `PC32` | 2.04M |
| `PLT32` | 2.01M |
| `R_X86_64_64` | 0.62M |
| TLS and `REX_GOTPCRELX` | a few thousand |

Its 0.65 CPU-s split into ~0.29 s of per-relocation logic (relocation
reads, global-flag lookups, GOT bookkeeping) and 0.19 s classifying
GOTPCREL forms from cold instruction bytes. Running the scan twice costs
+26 ms. The parts that could go:

- Assume every `-4`-addend GOTPCREL relaxes and let write check it. This
  is unsound: some Zed sites need slots, and debug sections' GOT
  references fail without them.
- Classify forms in the GC precompute (input-only facts) and record the
  exceptions. Adding those byte reads to the precompute costs ~+6 ms, so
  the net gain is a few ms.
- Fuse the scan into GC. It needs final global flags and output-section
  facts, so the flag lookups and code-byte reads stay. The ceiling is the
  cold relocation read, ~10 ms less the compact record's fresh memory.

The scan is not a lever worth a rework.

## Plan: one relocation traversal for GC and layout demand (2026-12-06)

### What Wild does, from its source

Studied in /home/user/reference/wild/libwild/src.

**Symbol database.**
- Every archive member is parsed up front, but only by `sh_type`: no
  section names, no relocations.
- Only defined globals are named and hashed, once each (foldhash), into
  one hash map per thread. A second definition of a name goes into an
  `alternative_definitions` list.
- Every symbol gets 12 bytes in dense arrays indexed by a global
  `SymbolId`: definition, file and a 4-byte flags word.
- An undefined reference is hashed and looked up once, and only in
  members that load.
- The member that loads is the first definer in command-line order; there
  is no order proof. Bald must keep LLD's behaviour (its drain proof
  stays).

**Layout.**
- `traverse_reference_graph` is one work-stealing walk over groups of
  files. A newly reached section's raw relocations are read once
  (`load_object_section_relocations`).
- Per relocation, the walk:
  - maps the symbol through a dense array;
  - reads its flags;
  - decides GOTPCREL relaxation from the instruction bytes there and
    then;
  - ORs liveness and GOT/PLT/dynamic-relocation demand into the symbol's
    flags word with one atomic `fetch_or`.
- A first reference queues the symbol's section, so there is no edge
  precompute and no later rescan.
- GOT and PLT are sized afterwards by a linear walk over the flags in
  `SymbolId` order. That is deterministic regardless of traversal order.

### What Bald does instead

Bald reads each allocated relocation cold twice before write:
1. the GC precompute (edges, 4 bytes per edge, ~86 MB on Zed);
2. the layout scan (raw relocations again, plus instruction bytes).

GC mark only walks the edges. Costs on Zed:

| Step | Cost |
|---|---|
| Precompute | ~0.27 CPU-s, in the parse pipeline |
| GC phase | ~50 ms |
| Layout scan | ~25-35 ms (doubling: +26 ms) |

### Target

GC mark walks live sections' raw relocations once and records demand in
the same walk, as Wild does. The edge precompute and the layout rescan go.
Expected ~25-40 ms on Zed (3-4%), and less fresh memory (edges, FDE
tables).

### Stages, each with byte-identical outputs and paired timings

1. **Flags before GC.** Compute global flags, preemptibility and exports
   right after resolution. Prove, in a checking build, that they equal
   layout's for every global referenced from a live allocated section on
   Zed, Bevy and the README suite. GC-time changes (dropped definitions,
   start/stop rebinding, export checks) should only touch globals no live
   relocation references.
2. **Per-section demand slots.** The scan's per-section results
   (`Demands`) go into slots keyed by section and are concatenated in
   section order, the order the layout scan's `finish()` sees today. A
   checking build compares them with the existing scan.
3. **Mark over raw relocations.** GC expansion reads a section's raw
   relocations through a dense per-file target table (kept from today's
   precompute) and runs the arch scan for allocated live sections in the
   same loop.
4. **Remove the edge precompute** for links whose GC runs uncached.
   Warm relinks that hit the relink cache keep cached edges.
5. **Fall back** to the separate scan where the fused walk lacks facts:
   - `.eh_frame` liveness;
   - link-wide rescans (x86 TLS merge, shared IFUNC);
   - far-GOT relayout;
   - linker scripts that change output-section alloc flags.

### Stage 1 results (2026-12-06)

- **Overlap.** Running GC after resolution instead of overlapped with its
  finish costs nothing on Zed (-2 ms, noise; outputs identical). A
  traversal that needs final resolution loses nothing.
- **Changes after resolution.** A checking build snapshotted every
  global's definition, rank, type, visibility and TLS bits right after
  resolution and diffed them at the layout scan. 0 globals changed, and
  so 0 scanned relocations reach a changed global, on:
  - Zed and Bevy dylib;
  - Chrome, ClickHouse, Godot, Firefox, Blender, Clang, LibreOffice
    merged, PyTorch and TensorFlow release (all `--gc-sections`).

  So the scan's inputs can be computed before GC for these links. A link
  where the snapshot differs falls back to today's path.
- **Per-relocation costs today**, from the Zed profiles:

  | Pass | CPU |
  |---|---|
  | Precompute | ~27 ns per allocated relocation (0.27 s) |
  | Mark | ~16 ns per edge (0.16 s), plus target tables (0.1 s) |
  | Layout scan | ~65 ns per relocation (0.65 s) |

  A fused walk keeps the scan's work, plus a target lookup through
  `file_globals` and a dense per-global section array, and drops the
  precompute and edge reads. Estimate: ~0.3 CPU-s less, ~20 ms at 16
  threads, plus the edge and FDE memory (~130 MB fresh).

### Fresh-memory diet, priced (2026-12-06)

Landed:
- `10190b36b1`: section names and symbol strings are touched once in
  member parsing; symbol-order temporaries are 4-byte.
- `3381a971df`: archive summary kinds live in `GsymMeta` flag bits, so
  extraction's hot loops skip the `LazySym` rows. Zed: -2.3% user cycles,
  -1.9% DRAM fills.

Writing a second copy of every member's `LazySym` summary (106 MB fresh,
in the DRAM-bound expand phase) costs only +2.4 ms on Zed (+0.26%, noise)
and 9k page faults. Removing the array itself, a ~900-site refactor, is
worth about that much. Measured this way, fresh memory costs ~20-25 ms per
GB, half the earlier estimate from touching memory at layout start.
Bald's whole fresh-memory excess over Wild (~1.7 GB) is then worth ~40 ms,
spread over ~30 structures. Most cannot be shrunk without changing core
types, so the diet cannot produce a clear margin.

Bald already executes fewer cycles than Wild: on Zed, Wild spends ~31G
kernel cycles faulting inputs and ~31G faulting the output (Bald: 6.7G
and 3.5G), and more user cycles. Wild draws even by running 32 hardware
threads, where Bald's latency-bound loops already use what 16 cores
offer.

### Thread scaling against Wild (2026-12-06)

Zed, fresh outputs, ms:

| Threads | 4 | 8 | 16 | 32 |
|---|---:|---:|---:|---:|
| Wild | 1687 | 1064 | 921 | 899 |
| Bald | 1435 | 1004 | 913 | 903 |

Bald is more efficient per thread, and both flatten at the same ~900 ms
floor. Per phase, Bald gains only 1.04-1.18x from 8 to 16 threads while
its CPU use doubles.

Placement (16 threads, `taskset`):

| Placement | Wild | Bald |
|---|---:|---:|
| Default | 907 | 905 |
| Physical cores 0-15 | 926 | 944 |
| V-cache chiplet with SMT siblings | **838** | 967 |
| The other chiplet with SMT siblings | 909 | 1061 |

Wild's best placement keeps every thread on one 96 MB L3. Bald loses
there: under a restricted mask its host policies stop pre-faulting arena
blocks on spare siblings (extract faults 224k -> 323k).

Pinning only Bald's worker pool to that chiplet (helpers free) is worse
still: 1061 ms with SMT siblings, 1212 ms with two workers per core.
Turning off all software prefetching changes neither (1077 vs 1081 ms
pinned), nor the 31-thread results (front end 640 vs 643 ms). So Bald's
loss when threads share cores is not its prefetching.

### Where the time goes at equal width (2026-12-06)

The placement loss is not a placement problem. Forcing the full-affinity
helper policies under the pinned mask changed nothing (972 vs 968 ms).
Pinned, Bald and Wild spend the same user time (8.1 vs 8.3 s), and Bald's
extra kernel time is output pre-population faulting on the workers' own
cores plus ~350k more faults, roughly its ~1.5 GB of extra fresh memory.
Wild's anonymous memory is ~1.0 GB against Bald's 2.5 GB (`kmem` census).

Wild's own `--time` output shows that the two linkers split the work very
differently (default threads, ms):

| | Wild | Bald |
|---|---:|---:|
| Up to the end of layout | ~355 | ~600 |
| Write (Wild: + build ID + unmap) | ~560 | ~285 |

Bald's write is fast because it pre-populates the output during the front
end. Turned off (experiment), the front end gets 67 ms faster and the
write 178 ms slower, so pre-population pays. Wider write pools (24, 32)
and lazily measured `.text.*` section names were noise.

At 16 threads with no helpers, per phase (`perf stat -I 5`, summed over
each phase's window; G cycles or instructions, GB of cache-line fills):

| Phase (Bald / Wild) | User instructions | User cycles | All fills | DRAM fills | Kernel cycles |
|---|---:|---:|---:|---:|---:|
| expand / open + load | 2.5 / 2.2 | 5.5 / 3.3 | 7.1 / 4.2 | 2.1 / 1.4 | 4.4 / 2.4 |
| extract + resolve / resolve + sections | **10.5 / 4.3** | **17.2 / 7.5** | **21.6 / 6.2** | 5.3 / 2.3 | **9.5 / 0.7** |
| GC + layout / layout | 8.9 / 8.9 | 13.6 / 12.1 | 12.2 / 9.2 | 3.8 / 2.7 | 3.6 / 1.9 |
| write / write | 9.1 / 15.3 | 14.6 / 12.7 | 12.5 / 20.5 | 4.7 / 5.1 | 6.7 / 20.9 |

Whole link: the same user instructions (30.9 vs 30.6 G) but 49.6 against
35.6 G user cycles (IPC 0.62 vs 0.86), 16.7 against 12.5 GB from DRAM.
The gap is memory traffic, and nearly all of it is in extraction and
resolution: 2.4x Wild's instructions, 3.5x its cache fills. In wall time
that stretch is 228 ms against Wild's 124 (no helpers).

Fill samples there (`ls_any_fills_from_sys.all`): the symbol pipeline is
about 6.8 GB, more than Wild's whole resolve + sections. In order:
`resolve_mid_exclusions` (re-interning every loaded global into shard
tables, ~1.9 GB), `MemberResolver` (~1.6 GB), archive table
`build_table` (~1.3 GB), `select_live_inputs` (~0.8 GB),
`DefinitionRoutes` and lookahead (~0.7 GB), resolution phase 1 (~0.3 GB).
Member parsing (names, headers, hints, classification) is ~3 GB, and GC
precompute ~1.1 GB.

By IBS op samples (instructions), extraction and resolution split
differently: per-section passes 36% (classify prepass 9%, `scan_sections`
9%, `classify_range` 8%, `object_parse_impl` 6%, section hints 5%), GC
precompute 15%, resolution shards 12%. Zed's inputs hold 6.5M sections
(3.8M `PROGBITS`, 2.6M relocation sections), so the section passes cost
~570 ops per section against Wild's ~450 for its whole sections phase.
Inside each pass the ops spread over contract lookups, output-name
interning and name compares; trimming them is worth a few ms.

Measured and dropped (Zed, paired runs of 5):

| Change | Result |
|---|---|
| Full-affinity helper policies under a pinned mask | 972 -> 968 ms |
| `.text.*`-style section names left unmeasured, hints from the prefix | noise (strlen moves, no stall saved) |
| Same without prefix hints | resolve +34 ms (the prepass reads names) |
| Write pool of 24 or 32 workers | noise |
| 64 resolution shards instead of 16 (finer stealing) | resolve +20 ms, extract -8 ms |

Wild builds one name map in its load phase and gives every symbol its ID
there. Bald builds the archive name table, resolves loaded members against
it, and then interns the same names again into resolution shards. The
duplicated table and its second lookup pass are the clearest structural
target.

### One symbol table, step 1: archive-table keys in resolution (dropped, 2026-12-06)

Extraction resolves every lazy member's global rows to archive-table
entries. This step published those rows in link storage (keyed by the
member's global-metadata slice, which a parsed member reuses verbatim) and
let the resolution shards take a name's global from a dense array indexed
by table key, probing the shard map only on a key's first occurrence.
Output stayed byte-identical.

On Zed, 2.23M of 4.48M global occurrences took the array (each name occurs
about twice), 2.17M were first occurrences, 84k had no key. Resolve still
got slower: +9 ms against a control built from the same base, and +8 to
+12 ms with the key cells prefetched 12 occurrences ahead. The shard walk
already prefetches its map probes and names (`Lookahead`), so a skipped
probe saves little, while keeping the rows for the link stops ~61 MB from
being recycled (+20-25k faults in resolve) and adds a key read per
occurrence. Patch: /root/scratch/name-keys-stage1.patch.

This confirms stage A's no-go from the other side: the shard walk's cost
is its per-symbol record work, not finding names. A unified table pays
only if it also removes that work (one record per name built during
extraction, no second walk over every loaded global), which is Wild's
model rather than a lookup shortcut.

### Stacking small steps (2026-12-06)

Landed: `6a91151721` takes GC's global target cache (17.5 MB on Zed) from
virgin arena pages. Since shared large-block recycling, a large zeroed Vec
can come from a recycled block that the allocator clears serially; this
one was a ~5 ms single-threaded stretch at GC start. Zed GC 57 -> 52.6 ms,
whole link -4.4 ms median over 25 pairs. A memset shim
(/root/scratch/rustlinks/shim/memlog.so, logs callers of large memsets)
found four more such sites of 2-9 MB (`diagnose_undefined`,
`relocation_globals`, GOT address offsets, `build_jobs`), each under 1 ms.

Measured and dropped (Zed, paired or 2x6 phase runs):

| Change | Result |
|---|---|
| Section headers prefetched 40 ahead in `scan_sections` | noise (+3 ms, sd 17) |
| 64 archive-table shards instead of 32 at 16 threads | extract +3 to +9 ms |
| Parallel DSO seed probes from 4096 names (was 16384) | noise |
| 32 resolution shards | noise |
| Output preparation deferred to the end of GC (4, 8, 12 workers) | front end -58 ms, layout +32, write +76: +39 ms net |
| Parallel `gc_relocation_candidates` (a 5 ms serial window) | noise: not on the critical path |

Preparation costs each phase it overlaps about 0.17 ms of worker time per
ms, wherever it runs, so moving it does not help; the write must then fault
what is left, which costs more. Its kernel time is page-cache lock
contention (17% of its samples) and ext4's per-page bookkeeping.

### One symbol table, go/no-go by doubling (2026-12-06, late)

Before building a Wild-style single symbol table, each stage it would fold
away was run twice in an experiment build (the first result discarded),
in paired fresh-output runs on the 7950X3D, with links placed on one L3
domain:

| Stage run twice | rustc-driver (99 ms) | synthetic archive-scan (28 ms) |
|---|---:|---:|
| Resolution shard walk (`resolve_mid_exclusions`) | +1.2 ms | +1.4 ms |
| Archive table build (`build_lazy_table_query_for_driver`) | +1.6 ms | +0.8 ms |
| Member row resolution (`resolve_eagerly`) | +0.6 ms (CI crosses 0) | +0.5 ms |

A repeat runs straight after the first, on warm caches, so it prices each
stage's own work and not the cold re-reads a single pass would also save:
it is a lower bound, not a ceiling. The stages' own wall times, timed in
the link (medians):

| Link | Archive table | Member rows | Shard walk | Sum | Share |
|---|---:|---:|---:|---:|---:|
| synthetic archive-scan | 1.0 | 0.7 | 1.4 | 3.2 ms | ~11% |
| synthetic sections | 0.7 | 1.0 | 1.2 | 2.9 ms | ~18% |
| rustc-driver | 1.5 | 1.0 | 3.1 | 5.6 ms | ~6% |
| Zed debug | 32 | 14 | 34 | 80 ms | ~10% |

A single table still reads every symbol once and applies the resolution
rules per occurrence; about half of these windows is a realistic saving
(~40 ms on Zed). It stays a candidate, measured against Zed and the
synthetic links, but must remove per-occurrence record work (the key-
sharing step above did not).

The front-end gap to Wild on rustc-driver (46 vs 28 ms) is instead spread
over cold-memory reads in many passes: member parse (~9.5 ms against
Wild's ~5 ms section resolution), the member scan, start-up and the
hand-offs between phases.

### Definition rows from the build (dropped, 2026-12-06)

Member row resolution probes the archive table for every row, including
the definitions the build has just inserted. The build recorded each
definition row's slot (a zeroed u32 per row, written by the row's shard)
and the final ordinal of every slot; the resolver then read those for
definition rows and probed only references. Against a control from the
same base: synthetic archive-scan +1.5 ms (+5%), sections +0.5 ms, Zed and
rustc-driver within noise. Recording rows costs more than the probes it
saves. Patch: /root/scratch/recorded-def-rows.patch.

## Plan: keyed resolution (2026-12-06, landed)

### Why

Bald names every global three times before layout: the archive table
(extraction) inserts every archive definition; member row resolution looks
up every archive member's rows; resolution re-interns every loaded global
occurrence into 16 hash shards, then copies the shards' records into one
array and renumbers everything. Timed in the link (ms):

| Stage | Zed | rustc-driver | synth archive-scan | synth sections |
|---|---:|---:|---:|---:|
| archive table | 32.5 | 1.5 | 1.0 | 0.7 |
| member rows | 13.8 | 1.1 | 0.7 | 1.0 |
| phase 1 (occurrence sort; overlapped) | 7.8 | 0.5 | 0.3 | 0.2 |
| shard walk | 33.6 | 3.3 | 1.4 | 1.1 |
| merge (copy 56 B records, rebase maps and ids) | 23.8 | 1.5 | 0.4 | 0.6 |
| total | ~112 | ~8 | ~3.8 | ~3.6 |

Wild gives every symbol one id at load, inserts only definitions into its
name map once, resolves references by lookup and runs its precedence
rules only for names with several definitions.

### Target

One deterministic **link name table**: keys are a pure function of the
inputs (not of thread count). Every loaded global occurrence gets its key
during extraction (definitions as they are inserted, references by the
lookups extraction already makes), names no definition provides are
inserted in a deterministic batch, and resolution then runs keyed:

- no hash probes or name inserts in the resolution walk;
- final GlobalIds keep today's numbering (hash shard, then first loaded
  occurrence in file order within the shard), so outputs stay
  byte-identical through every stage: per-shard loaded-name counts are
  known before the walk, so `Global` records are written in their final
  slots and `file_globals` gets final ids directly; the merge's copy and
  rebasing disappear;
- the table, with a key -> GlobalId array, is the by-name index that
  replaces `Resolution.shards` (`lookup_idx`, `intern_extra`,
  `intern_alias`, version-node reset).

Estimate: Zed ~112 -> ~75 ms (merge ~-20, walk ~-10, member rows ~-5);
the synthetic archive links ~-1 ms each. Individual stages may be neutral
or slower alone; they are judged together.

### Stages (branch rewrite/keyed-resolution)

1. Deterministic table keys: the archive table's keys stop depending on
   the thread count (fixed shard count for keys, per-shard order by input
   position).
2. Row keys survive extraction: definition rows keep the key the build
   gave them, reference rows the key their lookup found; direct objects'
   globals get keys from the seeding lookups. Keys live with the link.
3. Missing names: every loaded occurrence whose name has no key gets one,
   in a deterministic batch after extraction.
4. Keyed walk: resolution reads keys instead of probing shard maps,
   counts loaded names per shard first, writes `Global`s and `file_globals`
   in their final places; `merge_mid` keeps only the small lists.
5. By-name index: `Resolution` lookups go through the table; shard maps
   are no longer built.

### Survey: what a single table must serve (2026-12-06)

Two code surveys mapped the name structures before the rewrite.

Resolution side (before the rewrite):

- `GlobalId` order was hash shard, then first occurrence in file order
  within the shard, then late additions. GNU `.symtab` follows it, and so
  do non-LLD `.dynsym` exports (`scan_exports` walks globals by index).
  `undefined`, `defsym_aliases`, `script_symbols` and `absolute_assigned`
  must stay sorted by id.
- `Resolution.shards` was the only by-name index after resolution:
  - `lookup_idx`: 83 calls in 39 files;
  - `lookup` and its wrappers: about 60 calls;
  - raw `lookup_gidx`: 34 calls in 9 files;
  - `lookup_hashed` reuses parse-time `GsymMeta` (symbol insertion, DSO
    types).
- Names are added after resolution:
  - `intern_extra`, about 21 sites: defsym, `-u`, PROVIDE, version nodes,
    wrap;
  - `intern_alias`, in symver: several names for one global;
  - `layout-dyn-version-nodes` pops its appended globals and removes their
    entries again.
- Between `resolve_mid` and `resolve_finish`:
  - `gc_early` needs per-(file, symbol) definitions and final-id-compatible
    numbering;
  - `script-rejected` and `eh_frame_hdr` look names up;
  - `saw_common` gates the GC overlap.
- `file_globals` has about 280 readers in 87 crates, mostly relocation and
  output. Its writers are symver alias folding, LLD wrap redirection and
  synthetic COMMON files.

Extraction side:

- The archive table holds only lazy members' definitions (plus `foo` /
  `foo@V` aliases for `foo@@V`). Objects, DSOs and undefined names are
  only probed against it.
- Its keys were computation-local:
  - they depended on the worker count, through the table's shard count;
  - they depended on the definition filter;
  - the table was rebuilt on every `select_live_inputs` run (expression
    pass, gc-backrefs replay, LTO rescans) and dropped with it.
- The only identity shared with resolution is `GsymMeta {h, c}`: `h`
  routes, `c` confirms. A member's metadata rows are 1:1 with its ELF
  globals. That fails for LTO summaries, and for LLD `@@` reference
  rewrites, which force a rehash.

How the landed design meets these constraints (see Result):

| Constraint | How it is met |
|---|---|
| Keys depend on the worker count | The table now has a fixed 16 shards. |
| The definition filter makes table membership vary by run | Links with a filtered table never number by key. |
| Only the final selection's table is valid | Only it is published (`bald-resolve-name-keys`); provisional runs keep theirs private. |
| Rows exist only for members | Object occurrences probe the table. Above 1/8 of occurrences that costs more than keys save, so those links use first-occurrence numbering. |
| `--wrap` and alias spellings | Rows are not published under `--wrap`. Alias keys past the partition are treated as unkeyed. |
| The by-name API | It stays as it was, behind `NameIndex`: keyed names via the table, all others plus late additions via shard maps. Version-node removal goes through `NameIndex::remove_mapped`. |
| `gc_early` | Its numbering became the final `GlobalId`s directly. |

The stage-5 goal of building no shard maps at all is not reachable while
unkeyed names exist. Bulk by-name lookups (version checks on shared
outputs) are also about 4x slower through the archive table than through
a map.

### Out of scope for now

- Per-symbol summary shrinking (`LazySym` and `GsymMeta`): measured at ~0.5%
  on the 4-thread headline, ~0 at 32 threads.
- Huge-page budget changes: neutral on longer runs.
- Write phase: Bald is already faster than Wild.

### Result (landed 2026-12-07)

What shipped differs from the plan in where the time went:

- **Restructured walk (all links).** Resolution numbers each shard's
  names first, then applies the rules to `Global`s in their final places
  and writes final `GlobalId`s per (file, symbol). `merge_mid` only joins
  small lists: no record copy, no id rebase. A small link (at most 64K
  globals) still copies its records once, into a fresh array: later
  stages read them faster from there (rust-release layout -0.9 ms).
- **Key numbering (some executables).** Extraction keeps its final table
  and the member rows (`bald-resolve-name-keys`). Phase 1 gives every
  occurrence its key and marks the keys that occur. A shard numbers its
  table range by key (word bases plus popcount), so only the unkeyed
  names need the ordered numbering walk. Lookups by name probe the table
  (`NameIndex`), and the shard maps hold only the unkeyed names. Measured
  against first-occurrence numbering on the same walk: archive-scan
  -0.6 ms, Zed and the debug shape level, rustc-driver +1.6 ms (a
  shared library: its export lookups go through the larger table, about
  4x a map probe). So keys apply only to executables whose occurrences
  nearly all carry a member row (at most 1/8 without). They never apply
  to a table that filters definitions, whose membership depends on a
  per-link random hash.
- **`.symtab` in global order** under the LLD personality too (Zed
  -6 ms: layout's record compaction no longer gathers by first mention).
- **Determinism fixes found on the way:** the table's shard count is now
  fixed (16), not a function of the worker count, and the table filter's
  randomness rules out key numbering (see above).

Measured against main ad8ea4f0ea (scorecard-dev, 10 rounds, default
threads, `--equivalent`; paired `ab.py` where the scorecard was noisy).
Link time saved, so higher is better: rust-release 5%, w8-gc 3%,
w6-nogc 2%, rustc-driver 1.5%, w10-rust-dbg 1%, Zed 1.2-1.5%,
bevy-dylib 1.1%, synthetic resolve-heavy 7%, version-classify 3.6%. No
row is slower: the other rows are level within run-to-run noise (paired
re-runs of the scorecard's apparent losses on archive-01,
custom-sections and archive-25 showed no difference).

Not done, and why: retiring the shard maps outright (unkeyed names still
need them) and a deterministic definition filter (the route hash reads
three words: too many collisions to filter with).

## Plan: one-pass front end (2026-12-07; stage 1 landed, stage 2 dropped)

### Evidence

Bald's front end trails Wild's on every large link while its write phase
leads: front end plus layout, Bald / Wild, Zed 566 / 354 ms, Bevy dylib
827 / 581, rustc-driver 67 / 52, w8-gc 28 / 20. Targeted fixes to single
passes measured as noise (see `wild-gap` notes): the cost is the number of
passes over the same input metadata. Per member, Bald runs a summary scan
(expand), an archive name table build, member row resolution, an
extraction drain or order-free plan, a full parse (section headers, names,
symbols, relocations, classification, hints) and a second interning of
every loaded global into resolution shards. Each is memory-latency bound and
re-reads what an earlier pass read.

Wild (libwild, mapped 2026-12-07) parses every member as zero-copy views,
walks each symbol table once, hashes each global *definition* name once into
per-group, per-shard lists, builds one map per shard in group order, and runs
member selection and undefined-symbol resolution as one work-stealing graph
walk that hashes undefined names only in files that load.

### Prototype (`crates/bald-frontend-proto`, branch proto/front-end)

The Wild model for member selection alone: map inputs, split archives, parse
ELF views, read symbols into a per-shard name map, select members by graph
walk. A name no object defines loads its first defining member in
command-line order.

| Link | Prototype (open to member selection) | Members vs Bald `--why-extract` |
|---|---:|---|
| synthetic front-load | 8.3-9.3 ms | identical (2850) |
| Zed debug | 95-103 ms (read symbols 40, walk 22) | identical but one (a libc member reached through shared-library inputs the prototype ignores) |

Bald's corresponding work on Zed is expand (79 ms) plus archive table
(30), member rows (13) and drain, and on front-load ~20 ms; Wild's open,
read and resolve-symbols phases are ~130 ms on Zed, ~13 ms on front-load.

### Stages

Each stage is a fast path with a proof of equivalence, falling back to the
current pipeline where it cannot decide (as order-free extraction does),
and a verification mode that runs both and compares.

1. Member selection from one symbol read. For LLD-personality ELF links
   without LTO members, `--wrap`, `--whole-archive` mixes or script-defined
   symbols, replace the member summary scan, archive name table, member
   rows and drain with the symbol read, name map and walk. Shared libraries
   and the order-sensitive cases (several providers of a name, definitions
   that tie with a reference's read point) go through the same rules as the
   order-free planner, or fall back. Loaded members still parse as today,
   taking their global metadata (route and confirm hashes) from the symbol
   read. Gate: identical member sets and outputs; front-load, Zed and the
   scorecard faster.
   Result (2026-12-07, `bald-resolve-extract-onepass`): member selection
   from one map of archive definitions, built in one parallel pass over the
   member summaries, and the planner's relaxation run only over members that
   load. Eligible: lld driver, no script expressions, LTO, `--wrap`,
   versioned archive names, COMDAT-upgradeable COMMONs, or shared-library
   references to archive names; it falls back to the engine otherwise
   (rustc-driver's libLLVM references some). It covers Zed, Bevy, Mold and
   every synthetic shape. `BALD_INTERNAL_VERIFY_ONEPASS=1` runs both and
   compares: no difference on the scorecard, the synthetic shapes or the
   ELF suite. Members load in (time, input position) order on every
   eligible link, as the order-free planner already did on large ones
   (output-order-policy requirement 1); one test that pinned lld's
   depth-first winner between two weak definitions now accepts either.
   Paired wall time against main: front-scan -15%, front-load -11%,
   archive-scan -10%, debug -8%, Zed -2.2%, Bevy -1.4%. Front-load and
   front-scan now beat Wild. Member parses start when a member is first
   proposed, overlapping the plan: noise on Zed and front-load, but w8-gc
   -3% and w6-nogc -2.5%, where parsing outweighs the plan. Links that must
   fall back check shared-library references while the summaries are read,
   before building the map (rustc-driver had paid +3% for a discarded map).
   Scorecard (10 rounds, `--equivalent`): every row level or faster (musl,
   archive-01/25/100 +4 to +7%, w6/w8/w10-rust-dbg +2 to +3%, Zed +1.7%);
   six rows differ from main only in member order, with identical loaded
   members by `--why-extract`. On Zed the extract
   stage is now ~43 ms of selection plus ~70 ms of member parsing, and
   resolve ~100 ms (phase 1 ~11, numbering and rules ~50, GC setup ~12,
   finish beside the GC drain ~23).
2. Resolution from the name map: the map's entries are the link's names, so
   resolution numbers globals by entry and applies precedence per name from
   its definition list instead of walking every occurrence through shard
   maps.
   Result (2026-12-07, dropped; patch `mapped-resolution-stage2.patch` in
   the scratch area): the map published with dense keys (bucket base plus
   place), one file-parallel pass probing each loaded row's key and merging
   per-name facts with atomic minimums and ors (first strong reference,
   first undefined declaration and its type, strictest visibility, the
   definition, the name), globals of order-free names built in key order,
   and the shard walk run over the rest only (several definitions, COMMON,
   UNIQUE, TLS, discarded or excluded copies, a reference and the
   definition in one file, unkeyed names). On Zed 98% of the 4.48M rows
   take the keyed path, yet resolve stays level (108-114 against 115 ms)
   and uses as much CPU: the pass probes one 2.2M-name map and touches one
   32-byte state per row at random (~32 ms with phase 1's neighbours), and
   most loaded files have discarded COMDAT copies (8,916 of 14,540), which
   must be found again after deduplication. The shard walk is cache-local
   (each worker's shard map and global region stay in cache) and the keyed
   pass is not; the 2026-12-06 aggregate-resolution attempt measured the
   same. Bald already uses about a third less CPU than Wild on Zed (11.3
   against 17.0 CPU-s); Wild's wall-time lead there comes from running on
   ~24 hardware threads, and Bald's phases do not scale past ~16 (memory
   bound), so passes that trade locality for fewer reads do not pay on this
   host.
3. Section resolution in one pass per loaded object (scan, classification,
   hints and name lengths fused, each name read once).
