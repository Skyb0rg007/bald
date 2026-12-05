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

### Out of scope for now

- Per-symbol summary shrinking (`LazySym` and `GsymMeta`): measured at ~0.5%
  on the 4-thread headline, ~0 at 32 threads.
- Huge-page budget changes: neutral on longer runs.
- Write phase: Bald is already faster than Wild.
