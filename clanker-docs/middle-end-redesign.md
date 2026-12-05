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

### B. Decode relocations on demand

Keep relocations in their input form until GC reaches a section. Then decode
them, reuse the decoded form in the layout scan, and skip unreached sections
entirely. The 2026-11-09 lazy-GC prototype was byte-identical but doubled GC
time (64 to 122 ms): its per-relocation target resolution lost to
precompute's dense target table. A retry has to keep a dense per-file target
table and decode in the GC worker that first reaches each section.

### C. One GC walk sets layout demand

Fold the GOT/PLT/dynamic-relocation demand scan (`bald-reloc-scan-*`) into
the GC walk, as Wild does with read-before-write atomics. This depends on B.

### Out of scope for now

- Per-symbol summary shrinking (`LazySym` and `GsymMeta`): measured at ~0.5%
  on the 4-thread headline, ~0 at 32 threads.
- Huge-page budget changes: neutral on longer runs.
- Write phase: Bald is already faster than Wild.
