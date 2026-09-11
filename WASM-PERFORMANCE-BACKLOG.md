# WebAssembly performance and reuse backlog

Reviewed at `b675c23b` on `codex/wasm-linker`, 2026-09-11.
This is a proposed work queue, not a claim that every candidate will improve performance.
Source inspection establishes repeated work; profiling must establish its importance.
Small/medium/large describe relative implementation and validation scope, not delivery dates.

## Measured starting point

Latest paired SDK measurements: [export-roots-sdk-after.json](scripts/results/wasm-2026-09-11/export-roots-sdk-after.json).

| Case | bald / LLD instructions | bald / LLD median time | bald / LLD output bytes |
| --- | --- | --- | --- |
| C++ | 231.5M / 280.2M | 31.41 / 42.54 ms | 409,236 / 408,030 |
| Exceptions | 336.4M / 301.4M | 43.47 / 46.48 ms | 902,763 / 730,597 |

The exception fixture still uses about 12% more instructions and emits about 24% more bytes than LLD. Diagnose the cause before assuming it is garbage collection, metadata, or code generation. End-to-end times alone conceal this opportunity.

## First batch

| ID | Work | Evidence and approach | Scope | Completion evidence |
| --- | --- | --- | --- | --- |
| 1 | Add phase-level timing to Wasm | Reuse `bald-timing` for input loading, parsing, resolution, GC, layout, patching, metadata, and LTO. Distinguish worker CPU from linker CPU. | Medium | Useful traces on SDK native/full/ThinLTO links; instrumentation disabled by default with negligible overhead. |
| 2 | Explain the exception fixture's size/instruction gap | Compare section sizes, retained functions/data, imports, features, and generated runtime functions against the same LLD inputs. This is investigation before optimization. | Medium | An attributed byte/instruction breakdown and a focused follow-up issue or fix. |
| 3 | Index global-initializer symbol references | `Object::initializer_symbol` scans all symbols for each reference. Index by symbol kind and input index, preserving first-match semantics. Reuse dense storage where shape warrants it. | Small–medium | Extended-constant, reference-type, imported/defined global, and alias cases match; a many-global fixture measures scaling. |
| 4 | Avoid repeated relocation-offset scans in global initializers | The final global emitter searches all chunk relocations for every initializer reference. Use an offset index or a merge only where ordering is established. | Small | Mixed relocated/unrelocated references and unsorted relocation inputs preserve output and diagnostics. |
| 5 | Precompute direct-call classification | `Object::is_called_directly` walks relocations across code, data, globals, and custom sections for each queried symbol during signature reconciliation. Build marks once when this path needs them. | Medium | Address-only mismatches, genuine direct calls, weak imports, and trap-stub behavior remain correct; a mismatch-heavy fixture shows the cost. |
| 6 | Index address-to-output-segment lookup | `emit::Final::append` linearly searches segments for each data symbol and relocated chunk. Establish a range index with explicit rules for zero-sized/end labels and omitted BSS. | Medium | `--emit-relocs`, unmerged segments, TLS, common/absolute symbols, and labels at boundaries match existing behavior. |
| 7 | Compute segment alignment during grouping | Retained-relocation metadata currently revisits all input data for each output segment. Carry or precompute alignment alongside segment membership. | Medium | Many unmerged segments scale better; alignment and TLS metadata remain identical. |
| 8 | Reuse segment lookup in map generation | Map generation separately scans output segments per data symbol. Reuse item 6's mechanism only where map boundary semantics agree. | Small after 6 | Map contents preserved for normal/shared/zero-fill layouts; map-enabled links measured separately. |

Suggested execution: add enough phase visibility to guide work, then tackle 3–5; investigate 2 alongside the measurements; implement 6–8 as one coherent segment-index change.

## Broader reuse and allocation work

| ID | Work | Evidence and approach | Scope | Completion evidence |
| --- | --- | --- | --- | --- |
| 9 | Intern final symbol-resolution names | Final `defs` and `resolve` still hash strings despite earlier archive-name interning. Evaluate carrying shared name IDs into final resolution or building a lookup after definitions freeze. | Large | Large repeated-reference links improve without excess sparse-input memory; wrap, COMDAT, shared symbols, signature repair, and LTO replacement remain correct. |
| 10 | Remove temporary owned import keys | Function/global/tag import handling clones module/name strings for lookup. Try borrowed keys or shared interning while retaining owned names only in output records. | Medium | Import deduplication, type conflicts, GOT imports, and diagnostic ordering preserved. |
| 11 | Evaluate remaining dense ID maps | Global/tag IDs, GOT entries, wrapper IDs, and retained symbol IDs still contain hash maps. Convert only bounded dense domains shown hot; table values and sparse maps may merit different storage. | Small per map | Per-map measurements, including sparse inputs; preserve missing-versus-zero distinctions. |
| 12 | Index custom-section routing | Parsing finds custom sections by input section number for relocation groups; final custom offsets also use tuple hashes. Consider a section-number index shared across those operations. | Medium | Many custom/DWARF sections improve; stripped sections, duplicate names, and invalid section references remain correct. |
| 13 | Reduce string-pool output copies | Final emission clones pooled data and custom-section bytes. Evaluate ownership transfer or borrowing until final serialization. | Medium | String suffix/addend mappings, retained relocations, output bytes, and peak memory verified. |
| 14 | Release transient dense tables earlier | For example, live-symbol positions are copied into another vector while their marking storage remains owned. Review consumption/moves and lifetimes of reachability/layout tables. | Small–medium | Repeated peak-memory measurements on both dense and mostly-dead inputs; no extra full scans. |
| 15 | Tune output-buffer allocation | Patching, segment grouping, compression, and final serialization maintain multiple buffers. Profile allocation volume, reserve from known sizes, and reuse scratch storage where lifetimes allow. | Medium | Allocation/peak-RSS evidence plus byte-identical normal/compressed/shared output. |

## Partial links and LTO

| ID | Work | Evidence and approach | Scope | Completion evidence |
| --- | --- | --- | --- | --- |
| 16 | Apply indexed-storage work to partial linking | `partial.rs` still has tuple-keyed value/function/global/tag/symbol maps; `segments::Partial` has ID/offset maps. Reuse shared ragged storage rather than cloning final-link policy. | Medium–large | Partial→final links match direct links across native/LTO, PIC, memory64, COMDAT, constructors, and retained relocations. |
| 17 | Index COMDAT membership for partial data grouping | `segments::Partial::layout` scans groups/entries for every data chunk. Build membership once, preserving grouping restrictions. | Small–medium | Many COMDAT data chunks scale better; selected/discarded membership and non-merge behavior remain correct. |
| 18 | Reuse resolution and type indexing within partial linking | Audit repeat resolution and signature lookup after partial-link definitions stabilize; borrow the relevant indexing mechanisms from final linking. | Medium | Profile first; preserve undefined imports, rewritten symbols/types, and duplicate-definition handling. |
| 19 | Profile cold and warm full/ThinLTO separately | Worker launch, bitcode inspection, serialization, optimization, cache lookup, generated-object parsing, and final link may dominate different situations. Build on existing `bald-llvm-lto` worker/cache facilities. | Medium investigation; fixes vary | Separate cold/warm measurements and cache-hit evidence with the matching packaged LLVM backend. |
| 20 | Reduce repeated work across LTO restarts | Native definitions and COMDAT selection are revisited after replacement. Track which summaries genuinely change; reuse only state whose ownership and invalidation are explicit. | Large | Repeated mixed native/bitcode archive extraction and symbol replacement preserve first-wins/order behavior. |

## Larger experiments and continuing verification

| ID | Work | Evidence and approach | Scope | Completion evidence |
| --- | --- | --- | --- | --- |
| 21 | Evaluate bounded parallel object parsing | Input ingestion currently has serial work while archive symbol discovery already uses `bald-pool`. Measure parsing dominance before expanding pool use. | Large | Large-object and many-small-object cases, deterministic diagnostics, bounded memory, 1/2/4/8-thread scaling. |
| 22 | Evaluate parallel patching after layout freezes | Independent function/data chunks may be patched concurrently, then emitted in stable order. Reuse pool policy; avoid an independent executor or mandatory parallel overhead. | Large | Demonstrated large-link gain, small-link control, deterministic bytes/errors, and measured extra memory. |
| 23 | Expand the representative performance corpus | Existing SDK controls and synthetic stress tests are useful but narrow. Add real Rust and larger C/C++ links, debug builds, partial links, memory64, shared modules, many small inputs, and mostly-dead inputs. | Medium, ongoing | Reproducible captured inputs, runtime checks, and separately reported warm/cold behavior. |
| 24 | Consolidate benchmark machinery and add regression gates | Recent per-change scripts duplicate measurement code. Extract common compilation/measurement/byte-check helpers while preserving historic reproduction. Gate instructions and size first; handle timing variance explicitly. | Medium | New fixtures require little boilerplate; raw samples and baseline hashes retained; noisy timings do not become brittle gates. |
| 25 | Strengthen sparse-input memory testing | Dense indices improve CPU but reserve entries for dead symbols/chunks. Replace single RSS observations with repeated large mostly-dead and LTO-retired-object cases. | Medium | Report memory as well as instructions; revisit storage choices if savings come with disproportionate memory costs. |
| 26 | Differential and malformed-input testing for new indices | Systematically exercise alias ordering, type-vs-symbol indices, duplicate/unsorted relocations, section ends, truncated metadata, and inactive LTO objects. Reuse existing regression helpers. | Medium, ongoing | Minimized fixtures; semantic comparison against LLVM where valid; targeted fuzz/property tests where they add coverage. |

## Working rules

- Keep format-specific resolution, layout, and relocation rules local. Share storage, interning, input handling, worker infrastructure, and scheduling when they genuinely fit.
- Do not replace every hash map or copy native-backend algorithms indiscriminately. Prove domain density, ordering, ownership, and workload relevance first.
- Use instruction counts, output bytes, runtime behavior, and memory alongside time. Pin measurement CPUs and avoid overlapping builds/tests.
- For output-preserving optimizations, compare identical-input bytes. For intentional size improvements, use semantic/structural checks and explain why bytes change.
- Confirm an opportunity before implementing large machinery; reject experiments that only benefit a contrived fixture at material cost to ordinary users.
