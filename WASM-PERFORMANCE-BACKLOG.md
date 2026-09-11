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

## Execution results

The queue has been worked through as implementation work and measured experiments.
“Evaluated” means the stated experiment was completed; it does not imply that
speculative machinery was shipped. The measurement report and reproduction
commands are in [backlog-results.md](scripts/results/wasm-2026-09-11/backlog-results.md).

| IDs | Disposition | Result / limit |
| --- | --- | --- |
| 1 | Implemented | Shared `bald-timing`, opt-in phase traces and CLI timing. Shared trace JSON now includes child CPU separately. Worker phases are aggregate calls, not an LLVM pass profiler. |
| 2 | Investigated | Section/name analysis attributes extra retention to local NO_STRIP demangler dump methods; retain policy preserved. [Detailed finding](scripts/results/wasm-2026-09-11/backlog-exceptions.md). |
| 3 | Implemented | Lazy initializer symbol index preserves first aliases; measured with 4,000 imported/copied globals. |
| 4 | Implemented | Initializer relocation offsets indexed without assuming sorted relocations. |
| 5 | Implemented | Lazy direct-call marks; measured with 4,000 address-only signature mismatches. |
| 6–8 | Implemented | Shared segment address index, one alignment aggregation, and map lookup reuse. Boundary oracle and unmerged map fixture preserve bytes and map text. |
| 9 | Implemented | Freeze-time resolution memoization instead of another name-interning domain; inactive objects receive empty rows. Sparse memory cost explicitly measured. |
| 10 | Implemented | Borrow import lookup keys; own strings only in output records. |
| 11 | Evaluated and selectively implemented | Indexed global/tag/retained-symbol IDs. GOT, wrappers, and other sparse domains stay hashed. No blanket conversion. |
| 12 | Implemented / bounded | Parser routes relocation section numbers directly. Final custom offsets stay sparse because discarded/stripped sections need no output slot. |
| 13 | Implemented | Borrow pooled data and custom bytes until serialization; merging takes ownership only when needed. |
| 14 | Implemented | Consume live-symbol positions instead of copying them while retaining their marking table; skip inactive resolution rows. |
| 15 | Evaluated and selectively implemented | Transfer patched custom buffers and reuse output buffers through borrowing. An additional full code-size prepass showed no useful measured benefit and was removed. |
| 16 | Implemented | Partial-link value and ID maps reuse generic ragged indexed storage. |
| 17 | Implemented | Partial data COMDAT membership indexed once; 8,000 template definitions measured. |
| 18 | Evaluated and implemented where useful | Partial resolution uses the same memoization storage with its own resolution rules. Existing type interning remains; no duplicate type cache. |
| 19 | Measured | Separate full/ThinLTO cold/warm cache runs, phase traces, instructions, output hashes and repeated RSS. Full LTO has no persistent object-cache mode. |
| 20 | Evaluated and selectively implemented | Original input order reused across restarts. Native definitions/COMDAT selection still rebuild on retirement because their winners can change. Extra LTO name caching was measured and removed. Two-round generated-object retirement exercised explicitly. |
| 21 | Evaluated; prototype not retained | Bounded parsing at 1/2/4/8 workers loses on ordinary and many-small inputs; modest debug-only benefit does not justify production scheduling/diagnostic complexity. |
| 22 | Evaluated; prototype not retained | Parallel patching loses in every measured workload/thread combination and retains extra per-body buffers. Production stays serial. |
| 23 | Expanded | Persistent captured Rust std inputs, larger generated C/C++, debug, partial, memory64, shared, many-small, mostly-dead, initializer, signature and COMDAT fixtures. |
| 24 | Implemented | Shared isolated-link measurement, repeated RSS, counter/size gates, complete case-set checks and repeat-output hash validation. Historic scripts remain reproducible. |
| 25 | Measured | Seven RSS samples per native case; five per cold/warm LTO case, including actual generated-object retirement. Mostly-dead input cost is about 1.5 MiB (~4%); accepted alongside dense/partial gains, not presented as a memory win. |
| 26 | Expanded | First-alias oracle, exhaustive segment-boundary oracle, truncated metadata and unordered/cross-group relocation tests; existing differential native/LTO/PIC/memory64 coverage retained. |

This closes this bounded queue. The local NO_STRIP follow-up is resolved as an
explicit retention policy, with differential regression coverage; see
[PARITY.md](crates/bald-wasm/PARITY.md). Broader corpus expansion and fuzzing can
continue, but are not prerequisites hidden behind a claim of universal parity.

The subsequent CI, packaging, application and performance follow-up is recorded
in [followup.md](scripts/results/wasm-2026-09-11/followup.md).

The current-host follow-up adds measured LTO metadata reuse, Wine execution, an
Ubuntu 22.04 userspace package and additional runtime coverage. The sparse-cache
prototype was evaluated and rejected. See [host-gaps.md](scripts/results/wasm-2026-09-11/host-gaps.md).

The next LTO/sparse-memory pass uses LLVM's lazy metadata-only reader and trims
final-link value rows to live symbol bounds. Paired cold/warm cache and retired
object checks accompany the change; see
[lto-sparse.md](scripts/results/wasm-2026-09-11/lto-sparse.md).
