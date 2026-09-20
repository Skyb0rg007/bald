# bald — design and performance strategy

Bald separates input ownership, resolution, layout, and output writing into
explicit phases. [README.md](README.md) covers usage and supported formats;
[BENCHMARKS.md](BENCHMARKS.md) defines the measurement protocol.

## Core principles

1. **Own input bytes; borrow parsed views.** Input mappings and aligned copies
   belong to `LinkStorage`. Format readers validate byte ranges before lending
   zero-copy views into that storage, and phase results borrow those views.
   Resources intentionally retained until process exit are represented by the
   explicit process-lifetime owner; ordinary input ownership is not leaked.

2. **Explicit phases, parallel work.** Drivers publish validated phase results
   in order, while input loading, symbol resolution, liveness, layout, and
   output work use bounded Rayon pools where measurement shows a benefit.
   Narrow request/view types keep workers from depending on an entire phase
   state bag.

3. **Fused copy + relocate.** Relocations are applied while the copied bytes
   are still hot in cache. This avoids a separate pass over cold output pages.

4. **Size everything, then grant disjoint output capabilities.** Layout
   computes every output range before writing starts. `bald-parallel-write`
   centralizes the small amount of unsafe code needed to lend non-overlapping
   ranges to Rayon workers and to publish initialized prefixes. Format writers
   consume those capabilities instead of reproving aliasing manually.

5. **Resolve names before relocation.** Resolution produces per-file dense
   arrays mapping symbol index → global index → value, so relocation workers
   can use array lookups instead of hashing symbol names.

6. **Determinism despite parallelism.** Output bytes must be identical run
   to run regardless of thread count. Anything computed in parallel gets a
   canonical ordering before it affects layout (mold uses file priority as
   a global tiebreaker; we use command-line order).

7. **Measure everything.** `--stats` prints per-phase wall times. Every
   optimization lands with a number attached.

## Current pipeline

1. **Arguments and input ownership** — response files and command-line bytes
   are owned normally; format selection and input discovery produce mappings
   owned by `LinkStorage`. A validated cache may supply parse-derived tables,
   but a stale or racing cache falls back to a cold link.
2. **Parse and materialize** — format readers validate mapped bytes in
   parallel. Archives contribute compact member summaries first; object state
   is materialized when reachability selects a member rather than eagerly for
   every archive member.
3. **Resolve and select** — sharded parallel resolution applies the target
   format's symbol precedence and drives lazy archive extraction to a
   fixpoint. Typed IDs connect file, section, symbol, and output tables. GC,
   merge deduplication, and optional ICF then determine the live graph.
4. **Layout** — format-specific layout pipelines scan relocations, allocate
   synthetic tables, order sections, assign addresses and file offsets, and
   publish the narrow state required by output workers.
5. **Write** — output storage is sized once. Workers receive disjoint range
   capabilities and perform fused copy plus relocation before format headers,
   metadata, and optional incremental/cache records are committed.

The ELF, Mach-O, and PE drivers share storage, scheduling, error, and binary
primitives while retaining separate format-specific phase types. Successful
paths avoid teardown work that measurement showed to be material, but this is
expressed through explicit process-lifetime retention rather than leaked Rust
references.

## Code organization

- `bald-input-storage` owns input bytes; `bald-binary-read` and
  `bald-binary-write` provide checked decoding and common encodings.
- `bald-elf-driver`, `bald-macho-driver`, `bald-pe-driver`, and `bald-wasm`
  coordinate the format-specific pipelines.
- `bald-pool` and `bald-performance-policy` control scheduling and measured
  phase thresholds. `bald-parallel-write` manages disjoint output ranges.
- `bald-input-cache-*` and `bald-fast-relink-*` implement cache validation and
  relinking. `bald-process-lifetime` owns intentionally retained resources.
- `crates/bald/tests` contains end-to-end linker tests; individual crates
  test their own algorithms and format contracts.

First-party crates are limited to 1,000 lines under `src/`. Import public
items from their defining modules; workspace lints forbid `pub use`.

## Output reuse and process lifetime

Existing output storage can be reused with rollback on failure. Null-link and
patch-link paths must produce the same bytes as a full link with the same
options. On supported Unix paths, Bald can fork before creating workers: the
parent returns after output commit while the child finishes teardown.

Preloading and daemon mode are non-goals. Unsupported features are rejected
when accepting them would change link semantics; see the
[compatibility reference](docs/compatibility.md) for format limitations.

## Testing strategy

- Integration tests compile real C/asm with the system compiler, link with
  bald, **execute the result**, and assert on exit codes/stdout. Behavior,
  not byte-diffs, is ground truth.
- Error-path tests assert diagnostics (undefined/duplicate symbols) name the
  symbol and file.
- Format-aware structural checks use the GNU and LLVM object tools.
- Differential suites compare ELF, Mach-O, and PE/COFF behavior and metadata
  with the relevant reference linkers.
- Coverage-guided parser targets and semantic fuzzers exercise malformed
  inputs as well as valid resolution, layout, relocation, and incremental
  behavior.
- `scripts/test-all.sh` is the ordinary project gate. It runs the test and
  harness suites, compiles the separate fuzz workspace, and reports every
  dependency-gated test body that skip-passed. `--full` adds the differential,
  fuzz, incremental-soak, self-host, and execute-what-you-link sweeps.

## Benchmarking

`scripts/bench.sh` is the small synthetic entry point. The benchmark tooling
also covers captured applications, real linker corpora, cold and warm links,
thread scaling, instruction counts, and interleaved A/B runs. Results and methodology live in [BENCHMARKS.md](BENCHMARKS.md).

Selected rejected experiments and tuning evidence are retained in
[performance notes](docs/performance-notes.md).
