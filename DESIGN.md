# bald — design and performance strategy

Bald separates input ownership, resolution, layout, and output writing into
explicit phases. [README.md](README.md) covers usage and supported formats;
[BENCHMARKS.md](BENCHMARKS.md) defines the measurement protocol.

## Core principles

1. **Own input bytes; borrow parsed views.** Input mappings and aligned copies
   belong to `LinkStorage`. Format readers validate byte ranges before lending
   zero-copy views into that storage, and phase results borrow those views.
   Resources kept until process exit belong to an explicit process-lifetime
   owner; nothing is leaked.

2. **Explicit phases, parallel work.** Drivers publish validated phase results
   in order. Input loading, symbol resolution, liveness, layout and output use
   bounded Rayon pools where measurement shows a benefit. Narrow request/view
   types keep workers from depending on a whole phase's state.

3. **Fused copy + relocate.** Relocations are applied while the copied bytes
   are still hot in cache, avoiding a separate pass over cold output pages.

4. **Size everything, then grant disjoint output capabilities.** Layout
   computes every output range before writing starts. `bald-parallel-write`
   holds the unsafe code that lends non-overlapping ranges to Rayon workers
   and publishes initialized prefixes. Format writers use those capabilities
   instead of reproving aliasing.

5. **Resolve names before relocation.** Resolution produces per-file dense
   arrays mapping symbol index → global index → value, so relocation workers
   use array lookups instead of hashing names.

6. **Determinism despite parallelism.** Output bytes are identical run to run
   at any thread count. Anything computed in parallel gets a canonical order,
   command-line order, before it affects layout.

7. **Measure everything.** `--stats` prints per-phase wall times. Every
   optimization lands with a measurement.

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

The ELF, Mach-O and PE drivers share storage, scheduling, error and binary
primitives but keep format-specific phase types. Successful links skip
teardown that measurement showed to be costly, through explicit
process-lifetime retention rather than leaked references.

## Code organization

- `bald-input-storage` owns input bytes; `bald-binary-read` and
  `bald-binary-write` provide checked decoding and common encodings.
- `bald-elf-driver`, `bald-macho-driver`, `bald-pe-driver`, and `bald-wasm-frontend`
  coordinate the format-specific pipelines.
- `bald-lib`, `bald-elf-lib`, `bald-macho-lib`, `bald-pe-lib`, and `bald-wasm-lib`
  provide the supported callable frontends. Their corresponding packages
  without `-lib` contain the executables. `bald` dispatches to the same
  implementation frontends. The standalone packages depend
  only on their format's linking pipeline, while sharing detection and readers.
- `bald-lto-build-lib` builds and verifies the LLVM helper for Cargo build
  scripts and runtime compilation; `bald-lto-build` provides its command-line
  packaging tool. Both are internal and unsupported for external use.
- `bald-native-runtime` owns native invocation setup and output/reporting
  lifecycle; `bald-native-process` wraps one-shot startup and cleanup.
  `bald-native-types` defines internal `Invocation`, `CliFailure`, `Completion`,
  and backend capabilities. The `bald-*-frontend` implementation crates and
  `bald-native-dispatch` use them; public frontends expose only linker arguments,
  `bald-link-api::LinkOptions` and `bald-error` results.
- `bald-execution` owns each embedded invocation's worker limit and completion
  barrier. Dedicated pool workers inherit that scope; automatic sizing remains
  active, while placement only inspects topology. Embedded calls never register
  their host thread as a Rayon worker. Seed handlers release storage ownership
  after worker startup to avoid a storage/pool ownership cycle.
  Vendored `bald-rayon` and `bald-rayon-core` have private package and registry
  identities, so their scheduling extensions need no consumer Cargo patch and
  coexist with a host's upstream Rayon.
- `bald-link-isolate` runs an explicitly selected standalone Bald when native
  plugins or LLVM backend option parsing require a process boundary.
- `bald-elf-types` and `bald-macho-types` define format constants and types.
- `bald-pool` and `bald-performance-policy` control scheduling and measured
  phase thresholds. `bald-parallel-write` manages disjoint output ranges.
- `bald-input-cache-*` and `bald-fast-relink-*` implement cache validation and
  relinking. `bald-process-lifetime` owns intentionally retained resources.
- `crates/bald/tests` contains end-to-end linker tests; individual crates
  test their own algorithms and format contracts.

## Output reuse and process lifetime

Output reuse rolls back on failure. Incremental guarantees are described in
the [Mach-O](docs/macho-incremental.md) and [PE](docs/pe-incremental.md) guides;
some patches preserve behavior rather than bytes. On supported Unix paths
Bald forks before creating workers: the
parent returns after the output is committed and the child finishes teardown
(`--no-fork` disables this).

Preloading and daemon mode are non-goals. Unsupported features are rejected
when accepting them would change link semantics; see the
[compatibility reference](docs/compatibility.md) for format limitations.

## Testing strategy

- Integration tests compile real C/asm with the system compiler, link with
  Bald, execute the result, and check exit codes and stdout. Behavior, not
  byte diffs, is ground truth.
- Error-path tests check that diagnostics (undefined and duplicate symbols)
  name the symbol and file.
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

Methodology and results are in [BENCHMARKS.md](BENCHMARKS.md); rejected
experiments are in the [performance notes](docs/performance-notes.md).
