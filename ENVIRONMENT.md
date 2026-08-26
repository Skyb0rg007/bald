# Environment configuration

Bald snapshots its environment once per process in the dependency-free
bald-env crate. Linker phases consume typed accessors; they do not parse
environment variables themselves. Command-line options remain preferable
where one exists.

## Supported controls

| Variable | Values | Effect |
|---|---|---|
| BALD_CACHE | unset, 0/off, or a path | Uses the default per-output cache, disables caching, or selects a shared cache. |
| BALD_NULL | 0 disables | Disables unchanged-output null relinks. |
| BALD_PATCH | 0 disables | Disables shape-preserving incremental patches. |
| BALD_STATS | presence | Enables the same phase statistics as --stats. |
| RAYON_NUM_THREADS | positive integer | Overrides automatic worker-pool sizing when --threads is absent. |

## Diagnostics

These are developer diagnostics. Presence enables them; their value is
otherwise ignored.

| Variable | Output |
|---|---|
| BALD_CACHE_STATS | Cache lookup counts. |
| BALD_EXTRACT_STATS | Archive-extraction timings. |
| BALD_FORK_STATS | Early-exit/fork timestamps. |
| BALD_GC_STATS | Garbage-collection timings and counts. |
| BALD_ICF_STATS | Identical-code-folding timings and counts. |
| BALD_LAYOUT_STATS | Layout and dynamic-layout timings. |
| BALD_LTO_STATS | LTO selection, claim, and backend timings. |
| BALD_MEM | End-of-link memory use. |
| BALD_PATCH_DEBUG | Fast-relink proof and patch rejection reasons. |
| BALD_RESOLVE_STATS | Symbol-resolution timings and counts. |
| BALD_BIN_STATS | Output-section binning and merge timings. |
| BALD_WRITE_STATS | Output allocation, population, and write timings. |
| BALD_WHYLIVE=symbol | Mach-O dead-strip retention chain for one symbol. |

## Benchmark and validation overrides

These controls compare implementations or force hard-to-reach test paths.
They are not compatibility promises for ordinary users.

| Variable | Values | Effect |
|---|---|---|
| BALD_AARCH64_BRANCH_RANGE | bytes | Overrides the ±128 MiB veneer test range. |
| BALD_BIN_PATH | serial or parallel | Forces an output-section binning implementation. |
| BALD_FALLOCATE | 0 disables | Disables late Linux output allocation. |
| BALD_FDE_GROUPS | 0 disables | Disables grouped FDE marking. |
| BALD_GC_PIPELINE | 0 disables | Disables the staged GC pipeline. |
| BALD_LAYOUT_PREPOPULATE_MIB | MiB; 0 disables | Overrides early output prepopulation. |
| BALD_LAYOUT_PREPOPULATE_THREADS | integer, clamped to 1–32 | Overrides prepopulation width. |
| BALD_LATE_SPARSE_PREPOPULATE_MIB | MiB; 0 disables | Overrides late sparse prepopulation. |
| BALD_PCORE | 0 disables | Disables performance-core affinity on hybrid Linux hosts. |
| BALD_POPULATE | 0 disables | Disables background output population. |
| BALD_SCAN_RMETA | 1 enables | Includes Rust metadata-only archive members in experimental scanning. |

## Routing capture

BALD_ROUTE_DIR=directory enables workload-record capture. The optional
controls below label or force an experimental capture; invalid lifecycle
values are errors so they cannot silently contaminate a benchmark batch.

| Variable | Values |
|---|---|
| BALD_ROUTE_BOOTSTRAP_THREADS | Positive integer. |
| BALD_ROUTE_POOL_LIFECYCLE | fresh, prewarmed, or precreated. |
| BALD_ROUTE_WORKLOAD_ID | Opaque nonempty label. |

## Private subprocess handshakes

The following names are implementation details exchanged only with Bald's GCC
LTO make wrapper. They are inventoried here so the environment surface is
complete, but they are intentionally not user configuration.

- BALD_INTERNAL_GCC_MAKE_WRAPPER
- BALD_INTERNAL_GCC_MAKE_REAL
- BALD_INTERNAL_GCC_CRITICAL_CPUS
- BALD_INTERNAL_GCC_OTHER_CPUS
