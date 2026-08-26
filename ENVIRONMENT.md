# Environment configuration

Bald snapshots its environment once per process in the dependency-free
bald-env crate. Linker phases consume typed accessors; they do not parse
environment variables themselves. Command-line options remain preferable
where one exists.

## Supported controls

| Variable | Values | Effect |
|---|---|---|
| BALD_CACHE | unset, 0/off, or a path | Uses the default per-output cache, disables caching, or selects a shared cache. |
| RAYON_NUM_THREADS | positive integer | Overrides automatic worker-pool sizing when --threads is absent. |

## Benchmark and validation overrides

These controls compare implementations or force hard-to-reach test paths.
They are not compatibility promises for ordinary users.

| Variable | Values | Effect |
|---|---|---|
| BALD_AARCH64_BRANCH_RANGE | bytes | Overrides the ±128 MiB veneer test range. |
| BALD_BIN_PATH | serial or parallel | Forces an output-section binning implementation. |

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
