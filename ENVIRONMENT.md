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

## Routing capture

BALD_ROUTE_DIR=directory enables workload-record capture. A collector may
attach an opaque nonempty label with BALD_ROUTE_WORKLOAD_ID. Capture does not
change the automatic routing policy.

| Variable | Values |
|---|---|
| BALD_ROUTE_WORKLOAD_ID | Opaque nonempty label. |

## Private subprocess handshakes

The following names are implementation details exchanged with Bald's GCC LTO
make wrapper or its integration tests. They are inventoried here so the
environment surface is complete, but they are intentionally not user
configuration.

- BALD_INTERNAL_GCC_MAKE_WRAPPER
- BALD_INTERNAL_GCC_MAKE_REAL
- BALD_INTERNAL_GCC_CRITICAL_CPUS
- BALD_INTERNAL_GCC_OTHER_CPUS
- BALD_INTERNAL_TEST_AARCH64_BRANCH_RANGE
