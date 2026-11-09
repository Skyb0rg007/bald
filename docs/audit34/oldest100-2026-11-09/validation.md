# Oldest hundred: functional verification

All 100 selected findings were already repaired on frozen main `49bcaa44e1`.
Their 105 distinct regression methods pass in both debug and optimized builds.
This campaign required **zero new production fixes** and verifies **100
inherited repairs**.

The [inventory](../oldest100-2026-11-09.md) selects the oldest 100 distinct
reported audit-34 bugs by first-report chronology. It does not claim that
100 bugs remained unresolved when verification began.

| Check | Result |
|---|---|
| Selected debug regressions | 105 passed, zero failures |
| Selected optimized regressions | 105 passed, zero failures |
| Optimized library methods, each invoked with `--exact` | 94 passed |
| Four main linker suites, optimized | 20 passed, including 11 selected methods |
| Four main linker suites, debug | 20 passed, including 11 selected methods |
| Formatting | Passed |

Each finding's methods map to exact PASS lines, source paths, owning-crate
logs and hashes in [validation.json](validation.json). The optimized library
report identifies the Cargo-selected executables and their hashes; this
avoids collisions between identically named test targets in different crates.
No selected method has an explicit skip notice. The package runs also include
adjacent tests, including 17 Itanium corpus/audit/depth/LLVM methods. Adjacent
counts overlap the campaign suites and must not be added to the 105 selected
methods as independent findings.

Optimized validation uses `ci-test`, default features, debug=0, 16 codegen units
and ThinLTO disabled. The linker binary SHA-256 is
`6ac168f475f485133af65582640e1bf1739acceb9315029c0c90547a52d61823`.
The production implementation remained unchanged. See [performance.md](performance.md)
for unchanged-source and binary-identity qualification; this is not a generic
A/B performance comparison.

[functional-logs.tar.gz](functional-logs.tar.gz) retains current-campaign debug
and optimized logs plus worker summaries. Existing regression assertions
cover recorded reference behavior; fresh invocation of every external oracle
is not implied. No full-workspace, shipping ThinLTO or hardware wall-time
equivalence claim is made. No CI workflow was dispatched or rerun.
