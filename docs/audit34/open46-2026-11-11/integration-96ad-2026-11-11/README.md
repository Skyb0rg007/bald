> Raw audit artifacts referenced here are archived outside Git. See [archive retrieval](../../ARTIFACTS.md).

# Pushed main qualification — 46 repairs

The fixes are pushed to main at **`06c97906ed6a1e8153af8ac0056a4326b042c53d`**. All **46 originally selected findings** remain fixed after integrating upstream `96ad89bc87` and the later test-only commits through `e84037174c`. The task baseline remains **`7aa9e89c49496ae2734298d1cfd0f4a5392d2de1`**. The [initial qualification](../README.md) and its raw evidence are retained.

[acceptance.json](acceptance.json) records the final checked outcome:

- **74/74 methods pass in both debug and optimized profiles**: 47 primary methods, two duplicate witnesses and 25 preservation methods, 148 passing executions. See the [debug gate](debug-functional-gate.json) and [optimized gate](optimized-functional-gate.json).
- All **18 focused crate checks** for the integrated input-cache and ELF replacement changes pass. The original repair qualification also passed checks across 32 affected crates.
- **All 45 performance controls pass**, with 270 positive counted parent profiles, three AB/BA/AB pairs per control and byte-identical images in every six-way comparison. Every declared independent semantic oracle passes.
- Namespace **v8** invalidates the expanded cached-input metadata, including the 104→112-byte patch header and new definition facts. The [v7→v8 proof](v7-v8-migration.json) verifies an unforced rebuild followed by correct NULL reuse, with identical image bytes. The selected stale-cache correctness proof also passes against the original failing baseline.

| Performance group | Controls | Largest paired-median instruction increase |
|---|---:|---:|
| Main pipeline | 43 | +0.658408% |
| Actual replacement beside 1,000 untouched functions | 1 | +0.388624% |
| COMMON64/archive8192 | 1 | +0.368491% |
| Total | **45** | **+0.658408%** |

The strict budget remains **below 1% for each control**. Workload bytes, measured arguments, oracle requirements and pair order are retained from the initial qualification. The baseline did not move. The metric is **Callgrind parent Ir**, one thread, no fork and no tracing of child workers; elapsed-time and external LLVM/compiler-worker parity are outside this measurement.

[Performance results](performance-results.json), [replacement results](counter44-results.json), [COMMON/archive results](counter45-results.json) and the frozen [plan](performance-plan.json) contain the checked samples. Verified raw archives retain images, profiles, cache snapshots and exact helper/build/source identities: [43 controls](accepted-pushed-06c979/raw-archive.json), [replacement](accepted-integration-counter44/raw-archive.json), [COMMON/archive](accepted-integration-counter45/raw-archive.json), and [cache-format migration](cache-format-migration/raw-archive.json).

Both CLIs were initially built at `bbf49c25fe`. The last merge added tests only; [production-equivalence.json](production-equivalence.json) verifies all **3,886 production inputs** are identical at pushed `06c97906ed`. A successful cached optimized build at that commit reproduces the private CLI byte for byte. Historical exact-method harnesses retain their actual `75540d91ed` source identity. [Final source guards](final-source-guard.json) cover the full source set and all 159 production delta paths against the fixed baseline.

The new Audit38/39 findings remain outside the original 46-item selection. Additional merge checks passed three cases, encountered one preexisting C fixture compilation error, and reproduced two incoming Audit39 failures; all three nonpassing cases also reproduce on the fixed baseline. These are preserved in [raw functional evidence](functional-evidence/manifest.json), alongside both passing 74-method runs, the 18 crate checks, exact commands and build/resource records. Extra GNU2.44 runs exercise the optional reference branches of the original PROVIDE and empty-INSERT regressions.

The parent [scope](../scope.json) and [closure map](../closure-map.json) retain the 46-item accounting, both COMMON variants and duplicate exclusions. Eleven specialist agents contributed to the repair work. CI was not dispatched.
