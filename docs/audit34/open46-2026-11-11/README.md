> Raw audit artifacts referenced here are archived outside Git. See [archive retrieval](../ARTIFACTS.md).

# Original 46 findings repaired

All **46 previously confirmed findings** are fixed and verified at production source `038c3387f4e29f6426dde86b73facda174e71b7c`, against fixed pre-repair main `7aa9e89c49496ae2734298d1cfd0f4a5392d2de1`. Eleven specialist agents contributed. The initial documentation commits preserve those qualified production inputs. The [pushed-main qualification](integration-96ad-2026-11-11/README.md) records the subsequent upstream integration and its full verification.

| Original selection | Findings |
|---|---:|
| Audit34 | 9 |
| Audit36 | 21 |
| Audit37, excluding duplicate reports | 16 |
| Total | **46** |

The original combined COMMON finding now has two upstream tests, A34-LLDLTORES-01/05. Both pass under the original one-item selection. There are 47 primary methods and two duplicate witnesses, **49 required methods**. Current A34 ledger rows therefore number ten. [Scope](scope.json) preserves the original selection; [closure-map.json](closure-map.json) maps every selected finding and witness. Later Audit38 additions and already repaired Audit35 findings receive no repair credit.

## Changes

- GNU and LLD now preserve native/IR symbol chronology across COMMON ownership, hidden and weak references, conditional shared libraries, archive extraction, version scripts, explicit roots and wrapping.
- Script opening and replay preserve PROVIDE/ASSERT readiness and argument positions. Removed empty INSERT outputs keep their label addresses without moving BSS.
- COFF LTO keeps original selection order across restarts, retains the correct COMDAT and weak definitions, tombstones collected debug references, and preserves PE export exclusions and decorated names.
- Mach-O incremental state retains loader-visible weakness and original IR facts, recomputes provider strength and declines patches that require renewed LTO.
- GNU partial links classify constructor and ARM unwind sections correctly. PowerPC islands copy save/restore helper tails without depending on r2. Wasm no-GC debug references to discarded locals receive exact tombstones.

## Verification

[acceptance.json](acceptance.json) records the checked outcome:

- The fixed baseline reproduces all 49 required failures, with no skipped methods or setup failures.
- **74/74 methods pass in both debug and optimized profiles:** 49 selected witnesses and 25 preservation methods, 148 passing method executions. [Debug gate](debug-functional-gate.json) and [optimized gate](optimized-functional-gate.json) verify exact commands, artifact identities, raw log hashes and one-pass/zero-failure summaries.
- Focused unit and integration checks pass across **32 affected crates**; see [focused-crate-checks.json](focused-crate-checks.json).
- Original audit regression assertions and fixture bytes are unchanged. Separate harness copies change tool installation paths only. Genuine GNU2.44, LLVM/Clang19, GCC cross toolchains, MinGW GCC12/G++14, QEMU and Wine run the applicable cases. Additional path-only runs execute the optional GNU branches for FIXREGRESS15 and the original empty-INSERT fixture.
- The new unit fixtures were corrected for GNU quoted decorated-name syntax and the synthetic Wasm ctor prefix. Existing assertions were retained, and the Wasm test independently parses the exported body location and checks its exact bytes.

The debug CLI was built at `a7afe113f6`; its complete 3,880 production inputs are identical to qualified source `038c3387f4`, proved in [debug-production-equivalence.json](debug-production-equivalence.json). The standalone audit harnesses were built at `75540d91ed`; their source, exact path adaptations and identities are recorded separately. The optimized CLI was checked at the qualified source. This report does not claim that historical harnesses were rebuilt at that source.

[Raw functional evidence](functional-evidence/manifest.json) retains the baseline, rejected candidate, both passing profile runs, all focused-check attempts, SDK/build facts, exact adaptations and additional GNU oracles. Logs are losslessly compressed and verified against their original hashes. [Preparation rejections](preparation-rejections.json) preserve the wrapper-mode and cache-fixture corrections; none count as accepted measurements.

## Performance

**All 45 controls pass**, with three AB/BA/AB pairs per control and a strict paired-median parent-instruction increase below 1%. Every control's six output images are byte-identical, and its declared independent semantic oracles pass. There are 270 positive counted parent profiles, alongside retained zero-collection warm profiles.

| Qualification | Controls | Largest median increase |
|---|---:|---:|
| Original pipeline | 43 | +0.204750% |
| Actual replacement beside 1,000 untouched functions | 1 | +0.155380% |
| COMMON64/archive8192 | 1 | +0.158041% |
| All controls | **45** | **+0.204750%** |

See [performance-results.json](performance-results.json), [replacement results](counter44-results.json), [COMMON/archive results](counter45-results.json) and the frozen [performance-plan.json](performance-plan.json). The baseline remained fixed at `7aa9e89c49`; workload bytes, client arguments, oracle requirements, pair order and the 1% budget were retained. All counted attempts passed on the first candidate counter run.

The metric is **Callgrind parent Ir**, one thread, no fork and no tracing of child workers. This establishes the declared instruction budget on these controls; it does not establish elapsed-time or external LLVM/compiler-worker parity.

The cache-upgrade proof retains old wrong seed/NULL images and cache bytes, demonstrates an unforced new-binary rebuild to the correct layout, then verifies corrected NULL reuse. Native execution and the independent GNU oracle agree. Cache namespace v7 and layout proof21 invalidate stale facts; the proof does not attribute the repair to version changes alone.

Verified raw archives preserve traces, output images, cache snapshots, source/build identities and helper snapshots: [43-control archive](accepted-candidate3-final/raw-archive.json), [replacement archive](accepted-candidate3-counter44/raw-archive.json), [COMMON/archive archive](accepted-candidate3-counter45/raw-archive.json). [Final source guards](final-source-guard.json) cover all 3,870 baseline and 3,880 candidate production inputs, including native adapters and build resources. [RUNBOOK.md](RUNBOOK.md) documents reproduction. CI was not dispatched.


## Pushed-main closeout

All 46 repairs are pushed at `06c97906ed`. The [merged-source qualification](integration-96ad-2026-11-11/README.md) passes both 74-method profiles and all 45 performance controls against the same fixed baseline. Its largest paired-median parent-instruction increase is **0.658408%**, within the unchanged strict 1% budget; all six images match for every control. The initial qualification above remains a historical snapshot.
