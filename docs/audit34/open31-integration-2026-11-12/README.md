> Raw audit artifacts referenced here are archived outside Git. See [archive retrieval](../ARTIFACTS.md).

This report covers repairs for the 31 selected Audit42/43 findings, qualified at merged production source 28d38d8f293f5acab434b02239ec381c2983bab4 against the separate integration baseline 994a7c0c317fd0544a233468e21514c27c2b27c8.

The fixes preserve GNU LTO COMMON, archive-claim order and as-needed library resolution; correct ELF versioned and hidden-symbol resolution; retain Mach-O weak IR and COFF optional-include definitions through LTO; handle WebAssembly section-bound exports correctly; and repair zero-size linker-script marker and orphan placement. [scope.json](scope.json) lists the exact 31 findings. Audit44/45 findings and other findings outside that selection are not claimed repaired.

The original task baseline e1da8ffbc22711df50b282ed4226bdfb35978d68 remains intact. Correctness evidence for source 82ee9482834e5d8c1e6340613adfdabb4dc8068e and eight diagnostic performance controls remain [separate functional/diagnostic history](../open31-2026-11-12/README.md), with no claim for the full set of 45 controls. Upstream incremental-unwind fixes and an Audit45 test required a merge and this separate integration comparison of fresh baseline 994 against merged source 28d. This report does not roll or overwrite the E1 baseline.

Both fresh candidate profiles pass all 173 original exact methods: 31 selected findings and 142 preservation methods per profile. The 52 complete original suites retain their assertions, fixtures and flags. [canonical-harness-source-manifest.json](canonical-harness-source-manifest.json) records each suite's source commit and byte hash, including the original cbab622c, 223b8073 and 5fa9ca99 provenance. Installation-path adapters and actual harness/build/runtime identities are recorded separately.

Current helper coverage is complete and normalized:

| Evidence | Actual count |
| --- | ---: |
| Planned and completed helper targets | 1,126 |
| Targets with executed passing tests | 734 |
| Empty test targets, disclosed separately | 391 |
| Standalone harness=false program | 1 |
| Passed outer test cases | 2,202 |
| Ignored test cases, disclosed separately | 8 |
| Enabled independent plugin ABI test | 1 passed |
| Verified custom-program JSON cases | 28 |

The locale test's asserted self-executed child also succeeds. Its child summary is retained separately; the outer result counts once. The custom allocation program has no libtest summary: its real assertions, zero exit status and all 28 JSON cases are verified without inventing a test count. The original classifier reports, raw logs and normalization provenance remain retained.

Six explicitly hashed helper-test maintenance files accompany this qualification. They preserve the original assertions and remain outside the 52 canonical audit suites:

| Helper-test file | Maintenance |
| --- | --- |
| crates/bald-gc-unwind/tests/conditional.rs | Accept the callback's source and target arguments while preserving target marking. |
| crates/bald-layout-dyn-inputs/tests/weak_zero.rs | Supply the explicit data_only policy used by the existing expectations. |
| crates/bald-macho-input/tests/relocation_bounds.rs | Add LC_ID_DYLIB to the minimal legacy-parser fixture while retaining the leading non-NUL string-table test. |
| crates/bald-macho/tests/linking_regressions.rs | Terminate TAPI documents and use the public child-library identity required by the existing child-binding assertion. |
| crates/bald-pe-write-exports/tests/lto_weak.rs | Construct the genuine private codegen weak fallback instead of an ordinary alias. |
| crates/bald-pe-write-exports/tests/reference/mod.rs | Use LLD's DLL-name-first serializer for the MSVC reference layout; preserve merge-policy comparisons. |

Fresh994/28d and genuine LLD23 reference evidence validates these fixture and oracle contracts. The ten complete dylib-parser dependency package trees are identical between the integration baseline and qualified source. The minimal nlist control documents the legacy parser contract; it does not claim acceptance as a complete LLD-linkable image. [helper-fixture-maintenance-declaration.json](helper-fixture-maintenance-declaration.json) records the exact six patches and hashes.

The performance plan retains all 45 workload kernels, input bytes, flags, working directories, client arguments and byte/oracle requirements. Acceptance requires three paired AB/BA/AB measurements for every control, totaling 270 measured parent-process Callgrind Ir traces, with a strict median instruction increase below 1% for every control. Compiler/plugin child-worker instructions and elapsed time are outside that claim.

All 45 controls passed, with 270 positive measured parent Ir traces. Every output passed the prescribed byte equality and independent oracle checks. The largest paired median increase was **0.48293081247665626%**, on `elf-unique2048-cached`, below the strict 1% budget. The [recomputed results](qualified-28d-final-evidence/performance45-results.json) and [completed evidence importer](qualified-28d-final-evidence/final-evidence.json) bind these results to source 28d and baseline 994.

Earlier diagnostics do not substitute for the complete result across 45 controls. Rejected, interrupted and earlier attempts remain retained, with their actual outcomes and raw evidence.

The complete qualification applies to the exact production inputs of 28d38d8f293f5acab434b02239ec381c2983bab4. A late upstream production change required the separate merged-source check at b4c10080bc8994e2cc1dd1b536575b5b09e214b4. Its only production changes are Cargo.lock, the bald-elf-replace manifest and its in-place dynamic-relocation table writer. All 49 non-lock production paths of these audit fixes remain identical.

The [late-main report](late-main/README.md) records a fresh optimized build, 43 passing original exact methods (all 31 selected findings plus replacement-suite preservation cases), and a separate six-trace incremental control against qualified 28d. That affected-path comparison passed at +0.019842846853102003% median parent instructions, with identical output bytes and all independent body/runtime/GNU oracles. It does not claim that all 45 controls or both 173-method profiles were rerun at b4c. Later tests-only upstream additions do not change those production hashes. [The publication boundary](late-main/publication-boundary.json) verifies the final production identity and canonical-source preservation.

Lossless archives retain all accepted raw measurements, focused-test logs and normalization evidence. The [prior-attempt history](retained-attempt-history/raw-archive.json) preserves rejected runs, prerequisite failures and the rejected root-prefix follow-up build; those records receive no acceptance credit. CI was neither dispatched nor rerun.
