> Raw audit artifacts referenced here are archived outside Git. See [archive retrieval](../ARTIFACTS.md).

# Selected 18 findings: repairs and verification

The original 18 findings selected at `6ad4a6bbe8d7af60e85bc6579f9d48a99f9cf1ce` reproduce on the fixed baseline `4b63f534c69696ee53a8a23912b16cf40cb63f68`. They pass in both debug and optimized builds of `cbddef8161ed09687366cd9481ec0475ad531bf4`, the exact source snapshot for this qualification. This combines batch work with independently implemented upstream repairs and preserves the newer incremental-link features. At least ten distinct specialists contributed implementation, independent reviews and evidence work.


| Finding | Verified behavior |
|---|---|
| INCRRUN-01 | New definitions cannot leave unchanged zero-bound weak references stale; safe private definitions still permit replacement. |
| INCRRUN-02 | Dropping an IFUNC cannot free code still named by its IRELATIVE resolver. |
| INCRRUN-03 | An unchanged `__etext` reader prevents replacement that would move code above its recorded bound. |
| INCRRUN-04 | Donated functions retain correct ownership through later donor, receiver and unrelated edits. |
| INCRRUN-05/06 | New or newly visible executable definitions preserve interposition against shared-library definitions. |
| GCCLTORES-02..06 | GNU library/COMMON chronology, merged IR visibility, archive extraction after internalization, and IR/native dependency strength agree with GNU. |
| FIXREGRESS14-01 | COFF LTO keeps LLD's latest equal weak IR definition, including native inline-copy neighbors. |
| LLDINSERT2-02 / SCRIPTRUN-05 | INSERT alignment follows the selected linker policy, including GNU immediate-binding RELRO layouts with leading body alignment. |
| TEXTRELRUN-01/02 | i386 local TLS GOT-address text fixups remain correct; a named zero-valued hidden load-bias anchor keeps ordinary dynamic-symbol indices stable. |
| AArch64 far empty-section GOT target / GNU empty orphan marker | Reach decisions include address-bearing zero-size sections, and symbols retain explicit addresses in omitted empty output sections. |

Each profile passes all 18 selected methods and **452 positive preservation methods**: 315 existing checks and 137 expanded checks. The full expanded plan attempts 138 methods. Its remaining method is retained as a separately classified invalid fixture: it moves the only `.data` input into `.mine`, then requests `INSERT AFTER .data` when that anchor no longer exists. GNU ld 2.44 and the original baseline reject it with the same `.data not found for insert` error. The same three historical `ifunc_order` assertions also remain separately recorded. None of these four methods is counted as a pass, and their complete failure signatures are checked. All **224 focused package tests** pass, including unit and integration executables.

The original INCRRUN-03 loop case remains alongside deterministic 128-NOP growth: the installed compiler makes the original growth take a different alignment fallback, while the added case proves the reported `__etext` defect and its intended fallback. SCRIPTRUN-05 retains its lazy case and adds `-z now`, which exposes the settling failure with the installed libc. The i386 harness uses the installed private loader/emulator and retains its exact relocation-count and runtime assertions. Broader tests that embed the build-time linker path use a controlled alias bound to the same private binary as each profile; its canonical target and hash are recorded before and after execution.

Input-cache namespace v6 and built-in layout proof v20 invalidate incompatible output and geometry proofs. State v13 retains upstream's dynamic-table fields and invalidates states recorded before lazy arena allocation. Both final profiles upgrade genuine v9 and v12 replacements safely through a cold rebuild, then prove actual v13 replacement, matching-header rejection of v12/v11/v10/v9 formats, correct fallback runtimes and subsequent null reuse: **60 state-upgrade phases** in total. Another **12 native phases** place constants before and after dynamic tables, add/drop/re-add exports and `puts` imports, and check every byte of live constants and loader-table separation through actual replacements. These proofs perform **112 real native runtimes**, compare GNU/full-cold results, and retain rejected setup attempts separately. The selected empty-orphan cache proof also matches GNU: the old implementation retains pointer zero and exits 1; the final candidate rebuilds to `0x20000000`, exits 0, then reuses the corrected result.

All 45 unchanged controls pass, with a worst paired median instruction increase of **+0.898205%**. Each uses three AB/BA/AB pairs, byte-identical baseline/candidate outputs and independent correctness oracles, with a strict paired-median instruction-increase budget below +1%.

| Controls | Workloads | Paired median instruction change |
|---|---:|---:|
| Inherited suite | 43 | worst +0.118949% (`macho-objc-arm64`) |
| Safe new-definition replacement | 1 | +0.898205% |
| COMMON-heavy archive link | 1 | -1.349550% |

[All 45 results](all45-performance-results.json) bind the inherited suite and both supplemental reports to the exact C7 source and binary. The incremental control requires actual replacement beside 1,000 unchanged functions. The COMMON control checks all 64 values and proves that 64 colliding and 8,192 unrelated symbols remain unextracted. A private replacement no longer reserves arenas for unchanged dynamic tables, preserving its prior geometry and avoiding unnecessary zero-filled storage. Matching zero-collection profiler warm-ups establish the intended cache path before measured warm-cache runs. Instrumentation covers the linker parent; it does not establish elapsed-time or external compiler-worker parity.

Build receipts and the full source guard bind all 3,858 baseline and 3,869 candidate production inputs, including the 114-path production delta, to Git blobs in both source trees. All 1,167 first-party crates pass the source-size check; formatting, module-layout, wildcard-import and workspace-lint policy checks pass. The optimized builds use Rust 1.99.0, the same `ci-test` profile, default features, optimization level 3, 16 codegen units, LTO off, debug information off and incremental compilation off. Extra functional checks use authenticated GCC 14 cross SDKs and LLVM 19; inherited counters retain their original LLVM 18 environment. No CI workflow was dispatched.

Earlier accepted C3 evidence is immutable in [its historical snapshot](historical-candidate3-51e6e0bdf5/README.md), including its own all-45 performance results, 264 additional dynamic-symbol runtimes and 396 ELF checks. Those measurements remain attributed to C3. Intermediate C4/C5/C6 builds, failed prerequisite attempts and the initially mismatched profiler warm-up are preserved as diagnostic history and are not final C7 qualification. The [C6 snapshot](historical-candidate6-e1ce006f19/README.md) records the blocked eager-allocation byte-equality check before any collected comparison.

The [validation summary](validation-summary.json), [debug gate](functional-debug.json), [optimized gate](functional-optimized.json), [baseline reproductions](baseline-selected-findings.json), [cache-upgrade result](cache-upgrade-results.json), and [evidence index](evidence-index.json) provide the final records. Raw archives preserve original bytes, logs, rejected attempts and fixture inputs; [restoration guidance](archive-restoration.md) describes their logical paths. CLI and SDK binaries are excluded from the functional archive. The compact declared measurement objects and archives are retained and hashed in their plans.

Scope remains the original 18. Already repaired LLDINSERT2-01, GCCLTORES-01 and the ordinary far-GOT script case are excluded. Later audit additions are preserved without repair credit. Qualification belongs to the named C7 snapshot; later independently advancing main commits are outside its measurements. This report does not claim zero open bugs on later main.

The later source integration `2fa72bcbbde20eebefa74a4ed44965ca562ee9e0` preserves all 13 repair paths byte for byte and retains four additional upstream production inputs unchanged. Its separate debug rerun passes all 18 selected regressions, and 15 EH checks pass. The [integration guard](postqualification-integration.json) records this boundary; the 45 performance comparisons qualify `cbddef8161ed09687366cd9481ec0475ad531bf4` alone.
