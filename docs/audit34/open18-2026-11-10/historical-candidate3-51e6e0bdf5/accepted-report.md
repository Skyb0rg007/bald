# Selected 18 findings: repairs and verification

The 18 findings selected at `6ad4a6bbe8d7af60e85bc6579f9d48a99f9cf1ce` reproduce on the fixed repair baseline `4b63f534c69696ee53a8a23912b16cf40cb63f68` and pass on debug and optimized candidate `51e6e0bdf5266c6bb1234af88fa24b0937ae5246`. The result combines this batch with upstream commits `e33b07e978`, `fab3c07a29` and `e84864302d`. Ten distinct specialists contributed implementation, independent source/benchmark reviews and evidence work; root integrated and qualified the snapshot. All 45 performance controls pass their strict per-control instruction budget, with a worst paired median increase of **+0.502171%**.

| Finding | Repaired behavior |
|---|---|
| INCRRUN-01 | Newly defined names cannot leave unchanged zero-bound weak references stale; cached name hashes keep the proof selective. |
| INCRRUN-02 | Edits cannot free storage still named by an IRELATIVE resolver. A lazy sorted resolver index avoids repeated full relocation scans. |
| INCRRUN-03 | Text-bound proofs include `__etext`, for both changed and unchanged readers, while independent data/BSS-bound edits retain safe replacement. |
| INCRRUN-04 | A migrated function owns only its actual five/nine-byte thunk, preventing later patches from freeing neighboring live code. |
| INCRRUN-05/06 | New or newly visible executable definitions trigger the export/interposition proof for DSO definitions as well as imports. |
| GCCLTORES-02..06 | Preserve GNU library/COMMON chronology, IR visibility, archive extraction after internalization, merged visibility, and IR-versus-native dependency strength. Settled COMMON extraction facts come from an existing resolution pass. |
| FIXREGRESS14-01 | COFF LTO keeps the latest equal weak IR definition, including native inline-copy neighbors. |
| LLDINSERT2-02 / SCRIPTRUN-05 | Replay INSERT alignment with LLD's segment permission policy; settle GNU immediate-binding RELRO layouts with leading body alignment. |
| TEXTRELRUN-01/02 | Retain i386 local TLS GOT-address text fixups; give the zero-valued hidden load-bias anchor a name without shifting ordinary dynamic-symbol indices. |
| AArch64 far empty-section GOT target / GNU empty orphan marker | Include address-bearing zero-size sections in reach decisions; retain `--section-start` addresses for symbols in omitted empty output sections. |

Both profiles pass all 18 selected methods and 348 positive preservation methods: 315 existing methods and 33 expanded neighbors. The same three pre-existing `ifunc_order` assertions remain separately recorded, including their actual failure reasons; they are not counted as passing preservation. All 213 focused package tests pass. The manual dynamic-symbol proof contributes 264 real runtime executions and 396 independent ELF checks across both profiles, covering GNU consumers, all hash styles, PPC instruction halves, SPARC registers, real weak COPY aliases, 4,096-export dense/hash paths, and an actual user export named `.bald.load_bias`. Fixture bytes match between profiles. Ten additional COMMON/extraction comparisons pass in each profile; nine further LTO chronology cases have eight exact GNU matches and one unchanged baseline divergence.

The two original fixture limitations are explicit. Under the installed GCC, INCRRUN-03's original loop growth hits an unrelated alignment fallback; the original case remains, and a deterministic 128-NOP growth neighbor proves actual baseline replacement with code above `__etext` and the candidate's intended boundary fallback. SCRIPTRUN-05's lazy case already passes with this libc; it remains alongside an explicit `-z now` case that reproduces the settling failure and matches GNU after the repair. The i386 harness uses the installed private loader/emulator without changing its runtime assertions, and retains upstream's exact relocation-count checks. The initial globally cache-disabled reproduction attempt is preserved and rejected as verification.

Replacement-state v9, input-cache namespace v5, and built-in layout proof v19 invalidate incompatible old proofs. A selected empty-orphan fixture independently matches GNU: old fresh/seed/null links retain pointer zero and exit 1; the candidate rebuilds to pointer `0x20000000`, exits 0, and then proves correct null reuse. The accepted five phases have exits `[0,1,1,0,0]` and null flags `[false,false,true,false,true]`, with every retained cache snapshot verified.

All 45 controls pass three AB/BA/AB pairs with byte-identical baseline/candidate outputs and independent correctness oracles. Every paired median increase is strictly below +1%:

| Controls | Workloads | Paired median instruction change |
|---|---:|---:|
| Inherited suite | 43 | worst +0.071441% (`pe-commons512`) |
| Safe new-definition replacement | 1 | +0.502171% |
| COMMON-heavy archive link | 1 | -1.640884% |

[All 45 results](all45-performance-results.json) bind the unchanged [inherited 43 result](performance-results.json) and the two separate supplemental reports. The incremental control requires actual replacement beside 1,000 unchanged functions. The COMMON control checks all 64 values and proves 64 colliding and 8,192 unrelated symbols remain unextracted. The 270 collected traces exclude separately retained zero-collection warm-ups. Instrumentation covers the linker parent, not external compiler/LLVMgold workers; it does not establish elapsed-time or whole-worker parity.

The first supplemental incremental counter attempt was blocked before any candidate comparison: the Valgrind wrapper appends `/usr/lib/debug` to `LD_LIBRARY_PATH`, so native warm-up and profiled execution correctly had different command identities. Their cached executable identities were equal. The old report, raw baseline trace, frozen helpers/metadata and a separate diagnostic clarification are retained. Matching zero-collection profiler warm-ups now establish the intended cache paths before collected runs. The inherited warm controls received the same setup correction without changing inputs, measured client arguments, pairs, oracles, or budgets.

Build receipts bind all 3,858 baseline and 3,859 candidate production inputs, including the 50-path production delta, to Git blobs and both source trees. The optimized builds use the same Rust 1.99.0 `ci-test` profile, default features, optimization level 3, 16 codegen units, LTO off, debug information off and incremental compilation off. Extra functional prerequisites use authenticated user-owned GCC 14 cross SDKs and LLVM 19; frozen inherited counters keep their original LLVM 18 environment. No CI workflow was dispatched.

Scope remains the original 18. LLDINSERT2-01, GCCLTORES-01 and the ordinary far-GOT script case were already repaired before selection and are excluded. New audit additions are preserved without being claimed as repaired. A native COMMON after an early IR input still has the baseline `0 42` versus GNU `7 42`; the separate large COPY-alias static-symbol spelling issue is also proven on the original baseline. Both are outside this count. This report does not claim zero open bugs on later main.

The [validation summary](validation-summary.json), [debug gate](functional-debug.json), [optimized gate](functional-optimized.json), [baseline reproductions](baseline-selected-findings.json), [cache-upgrade result](cache-upgrade-results.json), and [evidence index](evidence-index.json) provide the acceptance records. Raw archives are verified member by member and preserve original byte content, including whitespace, rejected attempts and fixture inputs; [restoration guidance](archive-restoration.md) explains their logical paths. CLI and SDK binaries are not copied into the functional archive. The compact, declared measurement input objects/archives remain part of this report and are listed in their frozen plans.

Verification is bound to the named `51e6e0bdf5266c6bb1234af88fa24b0937ae5246` source snapshot. Subsequent independently advancing main commits are outside this frozen qualification and must be recorded separately at publication; this report does not claim to qualify their new code.
