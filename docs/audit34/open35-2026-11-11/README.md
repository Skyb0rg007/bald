> Raw audit artifacts referenced here are archived outside Git. See [archive retrieval](../ARTIFACTS.md).

# Original 35 audit findings — completed

All **35 selected findings** pass, together with **77 preservation methods**, in
both debug and optimized builds: **224 exact-method executions, no skips**.
Fourteen agents contributed to this batch. [Acceptance](acceptance.json) and
[the per-finding ledger](fix-ledger.json) identify the precise scope.

The validated production commit is **`7cf257e0adb8b227a14862995116fc939482f25e`**.
The fixed task-start baseline is **`cbab622c8ed521b86da8d028fe63faa9a92f1635`**;
the selected 35 were confirmed at `cdc006de084c090548f82a31e80f1d58ababcc90`.
The original full-suite harness bytes remain at the recorded historical cbab
commit, independently of the qualified production binary. Original assertions,
inline fixtures, expected results and measured workloads were preserved.

All **45 performance controls** pass their original strict per-control paired
median **parent-process Callgrind Ir increase <1%**, using three AB/BA/AB pairs.
All six outputs for each control are byte-identical and the independent oracles
pass. The largest increase is **0.224408%** (`lto512`). The safe replacement
control improves **15.094795%**, and COMMON/archive improves **3.585997%**.
External compiler/plugin workers and elapsed time are outside this instruction
claim. The baseline, input bytes, measured arguments, oracles and limits were
never rolled or weakened.

The earlier frozen attempt at `2a70f26451` failed only ICF at **+2.316197%**.
It is retained in [rejected-final-2a70](rejected-final-2a70/raw-archive.json),
including all 228 raw measured traces. The fix gates folded patch-metadata
construction on explicit `--incremental`; the ordinary symbol records remain.
The same ICF control then passes at **+0.026350%**. Genuine incremental ICF
replacement, compact relocations and folded constants also pass.

[Debug](debug-qualification.json) and
[optimized](optimized-qualification.json) gates verify all 112 original methods,
binary/artifact hashes, exact argv, raw logs and authentic SDK overrides.
Two GNU reference cases use genuine GCC13, and the CET case uses genuine
CET-enabled GCC14 startup files. Signed-package provenance and independent
matched-input GNU2.44 parity for genuine GCC13/GCC14 in both profiles are
retained. No property notes or expected results were fabricated.

[Focused validation](focused-validation.json) covers 206 test targets across 74
packages, using 332 completed target runs and conservative unchanged dependency
closure proofs for reused runs. The actual LTO-enabled independent-plugin ABI
test also passes, including positive/negative descriptor and failure-cleanup
cases. Eight additional optimized ELF/ICF/property/CREL/AArch64 routes pass.
The selected BSS marker proof reproduces the baseline bug, verifies the fix,
rejects stale caches and proves corrected NULL reuse. Zero-collection matched
warm and actual-replacement preflights precede every final frozen counter run.

Accepted [43-control evidence](accepted-final-7cf/raw-archive.json),
[control44](accepted-final-7cf-control44/raw-archive.json),
[control45](accepted-final-7cf-control45/raw-archive.json), and
[raw functional/unit/build/SDK/preflight evidence](validation-final-7cf/raw-archive.json)
are published as lossless, individually size-limited archive shards. Every
member was decompressed and its SHA256 and size verified; original paths are
mapped in the validation archive's layout.json. Private CLI and SDK package
binaries are represented by immutable hashes and reproducible build/package
receipts. The original raw data remain accessible in the execution workspace;
verified relocation receipts preserve their historical paths.

This report qualifies the exact `7cf` snapshot, not later incoming audit findings
or later unrelated upstream changes. Historical accepted open46/7aa evidence is
unchanged and is not this task's baseline. Repository crate-size, path-attribute
and wildcard-import checks pass. CI remains manual-only and was not dispatched.
[Preparation history](preparation-README.md) documents the inherited protocol.
