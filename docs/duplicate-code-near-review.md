# Near-duplicate review

All **813 baseline pairs are reviewed**, including the **722** that were pending
when this sweep resumed. There are **39 refactored**, **176 partially refactored**,
**598 retained**, and **zero pending** findings. The
[per-finding ledger](duplicate-code-near-review.json) preserves the original
locations and stable `N001`–`N813` IDs, with reasons, implementation commits and
review evidence. Partially refactored pairs retain different semantic inputs,
policies or expected results after their shared mechanics have been extracted.

The baseline is the pinned jscpd 5.4.1 near configuration on `5c1861160`.
The prior scan on `ba9e06676` had **799 pairs / 18,632 matching lines**.
This sweep reduced that to **716 pairs / 16,752 matching lines** before
integrating concurrent main changes. The integrated scan on `1a5c4d3b3` has
**718 pairs / 16,780 matching lines**: 3 exact, 679 renamed and 36 similar.
The separate exact scan still reports **18 intentional matches / 437 lines**.
No thresholds, exclusions or suppressions changed.

These counts describe overlapping candidate pairs, not independent functions
or confirmed defects. Normalization matches different literal/ABI tables and
shifts windows within a table. New scans also reflect incoming work and changed
match boundaries; completing the baseline audit does not mean every scanner
candidate should disappear.

## Implemented batches

| Commit | Shared behavior |
| --- | --- |
| `6f8a74565` | Fixed-width architecture padding and inline Mach-O unwind storage |
| `ccc93eb86` | Script-fuzzer checker generation, preflight and case orchestration |
| `e353e29c1` | ELF script commands and RISC-V attribute assembly |
| `8f5e8d000` | Diagnostic benchmark command construction |
| `ba9e06676` | LoongArch GOT and initial-exec slot-address encoding |
| `d4283b84e` | Validated/canonical fold-map caches, Mach-O dependency closure, PDB hash-stream sealing, cache-note paths, dynamic string-table checks and ELF version-chain traversal |
| `7c8f855a2` | Fuzzer startup/crash preservation/coverage, incremental Python process/assembly helpers, benchmark output verification, archive freshness and PGO option parsing |
| `a5574d6b9` | Emscripten linker overlays and Apple tool lookup |
| `1a5c4d3b3` | COFF fuzz traversal, Wasm global/tag values, PPC32 stub prefixes, graph section identities, AArch64 load/store relocation checks and shared regression-test plumbing |

The four completion batches change **111 files**, removing **520 net lines**,
including the added regression coverage and failure-investigation notes.
The completion review resolves another **32 pairs fully** and **172 partially**;
**518** are retained with recorded reasons.

The test sweep consolidates **99 native runtime preflights** (libc and
interpreter checks) into 98 calls to one helper, **62 reference-snapshot comparisons**, twelve incremental planning
link/cache closures, assembly and counter readers, ELF section dump decoding,
PE import-library comparisons, Mach-O import commands and ICF options, archive
and unaligned Mach-O fixture builders, demangler mutation RNGs and PE warning
fixtures. It preserves the different programs, edit sequences and assertions.

The process helpers explicitly retain differences uncovered during validation:
PE32 SafeSEH assembly metadata, stderr-only versus stdout/stderr results,
timeouts, cache environment, object suffixes and write-if-unchanged assembly.
One thousand Mach-O mutation outputs and random-generator states, and 68 PGO
response content keys/input sets, match their pre-refactor implementations.

## Retained cases

The resumed queue was inspected as 219 declaration-only pairs, 153 production
or in-crate test pairs, 320 integration/test-support pairs and 30 script pairs.
Each decision has its own baseline locations and rationale; the resumed rows
also record context/declaration information and both source-span fingerprints.

Retained cases include explicit ABI constants, typed IDs and field layouts,
architecture opcode/relocation mappings, imports required by AGENTS.md,
hardware-specific instruction paths, thin adapters already using a common
implementation, and independent expected-output oracles. Test fixture programs
and matrices stay explicit where their data expresses different contracts.
Small typed byte primitives and case-specific assertions are retained where a
new cross-crate abstraction would add plumbing without sharing an algorithm.

The audit does not share expected output with the production code that produces
it. For example, the dependency-report header stays literal in its test oracle,
and target-specific instruction encodings and layout expectations remain
independent of the production parsers/encoders.

## Validation

- The completion run covers **830 tests across 32 changed native integration
  targets**, including all **143 ELF linker-script semantic tests**, PE/Mach-O relinking, PDB/export
  readers, AArch64 checked fields, archive selection and incremental planning.
  The loader and large-output suites were rerun successfully after the fixture
  and environment corrections described below.
- The complete Wasm Python suite reports **295 tests: 283 passed, 12 skipped**
  by its existing platform/tool availability checks.
- Incremental Python PE32, PE-symbol and Mach-O-slot suites pass **11**, **5**
  and **5** tests. The two large Wasm staging cases also passed separately.
- Focused Rust unit/parser suites pass, including invalid fold-cache fallback,
  canonical saved ordering, PPC32 instruction bytes, graph updates, archive
  fixtures, demangler corpora, unmapping and output-digest contracts.
- All ten changed mutation/semantic fuzzers pass live seed-42 smoke runs.
  Python fuzz-support and benchmark-execution suites pass **6** and **11** tests.
  Direct/partial Emscripten overlays and xcrun argument handling pass isolated
  checks; complete Emscripten/macOS SDK runtime tests require unavailable SDKs.
- The final incoming ICF prefilter change passes its unit and ELF GC/ICF
  integration checks; the integrated PE gate passes **187 native tests**, **11
  PE32 tests** and **17 canonical-binding tests**.
- Workspace Clippy passes with all targets/features and warnings denied.
  The locked fuzz workspace, Rust formatting, crate-size, path-attribute,
  wildcard-import and whitespace checks pass. Scanner fixture/determinism
  tests pass without modifying the scan configuration.

The expanded test run exposed three fixture assumptions: a segment-merging test
without read-only data, an executable script based at zero, and a loader fixture
without a non-executable stack declaration. They are corrected, with origins and
reproduction evidence in the [failure investigation](failure-triage-2026-10-18.md).
Two streamed-build-ID tests exhausted the separate `/tmp` filesystem; both pass
with a workspace-backed `TMPDIR` and one test thread, without linker changes.

Existing cross-toolchain and native platform availability checks remain. A Rust
test's success can include its documented early return when a toolchain/sysroot
is absent. Native integration runs use a stable no-fork linker adapter in this
container; Cargo uses the cleanup target with incremental compilation and debug
information disabled.

Completion scan records and validation logs are in
[`scripts/results/duplicate-code-near-review-2026-10-18/completion`](../scripts/results/duplicate-code-near-review-2026-10-18/completion/).
Earlier batch evidence remains in the parent results directory.

```sh
python3 scripts/check-duplicates.py --mode all
python3 scripts/test-check-duplicates.py
```
