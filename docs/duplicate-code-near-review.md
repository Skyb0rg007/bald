# Near-duplicate review

This review is **in progress**. Of the **813** pairs in the resumed baseline,
**91** have decisions: **7 refactored**, **4 partially refactored**, and
**80 retained**. **722 pairs remain pending**. The
[per-finding ledger](duplicate-code-near-review.json) preserves all baseline
locations and stable `N001`–`N813` IDs, including the pending rows.

The baseline uses the pinned jscpd 5.4.1 near configuration on `5c1861160`.
The latest scan on `ba9e06676` reports **799 pairs**: 3 exact, 758 renamed,
and 38 similar. It reports 18,632 matching lines, down from 18,990. These
counts describe overlapping candidate pairs, rather than independent functions
or confirmed defects. Removing or shortening a block can change nearby matches.
No thresholds, exclusions, or suppression annotations were changed.

## Implemented batches

| Commit | Shared behavior |
| --- | --- |
| `6f8a74565` | Fixed-width no-op padding for SH, s390x, m68k and SPARC; empty/one/many inline storage for ordinary and exception Mach-O unwind records |
| `ccc93eb86` | Script-fuzzer runtime checker generation, preflight, case orchestration and coverage reporting |
| `e353e29c1` | Linker-command setup at eleven ELF script test sites and RISC-V attribute assembly in five fixtures |
| `8f5e8d000` | Diagnostic benchmark command construction across CPU, perf and standings runners |
| `ba9e06676` | LoongArch GOT and initial-exec slot-address instruction encoding |

Together these batches remove **203 net lines across 11 files**. The LoongArch
code retains the distinction between ordinary and TP-offset slots and between
their paired relocation kinds. The benchmark helper preserves command prefixes,
thread-option spelling, entry flags and the final output override. Script test
matrices and assertions remain at their original call sites. The two semantic
fuzzers retain their separate additive and replacement layout models.

The ledger marks four ELF script matches as partially refactored: their repeated
setup is now shared, while their different scripts, section metadata and
assertions remain explicit.

## Retained cases

- 49 pairs consist entirely of integer constant declarations in distinct ABI,
  object-format or demangler namespaces. Normalizing names and values removes
  the distinctions that those declarations express.
- Five complete import-block pairs contain no runtime behavior. The repository
  requires explicit imports and forbids wildcard imports and re-exports.
- Five pairs involve independent legacy Wasm test oracles. Sharing production
  parsing with those references would weaken their differential checks.
- Other reviewed pairs include distinct binary-layout records and typed IDs,
  architecture relocation-name tables and policy sets, thin wrappers already
  calling shared implementations, signed versus unsigned LEB decoding, and TLS
  tests with different compiler modes and assertions. Each has a reason in the
  ledger.

The remaining candidates, including unreviewed test and fuzzer matches, remain
visible in the scanner and pending in the ledger. The separate
[exact-match audit](duplicate-code-exact-review.md) is complete; its final scan
still reports the same **18 intentional matches / 437 matching lines**.

## Validation

- All **143 ELF linker-script semantic tests** passed with the GNU ld 2.42
  reference. GNU RISC-V binutils 2.42 were then added to the environment and all
  **five affected attribute tests** passed again, executing their assembly and
  linking matrices instead of taking their tool-availability returns.
- **20 Mach-O ICF/dynamic integration tests** passed. Platform-dependent runtime
  cases retain their existing availability checks.
- The seven-test LoongArch branch suite passed. QEMU 10.0.13 executed the
  absolute/relative/GOT address program and observed its expected exit code 42.
  The loader test retains its existing missing-sysroot return. The separate
  LoongArch32/64 suites require unavailable cross toolchains and retain their
  existing skips.
- A synthetic field comparison against **clang/LLD 22.1.8** matched all **16 GOT
  and initial-exec relocation forms** across eight near/far address and addend
  combinations. The recorded probe is in the results directory below.
- Both script fuzzers passed live seed-42 smoke runs: **92 replacement** and
  **60 additive cases**. Files from **256 generated cases**, including manifests,
  C fixture inputs and checker sources, and their resulting random-generator
  states were byte-identical before and after the refactor.
- Eighteen benchmark command combinations preserved prefixes, thread flags,
  entry flags and output ordering. Python fuzz-support and benchmark-execution
  suites passed **5** and **10** tests; the scanner determinism/fixture test passed.
- Workspace Clippy passed with all targets/features and warnings denied. The
  fuzz workspace passed a locked all-target Cargo check. Rust formatting,
  crate-size, path-attribute, wildcard-import and whitespace checks passed.

Logs, baseline/final scan records and the raw-field probe are retained under
[`scripts/results/duplicate-code-near-review-2026-10-18`](../scripts/results/duplicate-code-near-review-2026-10-18/).
Local Cargo checks used the cleanup target directory and disabled incremental
compilation/debug information. Integration runs used the no-fork, single-worker
linker adapter so this container's non-reaping PID 1 did not accumulate linker
teardown children.

Reproduce the scans from a checkout with the locked scanner installed:

```sh
python3 scripts/check-duplicates.py --mode all
```
