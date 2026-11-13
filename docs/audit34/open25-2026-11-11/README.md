> Raw audit artifacts referenced here are archived outside Git. See [archive retrieval](../ARTIFACTS.md).

# Original 25 findings: qualified source50

All **25 selected findings** pass at `50ca9c89dea6ec0e1bdab12146a9fcdae79f400f`.
Thirteen agents contributed. This report qualifies that exact source; later upstream
production changes require their own validation and are not source-equivalent by assertion.
The fixed task-start baseline remains `b2a585f2c796e052d0532d468a6ed53a03a2511e`.
Selection is pinned to the 25 confirmed IDs at `223b8073f40013f68dfb50854dcf211f314755b2`;
incoming audit42 findings are outside this selected set.

[The fix ledger](fix-ledger.json) maps each finding to its implementation, packages,
commits, focused checks and preservation risks. Changes cover GNU INSERT placement,
permissions and script/archive demand; GNU native/IR order and library binding;
LLVM visibility decoding; LLD wrappers and explicit exports; COFF COMDAT visibility;
guarded delay-load alignment; and PDB object provenance and path normalization.

## Validation

- [Debug](debug-qualification.json) and [optimized](optimized-qualification.json):
  **140 exact original methods in each profile**, comprising 25 selected and115 preservation,
  with no skips and guarded binary/artifact identities.
- [Focused coverage](focused-unit-coverage.json): **164 targets across58 packages**,
  149 reused only through complete source/dependency/fixture equivalence and15 freshly run.
  All152 targets accepted before upstream integration remain covered. Earlier compile
  failures remain diagnostics and never count as coverage.
- Ten extra optimized integration methods pass: four x86-64, two AArch64,
  two compact-relocation/folded-constant and two RISC-V runtime replacement routes.
- [Enabled plugin ABI](enabled-lto-abi-coverage.json): one actual feature-enabled test,
  with dependency-closure equivalence proved; a zero-test default-feature run is not used.
- [Repository checks](repository-checks.json): official crate-size check passes for1186
  first-party crates; path attributes, wildcard imports and workspace lint inheritance pass.
  CI remains manual-only and was not dispatched.

The44 original harnesses retain complete original suite bytes:34 files at cbab and10
at223, recorded in [the manifest](canonical-harness-source-manifest.json). Production
CLI identities are separate. Assertions, fixtures, expected values and compiler/linker
flags are unchanged. Installation adapters use genuine tools/sysroots; three GNU cases
use signed-package GCC13 and one prior CET case uses CET-enabled GCC14 startup files.

## Performance

[All45 controls pass](performance45-results.json), preserving every inherited workload,
input, measured argv/cwd and independent oracle. Each uses three AB/BA/AB pairs, six
byte-identical outputs, and a paired median parent-process Callgrind Ir increase strictly
below1%. The maximum is **+0.903995%** (`geometry-empty-positional`). Actual safe
replacement beside1000 untouched functions is **+0.064748%**; COMMON64 with8192 unrelated
archive symbols is **+0.114002%**. Compiler/plugin child-worker instructions and elapsed
time are outside this claim. There were no rejected counter attempts in this qualification.

The clean baseline binary is SHA256 `5b3ff7edc661beee48a188267e5324b2330e483b36aa6eede8f0cb9635120bfe`;
its3921 production inputs are preserved independently of the producer prefix. Candidate
optimized SHA256 is `f60cd78e23dfd101d11dbbbccbf49d56ad4d23044777904b625d46459df23152`.
Both full profile gates, all45 fresh baseline/matched preflights, exact source/helper/input
hashes and the selected stale-cache upgrade proof passed before counters. Source and
identities stayed frozen throughout serial measurement. The cache witness proves baseline
cold/seed/NULL wrong, candidate cold fixed, stale rejection and corrected NULL reuse.

## Retained evidence and rejected preparation

[Supporting evidence](supporting-evidence/manifest.json) losslessly retains1283 entries,
including original method logs, clean baseline failures, focused logs, compiler JSONL,
ABI/RISC adapters and all preparation attempts. Every decompressed hash and size was
verified; originals remain. The three accepted archive directories retain all270 collected
traces, zero-collection preparation traces, output images, per-arm proofs and raw reports.
See their manifests for reconstruction; shards are below10MiB.

The earlier `ea1a82c1…` baseline is invalid: shared Cargo artifacts from a mutable-root
build were reused under the producer prefix. Its unexpected pass was not an upstream
fix. [That attempt is retained](rejected-baseline-cache-contamination/rejection.json).
Recovery rebuilt the same b2 source after guarded cleanup, proving1172 first-party
artifacts freshly compiled under the actual prefix. No source baseline or budget changed.

[An initial unmeasured cache geometry failure](rejected-cache-geometry-noncongruent-data-load/rejection.json)
is retained. Padding only that new witness's text to a page preserved its strict GNU0/
baseline1 oracle. The first COMMON preflight used a non-executable copied wrapper and
was rejected; restoring its original executable mode made the genuine wrapper/PID/oracle
check pass. All failed and corrected preparation evidence is archived. These corrections
did not change any of the45 measured kernels or relax an oracle.
