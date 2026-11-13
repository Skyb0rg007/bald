> Raw audit artifacts referenced here are archived outside Git. See [archive retrieval](../ARTIFACTS.md).

# Original25 findings: final qualification

All **25 selected findings** pass at 4b65180d3cb190e510a8232546bcac4f2759c16f. Thirteen agents contributed.
The fixed task-start baseline remains b2a585f2c796e052d0532d468a6ed53a03a2511e.
Selection remains exactly25 confirmed IDs at223; incoming audit42 findings are not
added to the count. [The ledger](fix-ledger.json) maps every finding to its fix,
packages, commits and preservation risks.

## Results

- [Debug](debug-qualification.json) and [optimized](optimized-qualification.json):
  **140 exact original methods per profile**, comprising25 selected and115 preservation,
  zero failures/skips, with before/after binary and artifact guards.
- [Focused coverage](focused-unit-coverage.json): **169 targets across63 packages**;
  161 reused through complete conservative source/dependency/fixture equivalence
  and8 freshly run for the final performance fix. All prior169 targets remain required.
- Fourteen extra optimized methods pass: four upstream incremental checks, four x86-64,
  two AArch64, two compact-relocation/folded-constant and two RISC-V runtime methods.
- [Enabled ABI](enabled-lto-abi-coverage.json): one actual enabled independent-plugin
  test, reused only through verified full dependency closure; zero-test default targets
  do not substitute for that execution.
- [Large COMMON witness](large-common-correctness.json):17000 ordinary and64 TLS
  definitions match baseline bytes at one/four threads, with genuine GNU metadata
  and runtime oracles. This supplemental correctness witness is unmeasured.
- Official crate-size1186, path-attribute and wildcard-import checks pass.
  CI remains manual-only; no workflow was dispatched.

[All45 performance controls pass](performance45-results.json), each with three
AB/BA/AB pairs, six byte-identical outputs, independent declared oracles and paired
median parent-process Callgrind Ir growth **strictly below1%**. Maximum
**+0.831258%**. Actual replacement beside1000 untouched
functions is **+0.204998%**; COMMON64 with8192 unrelated archive
symbols is **+0.100136%**. Compiler/plugin child-worker
instructions and elapsed time are outside this claim. All45 inherited kernels,
input bytes, measured argv/cwd and limits are unchanged.

The44 original harnesses retain complete original suite bytes:34 atcbab and10 at223,
with [separate source provenance](canonical-harness-source-manifest.json). Assertions,
inline fixtures, expected values and flags remain unchanged. Genuine installation
adapters include signed-package GCC13 for three GNU cases and CET-enabled GCC14
startup files for one prior case. Production CLI qualification is separate from
historical harness compilation.

## Integration and retained rejection

The original25 first qualified at50ca (both140,164 focused targets and all45 controls);
[that report](../open25-2026-11-11/README.md) remains immutable. Later upstream652
lazy-input/safe-ICF fixes and3e layout parallelism were integrated to publish main.
Those authors' fixes do not inflate the selected25 count.

The first a9 counter attempt exposed COMMON64 **+1.980340%** andCOMMON32
**+1.915836%**. It was rejected and stopped; all89 complete/partial traces and outputs
were [retained losslessly](rejected-candidate9-finala9/raw-archive.json). No budget,
kernel or oracle changed. The fix restores serial one-pass ordinary/TLS COMMON
partitioning below16384 globals and serial small BSS placement shifts, preserving
large parallel work. An early two-control diagnostic passed, followed by fresh full
profile gates and all45 controls at4b. All49 prior metadata files and61 frozen helper
snapshots remain [read-only history](history-candidate9-finala9-before-common-fastpath/retention.json).

The unmeasured snapshot guard now reads its own report directory from the candidate
receipt, retaining the historical original-report fallback. Measured CLI arguments
and fixture inputs did not change.

## Evidence and qualification boundary

Optimized SHA256 is493bfd73007bea0567a9d54b9b94d20c6a7df708211a9430fda81fd52b340488.
Clean baseline SHA256 is5b3ff7edc661beee48a188267e5324b2330e483b36aa6eede8f0cb9635120bfe.
Both profile gates, selected stale-cache rejection/corrected NULL reuse, matched warm,
replacement and COMMON preflights and full source/helper/input/binary guards passed
before freezing. The unoptimized debug build keeps assertions enabled; only its
symbol table was stripped.

[Final support](supporting-evidence-common-fastpath/manifest.json) retains521 verified
entries and links to [integration support](supporting-evidence/manifest.json), which
links to the immutable baseline and original unit evidence. Accepted archives retain
all270 collected traces plus zero-collection preparations, six output images per
control and per-arm proofs. Every decompressed size/hash was verified; shards are
below10MiB and raw originals remain available.

Rejected preparation is explicit: contaminated EA1 provenance was rejected and the
same b2 source rebuilt; initial unmeasured cache LOAD geometry and non-executable
copied COMMON wrapper were corrected without altering measured kernels. A resource-
limited a9 debug link was rejected and retried with identical source/flags after its
partial image was retained losslessly. A bdef unit command was intentionally stopped
for a source transition; it is diagnostic, never a product failure or pass.

All true baselines, optimized CLIs, canonical harnesses, installed tool files and
signed reference SDKs remain intact. Two historical debug executables were temporarily
archived with full decompressed SHA/mode/mtime checks for cache rotation, then restored
to both original paths byte for byte before final counters. Bootstrap download/index
cache cleanup preserved installed binaries and genuine signed reference SDK files.

This report qualifies **exactly4b**. Any later upstream production merge is recorded
separately at publication and is never declared equivalent without verification.

## Publication

Fixes and reports were pushed in merge7246387d7c. Its later upstream EH-frame and
incremental-input changes compile successfully; all58 owned Rust fix paths are
unchanged. [The publication receipt](publication-integration.json) records the exact
source delta and losslessly verified check logs. Full140-per-profile,169-target and
45-control claims qualify4b; no full latest-merge runtime or performance claim is made.
The following documentation-only commit preserves the publication production tree.
