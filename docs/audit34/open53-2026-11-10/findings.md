# Open53: selected regression results

## Final optimized qualification

**All 53 selected reports are addressed: 52 new repairs and one verified existing repair.**
The final source is `98aa38cbfe4a5916b5568a486074cf1ef743904f`. Its immutable
optimized binary passes all **54 primary methods and 217 preservation methods**,
with zero skipped or blocked methods. The same 18 primary harness identities
reproduce 52 failing finding IDs on baseline5a; SCRIPTRUN05 already passes there.

All **43 performance controls pass the unchanged strict 1% instruction budget**
using three alternating pairs per control. The largest paired-median increase
is **0.7314%** (`elf-relr4000`). Forty-two workloads remain byte-identical; the
remaining predeclared Loong GOT correction passes every frozen instruction,
address, payload and slot oracle. Both the five-phase cache-upgrade proof and
the separate dense-GOT cold/null-reuse proof pass. These are bounded
parent-process instruction controls; no elapsed-time, full LLVM worker or
whole-scorecard claim is made.

[final-validation.json](final-validation.json) binds the final artifact,
[build receipt](final-optimized-build-receipt.json),
[54 primary results](final-primary-results.json),
[217 preservation results](prior-fixes-preservation/optimized98aa.json),
[performance results](performance-results.json), exact check commands and logs.
The expanded source guard covers all 202 changed production inputs, including
native build adapters and included runtime data, against a complete 3,843-input
baseline. The nine affected crates pass the final focused checks, including the
extended existing copy-on-write isolation test. The named campaign roster
contains 20 workers. Code source98aa has been pushed; the final documentation
publication and remote-head guard are recorded separately by root.

The following sections retain initial debug and intermediate evidence. Their
source and artifact identities remain historical; final qualification uses
the optimized artifact above. Rejected performance attempts are preserved.

## Initial debug evidence (retained)

**52 defects are repaired; one additional report was already repaired.** The
frozen scope contains 53 reported IDs and 54 regression methods across 18 suites.
On baseline `5a14812f26e2a4d3d88320c5a63d2d3efbda37a4`, 53 methods fail and
one passes. All 54 methods pass on immutable candidate5, with no blocked,
ignored or explicitly skipped methods. `A34-SYMRUN-01` has two methods and
counts as one finding. `A34-SCRIPTRUN-05` already passes baseline and is
**verification only**, not a new fix.

| Finding | Baseline | Candidate | Disposition |
|---|---|---|---|
| A34-DEFSCRIPTT-01 | fail | pass | new repair |
| A34-DEFSCRIPTT-02 | fail | pass | new repair |
| A34-DYNRUNARCH-01 | fail | pass | new repair |
| A34-DYNRUNARCH-02 | fail | pass | new repair |
| A34-DYNRUNARCH-03 | fail | pass | new repair |
| A34-DYNRUNARCH-04 | fail | pass | new repair |
| A34-DYNRUNARCH-05 | fail | pass | new repair |
| A34-FARRUN-01 | fail | pass | new repair |
| A34-FIXREGRESS7-02 | fail | pass | new repair |
| A34-FIXREGRESS8-01 | fail | pass | new repair |
| A34-LOADERSEM-02 | fail | pass | new repair |
| A34-LTORUN-02 | fail | pass | new repair |
| A34-MACHOKINDS-01 | fail | pass | new repair |
| A34-MACHOKINDS-02 | fail | pass | new repair |
| A34-MACHOKINDS-04 | fail | pass | new repair |
| A34-MACHOKINDS-05 | fail | pass | new repair |
| A34-MACHOKINDS-06 | fail | pass | new repair |
| A34-MACHOKINDS-07 | fail | pass | new repair |
| A34-MACHOKINDS-08 | fail | pass | new repair |
| A34-MACHOKINDS-09 | fail | pass | new repair |
| A34-MACHOKINDS-10 | fail | pass | new repair |
| A34-MACHOKINDS-11 | fail | pass | new repair |
| A34-OPTCOMBO-01 | fail | pass | new repair |
| A34-OPTCOMBO-02 | fail | pass | new repair |
| A34-OPTCOMBO-03 | fail | pass | new repair |
| A34-OPTCOMBO-04 | fail | pass | new repair |
| A34-PEARM64-06 | fail | pass | new repair |
| A34-PEARM64-13 | fail | pass | new repair |
| A34-PERUN-01 | fail | pass | new repair |
| A34-RELOCRUN-02 | fail | pass | new repair |
| A34-RELOCRUN-03 | fail | pass | new repair |
| A34-RELOCRUN-04 | fail | pass | new repair |
| A34-RELOCRUN-05 | fail | pass | new repair |
| A34-SCRIPTRUN-01 | fail | pass | new repair |
| A34-SCRIPTRUN-02 | fail | pass | new repair |
| A34-SCRIPTRUN-03 | fail | pass | new repair |
| A34-SCRIPTRUN-04 | fail | pass | new repair |
| A34-SCRIPTRUN-05 | pass | pass | verified existing repair |
| A34-SCRIPTRUN-06 | fail | pass | new repair |
| A34-SCRIPTRUN-07 | fail | pass | new repair |
| A34-SCRIPTRUN2-01 | fail | pass | new repair |
| A34-SCRIPTRUN2-02 | fail | pass | new repair |
| A34-SCRIPTRUN2-03 | fail | pass | new repair |
| A34-SCRIPTRUN2-04 | fail | pass | new repair |
| A34-SYMRUN-01 | fail (2 methods) | pass (2 methods) | new repair |
| A34-SYMRUN-02 | fail | pass | new repair |
| A34-SYMRUN-03 | fail | pass | new repair |
| A34-SYMRUN2-01 | fail | pass | new repair |
| A34-SYMRUN2-02 | fail | pass | new repair |
| A34-SYMRUN2-03 | fail | pass | new repair |
| A34-SYMRUN2-04 | fail | pass | new repair |
| A34-TLSRUN-01 | fail | pass | new repair |
| A34-WASMFEAT-01 | fail | pass | new repair |

The baseline binary SHA-256 is
`216de8ba1760096528585f851d8f9bc496aaa04a7940eb661c80ca463445b841`.
The candidate5 binary SHA-256 is
`82588e4b42314588bdf3d3fa262d39b73a25d3169efa674ad220fdcef61a8a8b`.
Both runs use the same 18 frozen test executables, with exact method selection.
All 108 log hashes, both binary hashes and the harness identity sets were checked.

Earlier nominal passes caused by missing prerequisites do not count as
coverage. The final baseline executes the i386 function-pointer test and
fails 1 versus 42; the RISC-V test reaches the reported INSERT settling error;
the PE baseline has the reported header mismatch and the corrected image
passes under Wine. These final runs supersede earlier silent skips, fixture
compiler errors and incomplete Wine setup.

The harness changes expose cross-tool paths through environment variables.
The RISC-V fixture adds its missing `unistd.h` declaration and preserves the
original case alongside four added alignment-boundary layouts. The same
strengthened harness runs against both binaries; no assertion was relaxed.

[findings.json](findings.json) maps every method to exact before/after commands,
results, log hashes and baseline failure excerpts. The complete machine-readable
[baseline](baseline-results.json) and [candidate](candidate-results.json)
summaries retain all 54 case records and 18 harness hashes. [scope.json](scope.json)
records the selected IDs. Large binaries and raw logs are not added here.

The eight policy-excluded byte-difference cases, unrelated new reports and
prior campaign counts are excluded. This is selected debug regression
qualification. Full-workspace, shipping-profile and new comparative
performance acceptance are not claimed; performance evidence is maintained
separately in this directory.

## Final merged-source qualification

The final debug build uses production source `5995fb96fa85100d6d76c594a82c5529d9885154`
and SHA-256 `4fabb69ae02f95ff28b78c353601f698a09ac2b0832b190e3abf4ffe93568ee4`.
All 54 primary methods pass without skips, ignored tests or blockers. The same
18 freshly built harnesses reproduce 53 failing methods covering 52 findings
on baseline5a, with SCRIPTRUN05 already passing. All 108 transcript hashes,
the harness hashes and both binary hashes were reverified. The final
[debug receipt](qualified-debug-build-receipt.json),
[baseline results](qualified-baseline-results.json),
[candidate results](qualified-candidate-results.json) and compressed
[108 transcripts](qualified-primary-logs.tar.gz) preserve this evidence.

The unchanged 217-method historical preservation packet also passes in full,
including explicit LLD code separation. The rejected candidate5 packet remains
available alongside the [qualified preservation receipt](prior-fixes-preservation/qualified5995.json).
Clippy passes for 152 affected crates. Their broader tests pass as a conjunction:
all initially passing targets plus a successful complete retest of the sole
failed target after correcting its test-only duplicate-directory assumption.
The original failed log is retained. One explicitly ignored component
performance measurement remains ignored; it is outside the 54 primary methods.
Crate-size (1,163 crates), path-attribute and wildcard checks pass.
[validation.json](validation.json) records exact commands, log hashes and limits.

Main was pushed at `582c5e44a679c10817dbc919b572479a6e866747`. Its production
files match source5995 exactly; the intervening changes are test fixtures,
documentation and an incoming audit test. The
[production rebind receipt](qualified-production-rebind.json) verifies the
complete production set and all 191 changed production paths. This is a
publication snapshot; later evidence commits can advance main. Optimized
performance qualification is recorded separately and is not claimed by this
debug validation addendum.

## Functional recheck after performance changes

Performance measurements rejected the earlier candidate under the unchanged
budgets and cross-input Loong GOT oracle; that evidence is retained in
`rejected-582c/`. The subsequent production revision
`0094cdb0766c079bc454f45838a5104213a13d52` passes all 54 debug primary methods
again, using the same 18 hash-bound harnesses. Its nine affected crates pass
Clippy and all 69 tests across 25 result targets.

[final-optimization-validation.json](final-optimization-validation.json) records
the 194 changed production paths, build and log hashes, exact commands and
[primary results](optimization-debug-primary-results.json). The tested binary
uses a controlled build-output path with hashes checked before and after the
packet; it is not described as an immutable copy. These checks do not claim
completion of the new historical-preservation replay, comparative performance
acceptance or final publication rebind, which are recorded separately when
complete. Earlier source5995 evidence remains available as prior-state evidence.
