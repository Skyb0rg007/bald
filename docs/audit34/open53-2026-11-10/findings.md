# Open53: selected regression results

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
