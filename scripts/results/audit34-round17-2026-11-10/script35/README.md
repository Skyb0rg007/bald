> Raw audit artifacts referenced here are archived outside Git. See [archive retrieval](../../../../docs/audit34/ARTIFACTS.md).

The harness compares actual GNU ld 2.44 runtime output and section sizes with
frozen candidate binaries; no tools or cases are skipped. The baseline cohort
has SHA-256 `784dfdf360daad9a79b4b12fdc2b98f2daee8d0993f53625f8213402de77bcbb`.
It fails eleven comparisons. The final unified candidate has SHA-256
`f2c94cae84ac24ecdbae2ab06644bdda7a1d91c2e4c41131983a943487e2f9e7`
and passes all twelve comparisons from its private immutable copy.

The cases cover chained PROVIDE demand in both lexical orders (implicit and
INSERT scripts); accepted INSERT defaults before a full script, including
PROVIDE_HIDDEN and an assignment inside SECTIONS; a native same-name object
and later implicit PROVIDE, with/without an intervening CLI assignment; and
DEFINED of another INSERT-assigned name through implicit and --defsym reads.
The twelfth comparison is a regression control: an earlier implicit PROVIDE
before a full script without PROVIDE/DEFINED coordinate metadata. It keeps
GNU's 0x4000 value in both the original baseline and final candidate.

The repair reuses existing opening/readiness loops and layout facts. Captured
implicit providers use existing per-command source coordinates when present;
without them the prior name-matching behavior remains. The three focused
identity fixtures cover providers before and after explicit scripts, CLI
ordinal shifts, and the valid no-coordinate full-script case. Existing and
new focused tests are recorded in units.log, provider-units.log and
provider-identity.log.

Run from the repository root after sourcing the round17 environment:

```sh
python3 scripts/results/audit34-round17-2026-11-10/script35/verify.py --bald /path/to/bald
```
