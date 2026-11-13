> Raw audit artifacts referenced here are archived outside Git. See [archive retrieval](../../../docs/audit34/ARTIFACTS.md).

# Fourth hundred most recent audit findings

`selection.json` freezes the requested 100 distinct findings at source commit
`8c40fd26bf`. It covers recency ranks 301–400 of Audit 34's 414 distinct
findings, including already repaired findings. Ledger status text is preserved
as historical input; it is not a new validation result.

## Selection method

Parse all 431 per-area ledger rows in `docs/audit34`. Apply the summary's
explicit overlaps, eight incomplete repairs that do not count as new bugs,
and the withdrawal of A34-PE-05. This leaves 414 distinct findings. For
overlaps, retain the earlier filing's ID and initial test-introduction date.
The manifest lists every excluded ID.

For each finding, identify its named regression methods and find the first
commit adding a method's function declaration. Rank by that commit's Unix
timestamp descending; where methods for one finding were added in separate
commits, use the earliest. For findings introduced together in one commit,
use descending finding ID as a deterministic tie breaker. Take ranks
301–400 inclusive. There is no assertion that tests added in the same commit
have an intrinsic chronological order.

The selected set contains 100 original-round findings, mapped
to 103 distinct regression method names. The JSON records every rank, ID,
initial commit, timestamp, historical ledger status, and current test path.
The 100 findings are:

- A34-DEMANGLE-07–55
- A34-ARGS-04–24
- A34-SCRIPT-04–23
- A34-RELOC-01–05
- A34-PE-01–04
- A34-ELFDYN-01

Selection is frozen against the fetched source commit. New findings pushed
while this work is running do not change the requested batch's membership.

## Repair and validation

Most selected findings already had production repairs. Independent review
found a masked SCRIPT-09 failure: its LLD assertion used
`unwrap_or_default()`, so parser rejection passed as an empty symbol list.
Requiring acceptance exposed the rejection on the supplied source.

GNU ld 2.44 rejects an unquoted `= 2;` in an output-section body. LLD 23.1.1
reads those tokens as filename selectors, not an assignment or an ignored
expression. The repair routes this exceptional LLD case through the existing
input-selector parser, keeps GNU rejection, and allows a quoted `"="` to
name a real assignment (`c79deaf217`). Ordinary assignments gain no new
scan or allocation. The strengthened regression covers six selector forms,
including an undefined name and division-looking tokens, plus quoted
assignments in both personalities.

`reference/equals.json` retains independent GNU/LLD observations and
`reference/selected-equals.json` demonstrates an actual object named `=`
being selected into `.picked`. `reference/before-fix.log` records the strict
acceptance assertion failing before the production repair.

Ten helper agents checked the inventory, affected areas, reference behavior,
tool prerequisites, regression coverage, and performance guards. The full
parser package passes all 204 tests. The exact batch runner requires the
tools used by silent test guards, rejects skip messages, selects only test
artifacts, and rejects source changes during verification. See
`verification.json` and `validation.json` for final execution evidence.
All 103 selected methods and all 35 broader linker integration tests pass,
without skips or source drift during exact verification.

Run with the pinned toolchain, LLVM tools, and MinGW binutils on PATH:
`python3 scripts/results/fourth-hundred-2026-11-09/verify.py`.
Validation uses GNU ld 2.44, LLD 23.1.1 and LLVM 18.1.8. Both i386 and
x86-64 MinGW C++ diagnostic fixtures are available through clang++.
Cross-target coverage checks diagnostics and generated images, not execution
under macOS, Wine or QEMU. No CI was dispatched. No full release performance
scorecard or production performance-parity measurement was performed.

