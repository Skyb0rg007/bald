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

