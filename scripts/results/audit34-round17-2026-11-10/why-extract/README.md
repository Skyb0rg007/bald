> Raw audit artifacts referenced here are archived outside Git. See [archive retrieval](../../../../docs/audit34/ARTIFACTS.md).

The harness compares actual LLD 23.1.1 with the candidate binary recorded by
SHA-256 in each log. It checks recursive attribution and completion order,
independent roots, future members in one/two archives, and existing defsym,
undefined, glob and real-object provenance. Recursive and future cases run
with one and four candidate threads; all twelve comparisons execute without
skips. The frozen cohort baseline fails four comparisons; the final unified
candidate (`f2c94cae84ac24ecdbae2ab06644bdda7a1d91c2e4c41131983a943487e2f9e7`)
passes all twelve. `integration.log` records the three audit35_async methods
passing against the earlier checkpoint (`580acf29ef0cba0e94f745bf5451ef934c3feb2b993596d10ef452a3483fadb7`);
the WHY implementation is unchanged between those builds.

Run from the repository root after sourcing the recorded round17 environment:

```sh
python3 scripts/results/audit34-round17-2026-11-10/why-extract/verify.py --bald /path/to/bald
```
