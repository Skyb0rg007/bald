# Most recent 100 confirmed failures — 2026-11-09

All **100 selected findings are repaired** on frozen production
`f1e5940d4b5d572d163befd2e202aa6652508e9d`. Every selected regression
passes. The prior campaign’s exact 36-suite set also passes **395 methods**
with zero failures or ignored methods, including the repaired RAWFMT
leading-note collateral.

The selection contains exactly 100 findings that failed untouched latest
main `37a1fd8053c9`, ranked by first-report recency. SCRIPTDYN-14/15 and
SYMVAL-11 already passed that baseline and are verification only. They do not
count as repairs. Related SCRIPTDYN-06 is repaired separately, outside the
selected hundred. Historical audit totals remain unchanged.

| Area | Baseline failed | Final passed |
|---|---:|---:|
| ARM32 | 3 | 3 |
| MINORARCH | 7 | 7 |
| AARCH64 | 12 | 12 |
| S390SPARC | 5 | 5 |
| RISCV | 8 | 8 |
| SCALE | 6 | 6 |
| I386 | 10 | 10 |
| PPC64 | 3 | 3 |
| LEADS | 9 | 9 |
| TLSLAYOUT | 6 | 6 |
| FIXREGRESS4 | 4 | 4 |
| PERES | 5 | 5 |
| PANICHUNT | 1 | 1 |
| RELAX | 4 | 4 |
| SCRIPTDYN | 6 | 6 |
| DSOIN | 5 | 5 |
| SYMVAL | 6 | 6 |

[selection.json](selection.json) freezes every selected ID, exact method and
first-report commit. [baseline.json](baseline.json) and
[baseline-logs.tar.gz](baseline-logs.tar.gz) retain untouched-baseline evidence.
[validation.json](validation.json) maps all 100 final PASS lines and source
boundaries to log hashes. Its debug linker SHA-256 is
`c9d78cb4d2775b059a75b736ab9c0e50819e01e3c35189e7c966d32403dce633`. Five PE methods use merged static package executables; the
PE package source is unchanged at the final frozen revision.

[functional-logs.tar.gz](functional-logs.tar.gz) preserves reference matrices,
scripts, worker summaries and historical rejected runs. The complete file
receipt is [functional-evidence.json](functional-evidence.json). Preliminary
90-pass and pre-integration 100-pass checkpoints remain historical evidence;
the final f1 receipts supersede their pending notes.

Clippy passes in overlapping packets of 124 merged packages, four final
header packages and nine optimization packages. All three new crates also
pass strict all-targets Clippy with warnings denied. Affected package tests
pass 197 methods with one pre-existing ignored component geometry benchmark;
a separate overlapping optimization packet passes 14 methods. Added boundary
coverage passes 25 methods at its earlier checkpoint, and the final header
packet passes 13 methods, superseding its shared earlier header tests.
Those packet counts are not sums of distinct tests. Formatting passes for
all 167 changed Rust files. Source governance passes for 1,160 first-party
crates, including crate size, path attributes, wildcard imports and diff checks.

Fresh GNU low-header comparisons match all 14 geometry cases. The rejected
preliminary 394-pass/one-failure broader run remains archived; its actual
RAWFMT collateral is resolved. FIXREGRESS4-01’s expected GNU PHDR membership
was corrected to `.text .b` using actual GNU output; untouched baseline
still failed the rule. Neither correction enlarges the selected count.

The final hot-path checks preserve DSO type-category and versioned IFUNC
semantics, 37 i386 boundary cases, 18 LLD exclusion/visibility references,
and 27 conservative TLS bounds cases (15 GOT and nine eligible text oracles).
Empty FILE scope symbols retain their original string offsets; only truly
unnamed section units use zero `st_name`. Performance byte-equality oracles
were not weakened. LEADS-05 uses surviving-FDE personality edges, GC codec
revision 5 and output-proof namespace v2 to reject stale cached proofs.

TLS runtime evidence records 88 successful executions (44 candidate and 44
reference), including 32-byte BTI resolver geometry. Its exact source is
recorded separately in validation.json. PAC probes fault in both reference
and candidate and are excluded from success claims. The earlier layout
matrix retains 16 matches out of 24 supported cases, eight unchanged
baseline PIC differences and eight additional unsupported reference cases.
No parity claim covers all 24 cases. The known unselected GNU orphan `.text`
ordering gap and resource duplicate-case canonicalization boundary remain.

**All 38 performance controls passed on frozen f1.** Across 228 instrumented
links, the maximum paired median instruction increase was 0.834612%, below
the strict 1% limit. Thirty-three controls produced identical bytes; five
passed their predeclared semantic oracles. The historical rejected 7ae run
remains archived. See [performance evidence](performance.md) for exact
build, input and source boundaries. Later production integrations require
separate qualification. No CI workflow was dispatched.
