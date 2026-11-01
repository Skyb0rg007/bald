# F2218, F2221, F2222, F2223 and F2229 validation

All five entries are resolved in CORRECTNESS-BACKLOG.md.

The PE repair normalizes GNU 2.42 known-section flags after combining physical
and generated contributions. It preserves the writable-text and loader-auto-import
exceptions, .arch alignment, and simultaneous content bits required by .bss.
Script creation state determines whether data statements initially supply
READONLY. Generated tables remove stale BSS classification while preserving
write permissions contributed by real BSS/common inputs. GNU metadata GC
exemptions apply during sweeping, without adding graph roots.

Wrapped definitions carry their original name through script merges and assignment
renumbering. Command definitions use the same provenance, and plain numeric/direct
alias programs return to their existing fast paths after wrap eligibility settles.
Literal wrapper assignments and repeated command-definition order remain intact.

## Correctness

Focused integration coverage includes both PE x86 architectures for creation/name
rules, built-in layout, -N, metadata retention without dependency retention,
generated export/relocation contents, mixed BSS/table inputs in either order,
unused PROVIDEs and archive non-extraction, explicit wrapper names, implicit
script renumbering, active-wrap definition order, and shared-output exports.

The final post-rebase run passed 55 selected integration tests:
pe_gnu_creation_flags, elf_driver_personality_backlog, pe_gc (excluding the
baseline failure below), pe_mingw_gnu, pe_z10_scripts, and elf_wrap_backlog
(excluding the baseline failure below). Existing script-wrap equivalence and
allocation controls passed. Tests/benches using the changed assignment record
also compile. Crate-size, wildcard-import and path-attribute checks passed.

Three wider-suite failures were reproduced using the untouched baseline binary:
weak_real_reference_extracts_original_archive_member,
gc_preserves_forced_exported_and_alias_targets, and
merged_constructor_lists_preserve_sentinels_and_terminators.
The same three failures remain reproducible in the final candidate; their
baseline/candidate output is retained in the baseline-failures JSON report.
Strict Clippy remains blocked by an existing needless_lifetimes warning in
bald-args/src/remap.rs, which this repair does not modify.

## Performance

Both arms used matching optimized ci-test builds with debug information disabled,
one worker, no fork, and caches disabled. The baseline is local commit b47d97edb3:
7357f73470 with the three already-published repair commits
65842aa590, c109cc1662, and 27d92523ad reverted. This retains the incoming main
changes while isolating these repairs. The candidate contains the provenance,
mixed-BSS, and command-fast-path changes subsequently published on main.
Later independent incoming-main commits are outside this timing comparison.
The JSON files record exact executable SHA-256 values. The measured candidate
source can be reconstructed from published commit 8237f137a8 by applying the
mixed-BSS and fast-path changes from 5f129b0423 and 664b7f5565; the subsequent
rebases also integrate independent main changes.

Each native case uses 100 balanced rounds across three separately copied
executables: baseline, identical baseline control, and candidate. Equal-length
arm directories avoid argv-path-length differences. Large cases use 10,000 input
sections, symbols, or assignments. Unchanged-control outputs are byte-identical.
Command-definition outputs intentionally differ because their symbol names are fixed.

The table compares candidate with the identical-baseline copy. Raw baseline
ratios and samples remain in the reports; the copy control exposes startup/file
placement variation. Intervals are paired bootstrap 95% intervals. Ratios below
one favor the candidate.

| Family / case | Candidate / copy control | 95% interval | Instruction ratio |
|---|---:|---:|---:|
| PE / ordinary | 0.9844 | 0.9627–1.0061 | — |
| PE / many-inputs | 0.9947 | 0.9832–1.0073 | — |
| PE / script-inputs | 0.9924 | 0.9802–1.0042 | — |
| PE / gc-inputs | 0.9919 | 0.9841–0.9995 | — |
| ELF / ordinary | 0.9906 | 0.9660–1.0090 | 1.0006 |
| ELF / unused-wrap-many-symbols | 1.0009 | 0.9847–1.0178 | 1.0000 |
| ELF / unused-wrap-command-definition | 1.0040 | 0.9883–1.0199 | 1.0015 |
| ELF / unused-wrap-command-alias | 1.0011 | 0.9899–1.0115 | 1.0012 |
| ELF / unused-wrap-many-assignments | 1.0065 | 0.9879–1.0243 | 1.0042 |

No material wall-time regression is distinguishable from copy-control variation
in these cases. ELF instruction work differs by at most 0.42%. These are bounded
synthetic controls, not a claim about every application or machine.

The first harness reused the baseline inode for its control; those unqualified
results are preserved as initial-shared-inode reports. Separate-copy profiling
then found a real 4.29% instruction increase for the numeric command-definition
case: script-symbol lookups had reached every global. Returning settled plain
command definitions to the original numeric/alias machinery reduced that case
to 0.15%. Before-command-fast-path reports and initial instruction counts are
retained alongside the final results.

Reproduce native timing with scripts/benchmark-correctness-f2218-f2229.py
BASELINE CANDIDATE REPORT --family pe (or elf) --rounds 100.
For deterministic work counts, add --valgrind /path/to/valgrind and use
--rounds 1; ignore the one-round timing fields and use the instructions objects.
Set VALGRIND_LIB when using a relocated Valgrind installation.


## Recorded results

- [Native PE timing](../scripts/results/f2218-f2229-pe-2026-11-01.json)
- [Native ELF timing](../scripts/results/f2218-f2229-elf-2026-11-01.json)
- [ELF instruction counts](../scripts/results/f2218-f2229-elf-instructions-2026-11-01.json)
- [Baseline failure comparisons](../scripts/results/f2218-f2229-baseline-failures-2026-11-01.json)
- [Reproduction harness](../scripts/benchmark-correctness-f2218-f2229.py)
