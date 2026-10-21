# Incremental linking audit

Ten independently reproduced issues on main at `c32a1676c`. The first seven
produce incorrect output or accept a link that a fresh link rejects; the last
three unnecessarily abandon an otherwise valid Mach-O patch. The changes were
integrated with the subsequent main commits through `8fc8d514a`, retaining their
indirect-alias patch refusal, unwind fixes and veneer indexing changes.

| # | Trigger | Failure before the fix | Regression |
|---|---|---|---|
| 1 | Edit an ICF-folded ELF COMDAT without `--incremental`, including an archive member | The unplaced COMDAT is mistaken for a discarded duplicate; the output retains the old folded body | `incremental_folded_comdats` |
| 2 | Change a live Mach-O section's instruction attributes | The output retains the old section attributes | `changed_section_attributes_match_fresh_link` |
| 3 | Increase a Mach-O input section's alignment | Atoms can be aligned within the old reserve while the output section header still advertises the old alignment | `increased_section_alignment_matches_fresh_link` |
| 4 | Edit an arm64 object with LOHs under `-ignore_optimization_hints` | The patch optimizes hints that the full link preserves | `ignored_optimization_hints_stay_ignored_in_patches` |
| 5 | Edit a member selected through `-hidden-l` | Reparsing restores external visibility and exports private definitions | `hidden_archive_definitions_stay_private_in_patches` |
| 6 | Add an initializer under `-no_inits` in a non-emitted section | The patch skips the section instead of performing the full link's object-wide validation | `no_inits_checks_even_non_emitted_sections` |
| 7 | Make paired wasm64 relocation-addend edits with the same old rolling fingerprint | The patch transplants old relocated operands into changed code | `paired_wasm64_addend_edits_are_not_transplanted` |
| 8 | Reference an unchanged absolute symbol whose value is zero | The provider is mistaken for a dead-stripped dependency; pulling a large provider forces a full link | `absolute_zero_does_not_pull_its_unchanged_provider` |
| 9 | Add an import from an inlined public re-export with `-no_implicit_dylibs` | Lookup wrongly requires a new load command for the public library | `public_reexports_respect_no_implicit_dylibs` |
| 10 | Add an import from a dylib whose install name does not exist on the build machine | Lookup forgets the source file already proven by the relink cache | `new_imports_find_the_recorded_dylib_source` |

## Implementation and performance constraints

ELF copy planning records folded sections as transformation dependencies in all
three copy paths. Recording these dependencies accumulates them with compression
dependencies. Ordinary placed COMDAT bodies remain patchable.

Mach-O stores original section attributes in spare bits of the existing atom
flags word. Records remain 40 bytes; the state magic changes to reject older
records that lack this proof. Ordinary body edits compare only replaced inputs.
If attribute contributions
change, retained state proves whether the emitted instruction attributes remain
valid, without reparsing unchanged objects. Input liveness hints are evaluated
by the current liveness pass. Runtime attribute changes replan the link.
Alignment increases update the section header and saved state when the existing
address and file offset already satisfy them; otherwise the link replans.
Ordinary body edits, hidden archive edits and disabled optimization hints continue
to patch. The shared initializer and archive-visibility policies also apply to
objects pulled during dependency closure.

Wasm hashes each relocation tuple before combining it, preventing algebraic
cancellation of independently changed addends. It uses a fixed 16-byte stack
buffer and the existing content hash, without allocating relocation buffers.

Dylib source recovery is lazy, uses only files already proven by the cache, and
builds its index once per patch. Ambiguous install-name mappings decline the
patch. Successful ordinary lookup does not build the index. Zero-valued absolute
symbols no longer pull any additional objects.

## Validation

All ten new regression tests fail against the unmodified binary and pass after
the fixes. The ELF test covers loose objects and archive members, including compressed
debug sections; tests exercise
multiple patch/null generations and compare affected output with a fresh link.

The affected ELF and Mach-O relink suites plus the new upstream unwind regressions pass all 118 tests. Cache-state and
Mach-O driver unit tests pass (7 tests), as do the five previously affected
Rustdoc targets. Clippy passes for all workspace targets with warnings denied.
The crate-size, wildcard-import, path-attribute and Git file-size guards pass.

The full workspace attempt is not green. Eighteen GNU/reference or 32-bit
startup-object failures reproduce with the original binary, including the PE
GNU export-alias comparison. A CPU-affinity unit test in an unchanged crate
also fails. The upstream merge-cache test corrections were integrated and both
merge-cache tests now pass, together with four veneer-index unit tests. Local LTO setup and umask issues were
corrected; the LTO, CodeView/PDB and interruption retests pass apart from that
baseline PE comparison. These failures are outside the ten reproduced fixes.

## Revalidation on 2026-10-21

All ten repairs are present on main in `952c803a9`. Revalidation at
`a77a2ebc4` passed 52 integration tests across the three original regression
suites and six nearby safety suites, with no failures or skipped test bodies.
The incremental-state round-trip test, affected component doctests and the
crate-size, wildcard-import and path-attribute guards also passed.

Eleven semantic fuzz checks passed 3,143 generated cases with seed `20261021`
and a 30-second budget per check. Coverage includes resolution, dynamic
binding, as-needed libraries, versions, GC, COMDATs, unwinding, initializer
ordering, scripts, TLS and incremental linking. The incremental check compared
273 relinks with fresh output: 113 patches, eight null links and 152 full
links. The separate semantic ICF fuzzer skipped because GNU gold was absent;
the original folded-COMDAT integration regression ran successfully.

This revalidation required no production-code changes and makes no new timing
claim. The original paired measurements below remain the performance evidence
for the ten repairs. This was a focused check, not the full workspace gate.
The [receipt and compressed test logs](../scripts/results/incremental-linking-revalidation-2026-10-21/validation.json)
record the source commit, binary hash, suite names and individual fuzz results.

## Paired timings

The reproducible harness and raw timings are in
`scripts/results/incremental-linking-audit-2026-10-19/`. Both binaries use the
optimized `ci-test` profile, one linker thread, 151 balanced A/B pairs per case,
and warm filesystem inputs. Full links clear their named caches before timing;
null and patch links prime separate caches. Compilation was idle. Each run must
take its requested path, paired final outputs must match, and native ELF outputs
are executed. Baseline: `c32a1676c`; candidate: the combined changes on `8fc8d514a`.

| Workload | Mode | Before median, ms | After median, ms | Paired after/before, 95% CI |
|---|---|---:|---:|---:|
| elf | full | 39.802 | 39.827 | 1.009 (0.991–1.027) |
| elf | null | 5.597 | 5.482 | 0.974 (0.949–1.000) |
| elf | patch | 6.051 | 6.136 | 1.016 (0.980–1.052) |
| macho | full | 7.945 | 7.880 | 0.983 (0.954–1.014) |
| macho | null | 1.781 | 1.766 | 0.992 (0.961–1.024) |
| macho | patch | 2.563 | 2.587 | 0.992 (0.955–1.031) |
| wasm | full | 5.825 | 5.751 | 1.005 (0.982–1.029) |
| wasm | null | 1.563 | 1.565 | 0.991 (0.960–1.024) |
| wasm | patch | 1.894 | 1.882 | 1.015 (0.971–1.061) |
| elf-icf | full | 41.941 | 42.296 | 1.006 (0.976–1.037) |
| elf-icf | null | 2.393 | 2.350 | 0.979 (0.925–1.036) |
| elf-icf | patch | 2.640 | 2.648 | 0.988 (0.922–1.059) |

The ELF workload has 2,000 input objects. The additional ELF ICF workload folds
16,384 COMDAT functions, directly exercising dependency recording. The Mach-O
workload has 512 unchanged functions, and Wasm has 1,024 unchanged functions plus
64 relocations in the edited function. No case showed a statistically significant
slowdown. These are measurements on one host, not a sub-percent parity claim
across independent executable copies.
