# F1796–F1802 correctness qualification

The seven requested regressions pass with the repairs integrated into main.
The dedicated runner is `scripts/test-correctness-f1796-f1802.py`.

Changes:

- F1796: LLD scans archive references under their original names; strong
  `__real_` demands are applied after that scan. Shared scans handle all wrapped names, including newly extracted summaries;
  provider work runs only when strong real-name references exist. Original binding observations are batched for four or more wrapped names; real-name demands are idempotent, including default-version aliases.
- F1797: `.dynsym` uses the evaluated section owner of script assignments,
  preserving COPY and PLT ownership instead of an early absolute classification.
- F1798: original ordinary script/defsym value reads are strong extraction
  roots before wrap redirection. `DEFINED` checks and unused `PROVIDE`s do not
  become unconditional demands.
- F1799: mixed-target LLD link-order pieces follow their targets' final output
  section ranks and offsets. Independent input-only outputs with fixed aligned slots are reordered after one layout pass. Scripts, changing geometry, chained link-order dependencies, packed RELR, ARM, hosted contents, generated payloads, and COPY destinations retain the conservative convergence path.
- F1800: mixed-target metadata retains SHF_LINK_ORDER and a meaningful sh_link:
  LLD's first sorted target, GNU's first contributing target.
- F1801: executable gaps after deleted x86 tails use multi-byte NOPs, including
  reused outputs. Other reused-output paths retain their existing fast return.
- F1802: INSERT augmentation preserves default GNU text grouping unless it
  supplies its own `.text` output statement.

## Correctness checks

- All seven dedicated regressions pass, including a later object and a later
  DSO under wrapping, deferred archive extraction, defsym and positional-script
  reads, metadata contents and headers (including real self-links), PIE metadata pointers with fixed/changing alignment and packed/unpacked relative relocations, an executed alignment gap, GNU INSERT
  ordering, PIE COPY aliases in both frontends, and a GNU PLT-function alias.
- 24 focused ELF tests pass across `elf_branch_chain`,
  `elf_cold_script_aliases`, `elf_copy_alias_binding`,
  `elf_link_order_and_markers`, and `elf_link_order_summary`.
- Component tests include wrap equivalence and allocation checks, code-fill
  tests, text classification, original script roots, weak binding, and the
  termination of deferred extraction after a lazy member is selected, default-version demand deduplication, and 512 deterministic differential binding cases.
- The AArch64 branch-chain execution check uses QEMU 10.0.13. It was installed
  locally because this environment initially lacked `qemu-aarch64-static`.
- The crate-size, wildcard-import, and path-attribute guards pass.

The separate marker test
`markers_only_a_shared_library_names_are_defined_and_exported` fails in both the reconstructed baseline and the candidate: in LLD mode with
GC enabled, `__start_mysec` is absent from `.dynsym`. It is excluded from the
passing 24-test rerun and recorded separately in both builds.

## Performance method

`scripts/bench-correctness-f1796-f1802.py` compares optimized `ci-test` binaries
(opt-level 3, no LTO, 16 codegen units). The candidate includes the merged
upstream source plus these repairs. The reconstructed baseline uses the same
upstream source with the seven repairs removed; the source delta is retained
alongside the results. Both use the same dependency versions; the candidate adds direct workspace dependency edges for existing packages.

Each workload has 64 objects and 16,384 function sections. The ordinary case
links the objects directly. The wrapped archive case links all definitions from
an archive with 128 wrapped symbols and their wrapper definitions. Both GNU and
LLD frontends use one worker, `--no-fork`, and disabled Bald caches. The harness
pins its process and children to one available CPU, alternates baseline/candidate
order, discards four warm-up pairs, and retains 21 pairs. It also requires the
baseline and candidate output bytes to be identical for each workload.

This is a bounded qualification of ordinary and wrapped-archive linking, not a
claim about every workload or a production ThinLTO build.

The default-version archive check verifies link termination only. A separate
pre-existing runtime alias defect makes that example crash in both baseline and
candidate; this work does not claim to repair its runtime binding.

## Final results

The smaller fixture uses 16,384 functions and 21 measured pairs; the larger
fixture uses 131,072 functions and 41 pairs. All outputs match byte for byte.

| Frontend / workload | 16k baseline / candidate (ms) | 131k baseline / candidate (ms) |
| --- | ---: | ---: |
| ld/ordinary | 9.644 / 9.538 | 53.534 / 53.049 |
| ld/wrapped_archive | 12.501 / 12.776 | 68.582 / 68.191 |
| ld.lld/ordinary | 9.931 / 9.668 | 54.068 / 53.549 |
| ld.lld/wrapped_archive | 23.200 / 12.887 | 151.129 / 70.119 |

The large LLD wrapped case is 53.6% faster. Ordinary cases and GNU wrapped
linking remain near baseline; the small GNU wrapped median varies by +2.2%
while the larger case is slightly faster. Instruction counts separate the
algorithmic work from that timing noise.

Callgrind 3.24.0 counts use the 16k fixture and a fresh output for both binaries,
with cache and branch simulation disabled.

| Frontend / workload | Baseline instructions | Candidate instructions | Change |
| --- | ---: | ---: | ---: |
| ld/ordinary | 51,750,177 | 51,898,378 | +0.286% |
| ld/wrapped_archive | 75,051,356 | 75,176,160 | +0.166% |
| ld.lld/ordinary | 52,522,032 | 52,667,989 | +0.278% |
| ld.lld/wrapped_archive | 173,520,586 | 78,430,661 | -54.800% |

The separate mixed-metadata benchmark has 12,288 records across three storage
classes. Baseline / final medians are 10.111 / 10.189 ms (+0.78%, 31 pairs).
The final table follows final output-section ranks and target offsets, retains
SHF_LINK_ORDER, and links to `.rodata`. The baseline fails those checks.
The earlier correct implementation required repeated layouts and cost about
33% in the exploratory fixture; the final fixed-slot path removes that cost.
The slow and fast corrected implementations produce identical output hashes
on the portable benchmark. Full samples and verification are retained.

Exploratory measurements are explicitly named `preliminary-*` or `prebatch-*`.
The early linear collector raised wrapped LLD instruction work by 1.35%; a
subsequent demand-first collector reduced that to 0.42% but showed a 1.7%
large-case timing cost. Batched original binding observations removed repeated
provider scans and produced the final improvement reported above.

The patches are relative to merge commit `173d329d8f`: `baseline.patch`
reconstructs the matched upstream baseline and `candidate-final.patch` applies
the final performance follow-up. The three metadata/padding files in the
baseline use their pre-repair versions from `b3fc337f37`; other repair files use
`13b9a1265e`. Binary hashes, output digests, timing samples, bootstrap paired
intervals, and fixture parameters are retained. Toolchain: Rust 1.99.0,
GNU binutils 2.44. The instruction and timing results qualify optimized
`ci-test` builds; production ThinLTO configurations and other workloads may vary.

Reproduce ordinary/wrapped cases with
`scripts/bench-correctness-f1796-f1802.py BASELINE CANDIDATE OUTPUT`.
Set `BALD_QUALIFY_FUNCS=2048 BALD_QUALIFY_PAIRS=41` for the larger fixture.
Run `scripts/bench-correctness-f1796-f1802-instructions.py FIXTURES OUTPUT`
with `VALGRIND` and `VALGRIND_LIB` set if needed.
Run `scripts/bench-correctness-f1799.py BASELINE CANDIDATE OUTPUT` for mixed
metadata.

## Final main integration

Merged concurrent main through `48fec8ac7a` after the matched performance run.
The optimized rebuild passes all seven issue regressions, the 24 focused ELF
tests (the previously documented marker test remains excluded), and all five
wrap-binding tests. Source guards pass. The merge required only comment
conflict resolution and comment compaction to retain the crate-size limit.
The performance numbers above remain tied to their recorded pre-merge source
and binary hashes.

The additional default-version archive check guards termination, not successful
runtime alias binding. The earlier measured revision links an executable that
crashes in both baseline and candidate; incoming main diagnoses the same example
as `undefined symbol: __real_f0`. The termination check accepts only success or
that specific diagnostic and still enforces a timeout. The requested F1796
later-object, later-DSO, and archive-only cases all link and execute successfully.
