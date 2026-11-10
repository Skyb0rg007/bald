# Audit 34 round 15 repairs

Scope: the eleven distinct strict-criteria findings recorded after
`80b8138805`, as listed in [BACKENDOPTS.md](BACKENDOPTS.md),
[INSERTRUN3.md](INSERTRUN3.md), and [EHRUN.md](EHRUN.md).
A34-WEAKRUN-01 duplicates A34-BACKENDOPTS-01 and is counted once.
Preexisting round 14 findings and earlier incomplete repairs are outside
this count; this report does not claim they have all been repaired.

## Repairs

| Finding | Intended repair | Regression coverage |
|---|---|---|
| A34-BACKENDOPTS-01 / A34-WEAKRUN-01 | GNU ARM, s390x and SPARC64 non-PIE data words naming an undefined weak remain locally settled even when a PLT/GOT use keeps its name dynamic. On ppc32, read-only absolute references request local binding for every view of the weak symbol. | `audit34_backendopts` test 01; `audit34_weakrun` test 01 |
| A34-BACKENDOPTS-02 | GNU ppc32 `-z dynamic-undefined-weak` keeps supported absolute halfword references loader-bound and records their text-relocation requirements. Default read-only references still bind locally. | `audit34_backendopts` test 02 |
| A34-BACKENDOPTS-03 | Accept SH-4 assembler relaxation markers while retaining instruction lengths; apply the short PC-relative instruction forms and preserve explicit branch addends through parsing and partial links. | `audit34_backendopts` test 03, including `-r`; SH-4 application unit tests |
| A34-INSERTRUN3-01 | Follow the SuperH GNU RELRO boundary after `.dynamic`, leaving INSERT sections around `.got` writable. | `audit34_insertrun3` test 01 |
| A34-INSERTRUN3-02 | Follow the ppc64 GNU RELRO boundary after `.got`, with writable `.plt`/`.tocbss` positions outside it. | `audit34_insertrun3` test 02 |
| A34-INSERTRUN3-03 | Recognize GNU ppc32 `.branch_lt` as a valid default-script INSERT anchor. | `audit34_insertrun3` test 03 |
| A34-INSERTRUN3-04 | Preserve mapped ELF/program headers during ld.lld INSERT reflow and publish their actual mapped address. INSERT augments the built-in image even when the first section begins on a page boundary. | `audit34_insertrun3` test 04; script-segment header unit tests |
| A34-INSERTRUN3-06 | Retain the empty ld.lld `.eh_frame_hdr` synthetic position for INSERT anchor resolution when no `.eh_frame` input exists. No unwinding table is invented. | `audit34_insertrun3` test 06 |
| A34-INSERTRUN3-07 | Keep TLS NOBITS from prematurely ending RELRO prefix calculation, so reflow aligns the actual protected prefix rather than protecting the inserted writable section. | `audit34_insertrun3` test 07 |
| A34-INSERTRUN3-08 | Keep file-backed headers in a first LOAD that otherwise contains only NOBITS, including GNU `-Tbss` placement below the image base; publish the mapped header address. | `audit34_insertrun3` test 08; script-segment header unit tests |
| A34-EHRUN-01 | Ignore an empty writable INSERT as a data-prefix witness, preserving RELRO and keeping program-header planning/emission in agreement. | `audit34_ehrun` test 01 |

The m68k extension exercised by `audit34_insertrun3` test 05 accompanies the
RELRO boundary work but remains part of the earlier A34-INSERTRUN2-04,
not a twelfth round 15 finding.

## Performance rationale

Weak binding reuses relocation-scan demands and the existing import list;
it introduces no second relocation scan or dense symbol-table traversal.
Removing unnecessary dynamic relocations also avoids loader work.

INSERT repairs reuse the existing section order, layout passes and segment
list. Architecture-specific boundary checks are constant-time, and the
header address comes from the already constructed segment list. The empty
`.eh_frame_hdr` anchor is created only when an INSERT names it.

SH-4 accepts relaxation bookkeeping without changing instruction lengths,
so no relaxation convergence pass or section rebuild is required. Ordinary
word relocation application retains its existing arithmetic path.

These implementation arguments complement the measurements below.

## Validation

The final rebuilt binary passes all 13 new regression tests: BACKENDOPTS
(3), EHRUN (1 with 8 executions), INSERTRUN3 (8, including the m68k extension),
and WEAKRUN (1 duplicate). None skipped. The weak tests execute under QEMU
on ARM, s390x, SPARC64 and ppc32; SH-4 runs default, --relax and partial-link
pipelines; INSERT includes native header-mapping programs, ppc32 emulation,
and a static RISC-V glibc program. The RISC-V runtime fixture on GCC 14/glibc
2.41 also passes the older binary; the s390x/PPC64 geometry checks exercise
the original RELRO defect.

Adjacent passing suites: `audit34_insertrun` (7), `elf_insert_cursor` (1),
`elf_weak_dispatch` (3), `elf_insert_bound_replay` (3), and `elf_insert_sort`
(17). The boundary suites revealed x86 default-assignment cutoffs that were
corrected specifically for `_edata` after `.data1` and `__bss_start` at `.bss`.
The exact pulled main (`3dee9e1b84`) also fails the old `_edata` assertion;
this is an additional existing boundary repair.
Focused unit tests include all eight script-header cases and four new SH-4
instruction cases. Crate size, wildcard import and path-attribute checks pass.

Broader coverage is not wholly green: the four previously recorded
`audit34_insertrun2` findings remain open. With an extracted GCC 14 SH-4
sysroot, six of eight older SH-4 tests pass; the two remaining failures are
structural PLT-size and TLS-relocation assertions, after runtime programs
have executed successfully. The TLS assertion also fails on the exact
`3dee9e1b84` baseline; the PLT assertion fails on the pre-session binary.
These are not counted as passing tests.

Optimized paired measurements against exact main `3dee9e1b84` use standalone
ELF `ci-test` builds without ThinLTO, 40 balanced pairs per workload, cache
disabled and one pinned CPU. All generated outputs exit 42. Full-link paired
B/A is **1.009** (95% bootstrap interval **0.989–1.041**); INSERT reflow is
**0.972** (**0.957–1.010**). No timing difference is established. The full-link
interval allows a small slowdown; these results do not certify production
ThinLTO or other workloads. See [raw results, method and reproduction scripts](../../scripts/results/audit34-round15-fixes-2026-11-10/perf/README.md).
