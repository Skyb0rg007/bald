# Audit 34 (round 13) — FIXREGRESS10: regressions in fixes landed after FIXREGRESS9

Round 13 strict criteria: only (A) run-time divergences, (B) linker
crashes, (C) output a real consumer misreads, and (D) valid links refused
are counted.

Method (as FIXREGRESS9): the source-changing commits on main after
FIXREGRESS9's base (`11d4417d4f`) up to `5a14812f26` (`git log
11d4417d4f..origin/main -- 'crates/*/src/**'`: 13 commits): the
FIXREGRESS9-01 repair `15b73060ea` (`lld_end_section` on an empty index
table); the static direct-record path and DSO type summary
`3a2056c990`/`bf3ab3bedb`/`15e53a1287`; the GNU archive index run
detection and non-PLAIN member certification `956c8fd292`; and the
parallel/serial-stretch series `e661ea2072`, `c0a6873615`, `f5c4d311a5`,
`4e5a9edd59`, `747a2902c6`, `c1a6e30a6c`, `ab67d765a2`. (1) Run the
round-10/11/12 strict files against the shared debug binary rebuilt from
`5a14812f26` (2026-11-10 00:15 UTC); (2) for each newly passing test, link
neighbouring inputs and RUN them against GNU ld 2.42 (native), GNU
binutils 2.44 cross and LLD 23.1.1; (3) re-run older program-executing
suites for the touched areas.

**Result: no new strict-criteria bug.**

| ID | Title | Category | Severity | Location | Test | Status |
|----|-------|----------|----------|----------|------|--------|
| — | none found | — | — | — | — | — |

## Strict files on `5a14812f26`

Now passing (repaired by `15b73060ea`, confirmed end to end):
`audit34_fixregress9::lld_strip_all_with_an_init_array_end_reference_links_and_runs`
(A34-FIXREGRESS9-01) and
`audit34_farrun::lld_static_far_call_with_init_array_end_links_and_runs`
(A34-FARRUN-02, same root cause). Still passing: loadersem 01, ccflags 01,
symrun 04, fixregress7 lazy TLSDESC, relocrun / ltorun strip-all. Every
other test in symrun, symrun2, loadersem, perun, fixregress7, fixregress8,
tlsrun, relocrun, scriptrun, scriptrun2, ltorun, farrun, defscriptt and
dynrunarch still fails, each for its recorded reason.

## Repaired rules checked against neighbours (clean at run time)

- ld.lld-mode strip-all (`15b73060ea`): a C program reading
  `__init_array_*`, `__fini_array_*`, `__preinit_array_*`, `_etext`/`etext`,
  `_edata`/`edata`, `_end`/`end`, `__bss_start`, `__ehdr_start`,
  `__executable_start`, `__start_/__stop_` and `__rela_iplt_*`, with and
  without `-s`, `-static`, `-static-pie`, `-pie`, `-no-pie`, x86-64 and
  AArch64 (qemu): every value equals LLD 23's except the item below.
  `-r -s` and `-shared -s` outputs relink and run as LLD's. A C++ program
  (exceptions, threads, `thread_local`, static constructors, iostream) with
  `-s`, `-s --gc-sections`, `-z now -s` in four output kinds, x86-64 and
  AArch64: equal to LLD 23.
- Static direct-record path (`3a2056c990`, `15e53a1287`): static non-PIE
  programs with TLS (`.tdata`/`.tbss`, cross-object), `-fcommon` commons, a
  global in a `SHF_MERGE` string section, `--wrap`, script aliases,
  weak-over-strong, `--gc-sections`, `-z now`, `--icf=all` and a `-r`
  round trip, x86-64, AArch64 and RISC-V 64: run as GNU ld 2.42 / 2.44's.
- Archive index runs and non-PLAIN certification (`956c8fd292`) and the
  LLD drain/lazy-table series: 230 random programs (3–7 members with
  strong, weak, COMDAT-section weak and common definitions, cross-member
  calls, 1–2 archives, repeated archives, groups; dynamic with a version
  script and `-static -no-pie`) linked by GNU ld 2.42, LLD 23 and both bald
  personalities: every program bound and printed the same definitions (or
  both linkers refused).

## Re-run of older suites

`audit34_{archdyn, fixregress, fixregress2, fixregress3, fixregress4,
fixregress6, gnudefault, layout, minorarch, ppc64, relocpack, script3,
scriptdyn, xarch, leads, aarch64, libsearch, tlslayout, unwind, gnuopts,
lldopts, i386, x86_64}`, `audit15_ifuncfuzz`, `audit17_ifuncsweep`,
`audit11_tls`, `audit31_eh`, `audit31_ifunc`, `audit8_archives`,
`audit9_libsearch`, `audit14_ehfuzz`, `audit17_archsweep`,
`elf_archive_{backlog, order_metadata, speculative_replay}`,
`elf_cold_tls_instructions`, `elf_cold_weak_tls`, `elf_dso_notype_tls`,
`ifunc_order`: all pass except the failures FIXREGRESS9 recorded
(`audit34_x86_64` 01, 03–06; `elf_dso_notype_tls::lld_whole_archive_…`;
`ifunc_order` `.dynsym` order; `elf_cold_tls_instructions::loongarch{32,64}`;
i386 `crti.o`/`Scrt1.o` host gaps) and one more, below.

## Seen, not counted

- `elf_cold_tls_instructions::sparc64_runtime_weak_tls_instructions_follow_the_scanned_form`
  fails: for an undefined weak initial-exec `hook` in `-pie --no-relax`
  with `-z nodynamic-undefined-weak` or `--no-dynamic-linker`, bald
  rewrites the IE sequence to local-exec and allocates no GOT slot, so the
  test's "slot inside `.got`" assertion fails. GNU ld 2.44
  (sparc64-linux-gnu) produces byte-identical code (`sethi 0x3fffff; xor
  -1024; mov; add %g7`), no GOT slot and no dynamic relocation, so bald
  equals the reference; the test's expectation is stale.
- ld.lld mode, dynamic `-no-pie`: `__rela_iplt_end - __rela_iplt_start`
  is 0 where LLD 23 spans its `.rela.plt` (48 bytes on x86-64, 72 on
  AArch64, for two JUMP_SLOTs). Only static start-up code walks this
  range, and it would misapply JUMP_SLOTs as IRELATIVE if it did, so no
  program behaves differently (value-only; related to A34-SYMVAL-04).
