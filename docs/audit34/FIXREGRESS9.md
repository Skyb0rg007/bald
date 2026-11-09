# Audit 34 (round 12) — FIXREGRESS9: regressions in fixes landed after FIXREGRESS8

Round 12 strict criteria: only (A) run-time divergences, (B) linker
crashes, (C) output a real consumer misreads, and (D) valid links refused
are counted.

Method (as FIXREGRESS8): the source-changing commits on main after
FIXREGRESS8's base (`7541a69b0b`) up to `11d4417d4f` (`git log
7541a69b0b..origin/main -- 'crates/*/src/**'`: 20 commits, including the
merged "latest hundred" repair batch `5859016e5e`/`5d88305c28`, the IFUNC
route and protected-alias merge `8fc497af46`, the x86-64 GNU local-dynamic
TLS change `b269574c97`, the strip-all repair `6d82d4b1cb`, the lld header
table `a4c8d06a76`, the script-read settling `1f8adc4e05`, and the
archive-index / LLD archive-drain series `39af08586d`, `987238942e`,
`1512277121`, `49ea95f840`, `7c61045842`). (1) Run the round-10 and
round-11 strict files against the shared debug binary rebuilt from
`11d4417d4f` (2026-11-09 22:24 UTC); (2) for each repaired finding, link
neighbouring inputs (other architectures, personalities, output kinds)
and RUN them against GNU ld 2.42 (native), GNU binutils 2.44 cross and
LLD 23.1.1; (3) re-run older program-executing suites for the touched
areas.

Tests: `crates/bald/tests/audit34_fixregress9.rs` (e2e) and
`crates/bald-layout-symbol-range/tests/stripped.rs` (unit).

| ID | Title | Category | Severity | Location | Test | Status |
|----|-------|----------|----------|----------|------|--------|
| A34-FIXREGRESS9-01 | ld.lld mode: `-s`/`--strip-all` with any reference to `__init_array_end` (`__fini_array_end`, `__preinit_array_end`) panics (index out of bounds into the empty section-index table: no `.symtab` is written). glibc's static start-up names these, so every `gcc/clang -fuse-ld=lld -static -s` and `-static-pie -s` program fails to link (x86-64 and AArch64); LLD 23 links and runs them. Regression from `5859016e5e` (added `lld_end_section`); neighbour of A34-RELOCRUN-01, whose repair `6d82d4b1cb` covered only GNU mode's `apply_locality` | B | crash | `crates/bald-layout-symbol-range/src/lib.rs` `lld_end_section` (from `bald-layout-assign-values` `script_symbol_shndx`) | `audit34_fixregress9.rs::lld_strip_all_with_an_init_array_end_reference_links_and_runs`; `bald-layout-symbol-range/tests/stripped.rs::lld_end_section_without_a_symbol_table_has_no_index` | fixed (unit test passes with the fix and fails without it; the e2e test fails on the shared binary built from `11d4417d4f` and needs a rebuild to pass) |

## Strict files on `11d4417d4f`

Now passing (repaired): `audit34_loadersem::a34_loadersem_01`,
`audit34_ccflags::a34_ccflags_01` (IFUNC IRELATIVE without JUMP_SLOTs),
`audit34_symrun::a34_symrun_04` (gnu2 TLSDESC local-dynamic),
`audit34_fixregress7::gnu_lazy_tls_descriptors_stay_outside_relro`,
`audit34_relocrun::gnu_strip_all_with_an_undefined_weak_symbol_links_and_runs`
(A34-RELOCRUN-01, fixed by `6d82d4b1cb`: confirmed end to end) and
`audit34_ltorun::gnu_strip_all_non_pie_with_an_undefined_weak_reference_links_and_runs`.
Every other test in symrun, loadersem, perun, fixregress7, fixregress8,
tlsrun, relocrun, scriptrun and ltorun still fails, each for its
recorded reason.

## Repaired rules checked against neighbours (clean at run time)

- IFUNC records (`8fc497af46`): a freestanding program with a global and a
  local IFUNC called directly, through data pointers and an address
  comparison, in `-no-pie`, `-pie`, `-z now` (dynamic, `--no-as-needed`
  library and no JUMP_SLOT) and `-static` (own `__rel[a]_iplt` walk), `-fPIC`
  and `-fno-pic`, on x86-64, i386, AArch64, ARM, RISC-V 64, s390x,
  LoongArch64 and ppc64le under qemu: bald GNU mode gives the reference
  answer wherever GNU ld 2.44 does (s390x GNU 2.44 programs fault where
  bald's run; LoongArch `-fno-pic -pie` GNU breaks pointer equality where
  bald keeps it), and ld.lld mode equals LLD 23 everywhere. gcc programs
  with IFUNCs (`-fno-plt`, `-fPIC`, `-static-pie`, `-z now`) on x86-64,
  AArch64 and RISC-V 64: all equal GNU ld.
- x86-64 GNU local-dynamic TLS (`b269574c97`): local-dynamic, gnu2
  local-dynamic, global-dynamic, gnu2, `-mcmodel=medium/large`, `-fno-plt`,
  `-O0` in `-no-pie`, `-pie`, `-static`, `-static-pie`: all equal GNU ld
  2.42; hand-written `DTPOFF32` in data, gnu2 `_TLS_MODULE_BASE_` and
  `@dtpoff` in code give GNU's values.
- Lazy TLSDESC (FIXREGRESS7-01 repair): x86-64 and AArch64 libraries and
  dlopen'ed modules with TLSDESC, lazy and `-z now`: slots outside RELRO
  when lazy, programs run as GNU's (AArch64 and RISC-V too).
- Strip-all (`6d82d4b1cb`): undefined weak function/data/hidden with
  `-s`, `-x`, `-X`, `--strip-debug`, `--gc-sections -s`,
  `--retain-symbols-file`, in `-no-pie`, `-pie`, `-static` and with a
  library, x86-64, AArch64, RISC-V: equal GNU ld. ld.lld mode: -01.
- Header placement (`83b77ab74a`, `7ae72dff30`, `a4c8d06a76`): programs
  with `-z [no]separate-code`, `-Ttext-segment`, `-Ttext`, `-Tdata`, `-N`,
  `-n`, `--no-rosegment`, page sizes, `-z norelro` (GNU mode) and
  `--image-base`, `-N`, `--no-rosegment` (lld mode), x86-64 and AArch64:
  all run as the reference's (where LLD 23's `-static-pie -N` program
  faults, bald's runs).
- Archive index and LLD drain series: 250 random programs (3–8 members
  with overlapping strong/weak definitions in 1–3 archives, repeated
  archives, groups, loose objects) linked by GNU ld 2.42, LLD 23 and both
  bald personalities: every bound definition equal, except a deliberate
  divergence (below). Stale or partial GNU indexes follow GNU ld.
- C++ program (exceptions, threads, `thread_local`, static constructors,
  iostream) in both personalities, four output kinds, `-s`,
  `--gc-sections`, `-z now`, x86-64 and AArch64: equal to the reference
  except -01.

## Re-run of older suites

`audit34_{archdyn, fixregress, fixregress2, fixregress3, fixregress4,
fixregress6, gnudefault, layout, minorarch, ppc64, relocpack, script3,
scriptdyn, xarch, leads, aarch64, libsearch, tlslayout, unwind, gnuopts,
lldopts, i386, x86_64}`, `audit15_ifuncfuzz`, `audit17_ifuncsweep`,
`audit11_tls`, `audit31_eh`, `audit31_ifunc`, `audit8_archives`,
`audit9_libsearch`, `audit14_ehfuzz`, `audit17_archsweep`,
`elf_archive_{backlog, order_metadata, speculative_replay}`,
`elf_cold_tls_instructions`, `elf_cold_weak_tls`, `elf_dso_notype_tls`,
`ifunc_order`: all pass except recorded failures (`audit34_x86_64` 01, 03–06;
`elf_dso_notype_tls::lld_whole_archive_…`, A34-ELFREL-05), host-library gaps
(i386 `crti.o`/`Scrt1.o` missing for `audit15_ifuncfuzz` i386 and
`audit31_eh` i386) and the not-counted items below.

## Seen, not counted

- `elf_cold_tls_instructions::loongarch{32,64}_runtime_weak_tls_*` now
  fail: in a `-pie --no-relax -z nodynamic-undefined-weak` link the local
  GD slot's module word is written as 1 with no `DTPMOD` record. The main
  executable is always TLS module 1, so the program reads the same value
  (structural only).
- `ifunc_order::lld_selected_archive_members_insert_undefined_names_at_load_time`
  and `lld_raw_symbol_insertion_order` now fail on `.dynsym` order only
  (same members extracted, same bindings).
- GNU mode, an archive map listing a duplicate symbol out of member order
  (`foo`→second member before `foo`→first): GNU ld follows map order, bald
  member order. No archiver writes such a map.
- GNU mode resolving a later object's reference from an earlier archive
  (`main.o libh.a late.o`): GNU ld refuses, bald links; documented
  (docs/compatibility.md, circular archives link without `--start-group`).
