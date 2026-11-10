# Audit 34 (round 14) — FIXREGRESS11: regressions in fixes landed after FIXREGRESS10

Round 14 strict criteria: only (A) run-time divergences, (B) linker
crashes, (C) output a real consumer misreads, and (D) valid links refused
are counted. Every value below was checked individually (exit codes and
printed values per case, no hashes).

Method (as FIXREGRESS10): the source-changing commits on main after
FIXREGRESS10's base (`git log 5a14812f26..origin/main -- 'crates/*/src/**'`:
97 commits up to `02a73ac90b`, including the side branch merged by
`ce9bcb713c`/`82410d4a4d` with commits dated from 2026-11-09 19:44). The
behaviour-changing ones are the open53 batch `70aa8873a0` (52 repairs:
SYMRUN-01..03, SYMRUN2-01..04, RELOCRUN-02..05, SCRIPTRUN-01..07,
SCRIPTRUN2-01..04, DYNRUNARCH-01..05, DEFSCRIPTT-01/02, FARRUN-01,
LOADERSEM-02, LTORUN-02, PERUN-01, FIXREGRESS7-02, FIXREGRESS8-01 and the
Mach-O/PE items), the merged side branch (x86-64 REX GOTPCRELX relaxation
`34048fe0b9`, symbolic IFUNC PC32 `7d5239ea6a`, ELFv1 IFUNC records
`43bda222d8`/`68a564018b`/`1e8bc05eab`, AArch64/RISC-V/SPARC/s390x/
LoongArch policy batches `ce5648328b`..`0262b080f9`, PE/COFF LTO work) and
the GOT bookkeeping series `2445e857f2`, `a3eaa679ba`, `98aa38cbfe`.
(1) Run the round-10..13 strict files on the shared debug binary rebuilt
from `02a73ac90b` (2026-11-10 07:10 UTC); (2) for each newly passing test,
link neighbouring inputs and RUN them against GNU ld 2.44 (cross, from
`GNUDEFAULT/b244`), GNU ld 2.42 (native) and LLD 23.1.1; (3) re-run older
program-executing suites for the touched areas.

**Result: 3 strict-criteria bugs (3 A): one regression from the
A34-DEFSCRIPTT-02 repair and two incomplete repairs.**

| ID | Title | Category | Severity | Location | Test | Status |
|----|-------|----------|----------|----------|------|--------|
| A34-FIXREGRESS11-01 | GNU mode, RISC-V (and ARM, s390x, LoongArch64, m68k, SH-4 `-pie`/`-shared`, SPARC64 `-shared`): `-z nodynamic-undefined-weak` is still applied (undefined weak settled to 0, absent from `.dynsym`); GNU ld 2.44/2.42 ignore it outside x86 and PowerPC ("ignored" warning), so a weak function supplied by `LD_PRELOAD` is bound by GNU's program (exit 5) and not by bald's (exit 1). Incomplete A34-LOADERSEM-02 repair (AArch64 only) | A | wrong-output (run time) | `crates/bald-elf-common-policy/src/lib.rs` `dynamic_undefined_weak`, `crates/bald-elf-common-policy/src/targets.rs` `symbol_policy` (`arch.is_aarch64()`) | `crates/bald/tests/audit34_fixregress11.rs::a34_fixregress11_01_riscv_ignores_nodynamic_undefined_weak` | fixed ([verification](round14-2026-11-10/README.md)) |
| A34-FIXREGRESS11-02 | GNU mode x86-64 (and AArch64, ARM, i386, m68k, SPARC64, ppc64le): an output section `INSERT BEFORE .bss` now lies inside `[__bss_start, _end)` (`__bss_start` 0x402000, below `.keep` at 0x402050); GNU ld 2.44/2.42 put `__bss_start` after it, so a routine clearing that range wipes the inserted section only under bald (exit 1 vs 0; `-no-pie`, `-static`, `-static -pie`). Regression from `70aa8873a0` (A34-DEFSCRIPTT-02 repair) | A | wrong-output (run time) | `crates/bald-layout-insert-contract/src/bounds.rs` `evaluate` / `replay_assignments` (`__bss_start` cut-off now `.sbss`'s rank on every target) | `crates/bald/tests/audit34_fixregress11.rs::a34_fixregress11_02_insert_before_bss_stays_below_bss_start` | fixed ([verification](round14-2026-11-10/README.md)) |
| A34-FIXREGRESS11-03 | ld.lld mode, every target (x86-64 native; AArch64, RISC-V, ARM, ppc32, ppc64le, s390x, LoongArch64 under qemu), PIE/non-PIE/static/static-PIE: a `--defsym ds=g_ifunc` alias beside any other `--defsym`, or a script `ds = g_ifunc;`, gets its own `.iplt` entry: `&ds != &g_ifunc` for data words and code addresses (exit 3); LLD 23 gives one address (exit 0). IFUNCRUN attributed this to the A34-SYMRUN2-03 root, which `70aa8873a0` now marks fixed: incomplete repair | A | wrong-output (run time: one function, two addresses) | `crates/bald-layout-ifunc-aliases/src/lib.rs` `canonicalize` (script-symbol alias walk) with `crates/bald-script-symbol-types/src/lib.rs` `script_symbols_observed` | `crates/bald/tests/audit34_fixregress11.rs::a34_fixregress11_03_lld_ifunc_alias_beside_other_assignments_shares_its_address` | passing before this batch (80b813 and e155 baselines); excluded from the 13 ([verification](round14-2026-11-10/README.md)) |

## Strict files on `02a73ac90b`

Now passing (repaired by `70aa8873a0`, confirmed end to end): every test
in symrun, symrun2, loadersem, ccflags, perun, fixregress7, fixregress8,
fixregress9, tlsrun, relocrun, scriptrun2, ltorun, farrun, defscriptt and
dynrunarch, and scriptrun 01–04, 06, 07. Also passing now without a claimed
repair: `audit34_ifuncrun::a34_ifuncrun_01_…` (static ELFv1; see below) and
all six `audit34_x86_64` tests (A34-X86_64-01, 03–06, repaired by the merged
`34048fe0b9`/`7d5239ea6a`/`335c02fdd2`).

Still failing, each for its recorded reason: berun 01, ifuncrun 02/03,
insertrun 01–07, preemptrun 01, rrun 01 and **scriptrun 05** (see below).

## Repaired rules checked against neighbours

Clean at run time unless listed in the table:

- Absolute-symbol GOT slots (SYMRUN-01): GOT loads of `--defsym`/script
  absolutes in `-pie` and `-static -pie`, with and without `-z
  pack-relative-relocs`, on x86-64, i386, AArch64, ARM, RISC-V, ppc32,
  ppc64 (TOC and PC-relative), LoongArch: the loaded value equals GNU ld
  2.44's on every target (relaxed forms included).
- Thumb addends (FIXREGRESS7-02): `R_ARM_ABS32`/`REL32`/`MOVW`/`MOVT`
  (ARM and Thumb) on global and hidden Thumb functions with addends 0–4,
  static, `-pie`, `-shared -Bsymbolic`: equal to GNU ld 2.44 and (ld.lld
  mode) LLD 23, except the GNU quirk below.
- `.ctors`/`.dtors` (SCRIPTRUN2-03): `.ctors`, `.ctors.N`, `.init_array.N`,
  `.dtors`, `.dtors.N`, `.fini_array` collected by INSERTed `.init_array`
  and/or `.fini_array` scripts, PIE/non-PIE/static-PIE: run order equals
  GNU ld 2.42 (GNU mode) and LLD 23 (ld.lld mode).
- i386 canonical PLT (RELOCRUN-05): call-only references stay non-canonical;
  `lea f-1b`/`mov $f` against a library function compared with the
  library's GOT address: equal to GNU ld 2.42.
- TLS alignment (SCRIPTRUN-02/06): ld.lld- and GNU-mode `-static` /
  `-static-pie` with `.tdata`/`.tbss` alignments 8–4096 and `-z
  [no]separate-code`, x86-64 native, AArch64 and RISC-V under qemu: equal
  to LLD 23 / GNU ld 2.42.
- ld.lld-mode INSERT with `SUBALIGN`/`ALIGN` (SCRIPTRUN2-01): 12 anchors x 4
  alignments x PIE/non-PIE/static-PIE x `-z separate-code`: every value
  equal to LLD 23 (addresses differ only).
- TLSDESC local-dynamic (SYMRUN-04): gcc `-mtls-dialect=gnu2` and `gnu`,
  static, local, global and cross-object TLS in four executable kinds, a
  library and a lazily `dlopen`ed library: equal to GNU ld 2.42 and LLD 23.
- x86-64 REX GOTPCRELX (X86_64-01/06): 32-bit `mov`/`sub`/`and`/`cmp` on
  `%r8d`–`%r11d` against library, local, static, absolute, expression,
  undefined-weak and IFUNC symbols in four executable kinds, both modes:
  equal to GNU ld 2.42 / LLD 23.
- `-Bsymbolic` IFUNC PC32 (X86_64-03): a library's `lea gi(%rip)`, GOT
  address and data word of its own IFUNC compared with the executable's:
  equal to GNU ld 2.42 (GNU mode) and LLD 23 (ld.lld mode).
- Default-script `_edata`/`__bss_start` (DEFSCRIPTT-01/02): `.sdata`/`.sbss`
  coverage on 11 GNU targets with no script and with INSERT after
  `.rodata`/`.data`: equal to GNU ld 2.44 except item 02 and the
  value-only items below.

## Re-run of older suites

`audit34_{archdyn, fixregress, fixregress2, fixregress3, fixregress4,
fixregress6, gnudefault, layout, minorarch, ppc64, relocpack, script3,
scriptdyn, xarch, leads, aarch64, libsearch, tlslayout, unwind, gnuopts,
lldopts, i386, x86_64, scriptlayout, symval, elfdyn, dsoin}`,
`audit15_ifuncfuzz`, `audit17_ifuncsweep`, `audit11_tls`, `audit31_eh`,
`audit31_ifunc`, `audit31_weak`, `audit8_archives`, `audit14_ehfuzz`,
`audit17_archsweep`, `elf_cold_tls_instructions`, `elf_cold_weak_tls`,
`elf_dso_notype_tls`, `ifunc_order`, `weak_definitions`,
`elf_cross_relocation_contracts`, `elf_dynamic_round2`: 363 pass, 10 fail.
The failures are FIXREGRESS10's (`elf_dso_notype_tls::lld_whole_archive_…`,
`ifunc_order` symbol order, `elf_cold_tls_instructions` loongarch32/64 and
the stale sparc64 expectation, i386 `crti.o`/`Scrt1.o` host gaps in
`audit15_ifuncfuzz`/`audit31_eh`) plus two stale expectations of repaired
behaviour: `weak_definitions::a_pie_with_an_interpreter_lets_the_loader_bind_weak_calls`
still expects AArch64 to honour `-z nodynamic-undefined-weak` (the
A34-LOADERSEM-02 repair made GNU mode ignore it, as GNU ld 2.44 does), and
`ifunc_order::ifunc_binding_aliases_and_slot_order` checks AArch64
`.rela.plt` order (order only).

## Seen, not counted

- **A34-SCRIPTRUN-05 is not repaired.** open53's "verified existing repair"
  is a skip: its harness had no `gcc`, and the test returns early without
  it (0.04–0.07 s in all three open53 result files). With gcc the test
  fails on `02a73ac90b` ("INSERT addresses and program headers do not
  settle"), as SCRIPTRUN recorded.
- A34-IFUNCRUN-01 (ppc64 ELFv1 `bl` to an address-taken IFUNC) now passes
  its static test, but the PIE form its ledger also lists still crashes:
  clang `-fPIE` main taking `&f` of its own IFUNC TOC-relatively, linked
  `-pie` against glibc 2.39 by either personality, `bl f` branches to the
  `.iplt` descriptor at 0x20060 (SIGSEGV under qemu-ppc64; GNU ld 2.44
  prints 42). Same finding, still open; not refiled.
- GNU mode `INSERT BEFORE .bss` of a PROGBITS section: GNU ld 2.44 leaves
  it past `_edata`, bald puts `_edata` after it; s390x/ppc64le with any
  INSERT put `_edata` after `.sbss` (s390x) or move `.sbss` after `.data`
  (ppc64le). Value-only: no loader or start-up code reads `_edata`.
- GNU ld 2.44 `-shared -Bsymbolic` resolves `.word th - . + 1` (REL32,
  global Thumb `th`) to `th+1-P` without the Thumb bit rule it applies in
  static and PIE links; bald applies `((S + A) | T) - P` throughout (an
  even, ARM-state address would be GNU's result). Reference quirk.
- x86-64 `--defsym` absolute behind `REX_GOTPCRELX` in a PIE keeps its GOT
  slot (`RELATIVE`) where GNU ld 2.44 relaxes to `lea`; AArch64 script
  absolute relaxed to `adrp/add` where GNU keeps a `RELATIVE` slot. Same
  loaded value in both: code bytes only.
- ld.lld mode, LLD 23 itself segfaults (x86-64, gcc-compiled) or refuses
  some IFUNC alias programs; FIXREGRESS11-03 uses clang-built references
  where LLD 23 runs.
