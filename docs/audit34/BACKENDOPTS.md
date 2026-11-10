# Audit 34 (round 15) — BACKENDOPTS: back-end-dependent GNU options and defaults

Repair status (2026-11-10): the round-15 findings below are repaired; see
[repair details and validation](round15-repairs.md). Table statuses describe
the discovery baseline. Earlier-round findings remain separately tracked.

Round 15 strict criteria (Round 10 rules: only (A) run-time divergences,
(B) linker crashes, (C) output a real consumer misreads and (D) valid links
refused are counted). Every value was checked individually (exit status or
each printed field per case, no hashes).

Method: the GNU rule for each option was read from the binutils-2.44 sources
(`bfd/elf*-<arch>.c`, `bfd/elflink.c`, `ld/emultempl/elf.em`,
`ld/emulparams/*.sh`, `ld/configure.ac`), then the same objects were linked
by GNU ld 2.44 (Debian `binutils-<triplet>` 2.44-3 cross linkers), LLD
23.1.1 and bald in both personalities and run under qemu-user with Ubuntu
glibc 2.39 cross sysroots (x86-64 natively) on x86-64, i386, AArch64, ARM
(armhf), RISC-V 64, ppc64le, ppc64 ELFv1, ppc32, s390x, LoongArch64,
SPARC64, m68k and SH-4 (clang 18 for C, GCC 13 for SH-4, llvm-mc for the
freestanding repros). Programs observe the option's effect at run time:
weak functions/objects supplied by `LD_PRELOAD`, address equality between
modules, writes to copy-relocated and protected data, the `[stack]`
permissions in `/proc/self/maps`, and a mixed TLS/global/PLT program under
each option set (exe and PIE).

Tests: `crates/bald/tests/audit34_backendopts.rs`. The run-time half needs
the cross loader: `BALD_A34_SYSROOT_<ARCH>` (or `/usr/<triplet>`); without
it the tests still fail on the loader-visible records that decide the value.
All three were run with the sysroots present (they ran under qemu and
failed for the stated reason).

| ID | Title | Category | Severity | Offender | Test | Status |
|----|-------|----------|----------|----------|------|--------|
| A34-BACKENDOPTS-01 | GNU mode ARM, s390x, SPARC64, ppc32 non-PIE: an undefined weak function that is also called through the PLT (ppc32: any undefined weak with a read-only reference) keeps a symbolic `R_ARM_ABS32`/`R_390_64`/`R_SPARC_64`/`R_PPC_ADDR32` for a `.data` word naming it; GNU ld 2.44 resolves the word to 0 (`allocate_dynrelocs` drops `non_got_ref` relocations of non-PIC executables). With `LD_PRELOAD` defining it, the word holds the preloaded function while the code's own `wf` is 0: exit 5 vs GNU's 1. A34-ARCHDYN-09/FIXREGRESS-05 only settle data-only weak words | A | wrong-output (run time) | `crates/bald-layout-dyn-inputs/src/weak.rs` `direct_zero` (whole import kept when `plt_call()`/`got()`), gate in `inputs.rs` `collect` (`Ppc32` excluded) | `a34_backendopts_01_non_pie_called_weak_function_data_word_stays_zero` | failing |
| A34-BACKENDOPTS-02 | GNU mode ppc32 non-PIE `-z dynamic-undefined-weak`: absolute code references (`lis/addi wd@ha/@l`) to an undefined weak get no dynamic record; GNU ld 2.44 (the option exists for x86 and PowerPC) writes `R_PPC_ADDR16_HA`/`_LO wd` text relocations, so a preloaded `wd = 7` is read: exit 7 vs bald's 1 | A | wrong-output (run time) | GNU-mode ppc32 undefined-weak import decision (`crates/bald-layout-dyn-inputs/src/inputs.rs` `collect`: the `dynamic_undefined_weak == Some(true)` import is x86-only) with the ppc32 `R_PPC_ADDR16_*` scan | `a34_backendopts_02_ppc32_dynamic_undefined_weak_binds_absolute_code_references` | failing |
| A34-BACKENDOPTS-03 | Both `--relax` and default links of SH-4 objects assembled for relaxation (`gcc -mrelax`, `as --relax`) are refused: "R_SH_CODE is not supported on sh4" (also `R_SH_DATA`/`LABEL`/`ALIGN`/`USES`/`COUNT` and the assembler-left `R_SH_DIR8WPL`/`R_SH_IND12W`); GNU ld 2.44 links them with and without `--relax` and the program exits 5 under qemu-sh4 | D | rejection | `crates/bald-reloc-scan-sh4/src/lib.rs` `scan`, `crates/bald-output-apply-sh4` | `a34_backendopts_03_sh4_mrelax_objects_link_and_run` | failing |

## Not counted

- Known, not refiled: `-z nodynamic-undefined-weak` is still applied in GNU
  mode on ARM, RISC-V, s390x, LoongArch64 (executable and PIE), SPARC64,
  m68k and SH-4 PIE and `-shared` (A34-FIXREGRESS11-01; GNU ld 2.44 keeps the
  weak dynamic, `LD_PRELOAD` binds it). The positive `-z
  dynamic-undefined-weak` is likewise honoured outside x86/PowerPC by the
  same `arch.is_aarch64()` gate (no run-time difference seen, since bald
  already keeps those weak symbols dynamic). On m68k the nodyn PIE/`-shared`
  programs crash, but clang's m68k `R_68K_GOT16` code also crashes with GNU
  ld for a hidden weak, so that crash is not attributed to bald.
- Debian's binutils 2.44 is configured `--disable-default-execstack`: an
  input without `.note.GNU-stack` gives an RW stack there, while upstream
  2.44 (`DEFAULT_LD_EXECSTACK=1`), Ubuntu's 2.42 and bald give RWE on the
  targets whose backend keeps `elf_backend_default_execstack` (x86, ARM,
  ppc32, s390x, SPARC64, m68k, SH-4). bald follows upstream. Likewise
  Debian's default `--hash-style=gnu` vs bald's `both` (no run-time effect).
  Ubuntu's GCC passes `-z now`/`-z relro`/`--hash-style=gnu` itself; the
  linker defaults (lazy, relro) match GNU on every target.
- SPARC64 default `max-page-size` 0x2000 (GNU 0x100000): layout only; 8 KiB
  is the SPARC64 Linux page size and the programs run. With `-z
  max-page-size=0x1000` GNU's SPARC64 program does not load and bald's runs.
- GNU ARM `-z nocopyreloc` links (dynamic text relocations) but its program
  reads the library's `int v = 5` as 0; bald refuses the link. sh4: GNU
  links a copy relocation against protected data with "dangerous" (glibc
  warns at run time and the module copies disagree); bald refuses.
  i386 `-z nocopyreloc` and ppc32 protected-data copies that GNU refuses
  are linked by bald and run correctly (accepts-invalid).
- `--pic-veneer` is accepted on every target (GNU: ARM only). ld.lld mode
  ignores `-z ifunc-noplt` with a warning; LLD 23's output for it is
  refused by glibc ("unexpected reloc type"), bald's runs.
- GNU 2.44 SH-4 `-fPIE -mrelax` PIE calls the wrong function (`gfun(7)` 14)
  — a GNU defect, not compared further.

## Checked and clean

Option acceptance (33 `-z`/long options, every target, both personalities
against GNU ld 2.44 and LLD 23); undefined weak functions/objects through
calls, GOT, address tests and data words with `-z [no]dynamic-undefined-weak`
in executables, PIEs and libraries apart from the rows above (and LLD 23 vs
ld.lld mode everywhere, where LLD honours both switches); `-z nocopyreloc`
and protected data/functions with `-z indirect-extern-access`, `-z
noextern-protected-data`, `-Bsymbolic` (PIE, x86-64, i386, AArch64, ARM,
RISC-V, ppc64le, ppc32, s390x, LoongArch64, SPARC64); stack executability
for every combination of note-less inputs and `-z [no]execstack`; a
TLS/PLT/global program under `-z separate-code`, `-z noseparate-code`,
`-z max-page-size`/`-z common-page-size` (4 KiB–2 MiB), `-z now`, `-z
[no]relro`, `-z text`/`notext`, `--hash-style`, `--relax`/`--no-relax`,
`-z unique-symbol`, `--no-undefined-version` (both personalities, and
LLD-only `-z rel[a]`, `-z pack-relative-relocs`, `--apply-dynamic-relocs`,
`-z nognustack`); default text-relocation acceptance per target; PT_LOAD
alignment, RELRO and `DT_FLAGS` defaults per target.
