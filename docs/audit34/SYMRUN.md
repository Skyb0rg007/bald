# Audit 34 — symbol kind × reference form × output kind run-time matrix (SYMRUN)

Round 10 strict criteria: only run-time divergences (A), linker crashes
(B), output a real consumer rejects or misreads (C) and refused valid links
(D) are filed.

Method: one C program (`refs.c` compiled as several translation units:
the output kind's own code model, `-fPIC` GD, `-fPIC` IE, local-exec, and
TLS descriptors where the compiler has them; `defs.c`; a shared library;
a dlopened library) covering defined local / default / protected / hidden
symbols, hidden definitions referenced with default visibility, undefined
weak (default, hidden, and hidden-by-merge), weak and common definitions,
`SHN_ABS` object symbols (default and hidden), `--defsym` and script
numeric absolutes, a `--defsym` expression relative to a defined symbol,
`__start_`/`__stop_` bounds, local, global and hidden IFUNCs, TLS in every
model, a library's functions, data, protected function/data and weak data
alias, and symbols defined only in a dlopened library; each referenced by
PC-relative code, GOT load, `.data`, `.data.rel.ro` and `.rodata` words,
PLT calls, cross-module pointer comparison and TLS access. Output kinds:
non-PIE, PIE, static, static PIE, shared library linked by and dlopened from
a PIE. Targets: x86-64 and i386 (native), AArch64, ARM (hard-float),
RISC-V 64, ppc64le, s390x, LoongArch64 (qemu-user, Ubuntu glibc 2.39 cross
sysroots). Each cell linked by GNU ld 2.44 (Ubuntu cross builds), LLD
23.1.1, and bald as `ld` and `ld.lld`; the printed values (address
equalities, call results, `&weak == 0`, absolute values, TLS values) were
compared per personality. Where the references disagree the ABI decided.

Tests: `crates/bald/tests/audit34_symrun.rs`.

| ID | Title | Category | Offender | Test | Status |
|---|---|---|---|---|---|
| A34-SYMRUN-01 | GNU mode `-pie`/`-static -pie`: the GOT slot of a `--defsym`/script numeric absolute (`abs = 0x5678`) gets a `*_RELATIVE` record, so the program reads load base + 0x5678, on LoongArch, ppc32, ppc64 PC-relative (`@got@pcrel`) code and AArch64 under `-z pack-relative-relocs`; GNU ld 2.44 there (and LLD 23) keep 0x5678 with no dynamic relocation (GNU's x86, AArch64-without-RELR, RISC-V, ARM and s390x back ends do relocate, which bald copies for every target) | A (wrong run-time value) | `crates/bald-elf-absolute-assignments/src/lib.rs` `moving_absolute` (all targets) → `GF_BASE_REL` in `crates/bald-reloc/src/lib.rs` `build_global_flags` | `a34_symrun_01_loongarch_gnu_static_pie_got_slot_of_a_defsym_absolute_is_not_relocated` (runs under qemu-loongarch64), `a34_symrun_01b_ppc_gnu_pie_got_slot_of_a_defsym_absolute_is_not_relocated` | fixed (baseline failed; candidate 82588e4b4231 regression passes) |
| A34-SYMRUN-02 | GNU mode AArch64 non-PIE: a data word (`R_AARCH64_ABS64`, from `-fPIC` code's `void *w = pf;`) naming a library's protected function is refused ("non-PIC code takes the address of a protected function"); GNU ld 2.44 links it (canonical PLT) and LLD 23 links it (symbolic `ABS64`) | D (valid link refused) | `crates/bald-layout-dyn-imports/src/lib.rs` `canonical_unless_protected` | `a34_symrun_02_aarch64_gnu_data_word_naming_a_library_protected_function_links` | fixed (baseline failed; candidate 82588e4b4231 regression passes) |
| A34-SYMRUN-03 | GNU mode s390x `-z nocopyreloc`: an executable's `larl`/`lgrl`/`lgfrl` to a library object becomes a `R_390_64` text relocation at the 4-byte immediate (the loader writes an 8-byte absolute address over the instruction: SIGILL under qemu-s390x + glibc 2.39); GNU ld 2.44 writes `R_390_PC32DBL` (incomplete A34-FIXREGRESS-17 repair) | C (loader-applied record of the wrong type; run-time crash) | `crates/bald-reloc-scan/src/lib.rs` `loader_type_word` (no s390x arm) | `a34_symrun_03_s390x_gnu_nocopyreloc_text_relocation_keeps_pc32dbl` | fixed (baseline failed; candidate 82588e4b4231 regression passes) |
| A34-SYMRUN-04 | GNU mode x86-64 executables (non-PIE, PIE, static, static PIE): a TLS-descriptor local-dynamic sequence (`_TLS_MODULE_BASE_@tlsdesc` + `x@dtpoff`, gcc `-O2 -mtls-dialect=gnu2`) relaxes to block end + DTP offset (`mov $0`; `lea 4(%rax)`), so the program reads the wrong thread-local (prints `32598 99886912` for `25 23`); GNU ld 2.44 resolves `DTPOFF32` to the TP offset there and LLD 23 keeps the base at the block start. Regression from 3e375755f9 (A34-TLSLAYOUT-04 repair) | A (wrong run-time value) | `crates/bald-layout-assign-symbols/src/prep.rs` `Prep::module_base` vs the x86-64 `R_X86_64_DTPOFF32` apply rule | `a34_symrun_04_x86_64_gnu_tlsdesc_local_dynamic_relaxes_to_the_tp_offset` | [fixed](recent100-2026-11-09/integration/15e53a1287db-functional/validation.md) |

Final verification on `15e53a1287db8943203a0333402ac1974db674c8`: SYMRUN-04 passes as the paired GNU TLSLD/DTPOFF completion of selected TLSLAYOUT-04, with fresh boundary and runtime checks. It does not enlarge the selected 100; [evidence](recent100-2026-11-09/integration/15e53a1287db-functional/validation.md). Other SYMRUN findings remain open.

Verification: each test fails on `8956e35152`-era main (`/home/user/bald`'s
`cargo test -p bald --test audit34_symrun`) for the stated reason; the
expected behaviour was checked against GNU ld 2.44 (Ubuntu cross builds)
and LLD 23.1.1 with the same inputs, and SYMRUN-01's LoongArch test runs the
program under qemu-loongarch64 (GNU ld 2.44 and LLD 23: exit 0; bald GNU
mode: exit 1).

Also covered and clean (bald matched the reference of its personality, or
the ABI where the references were wrong): the matrix above plus `-O2`,
gcc-compiled objects (x86-64, i386, AArch64, RISC-V; x86-64 PIE copy
relocations), extra code models (x86-64 `-mcmodel=large` PIC and non-PIC,
`-fno-plt`; AArch64 `-mcmodel=tiny`; ARM Thumb and `-mlong-calls`; RISC-V
`medlow`, `-mno-relax`; ppc64le POWER10 pcrel, `-mcmodel=small/large`;
LoongArch `medium`/`extreme`, `-mrelax`), `-z now`, `-Bsymbolic`,
`--gc-sections`, `--no-relax`, `-z nocopyreloc`, `-z pack-relative-relocs`,
`-z notext` with non-PIC code in PIE/`-shared`, data words with +/-6 addends
(REL and RELA targets), `--defsym`/script aliases of functions, data and
hidden symbols, interposition of library definitions by the executable,
`STB_GNU_UNIQUE` objects defined in both executable and library, and
executable symbols (`-E`, including protected data) referenced from a
dlopened library.

Not counted:
- Reference bugs where bald is right: GNU ld 2.44 adds the load base to
  `SHN_ABS` object symbols reached through relaxed GOT loads (AArch64,
  RISC-V, s390x, ARM data words), LLD 23 does on ppc64le TOC relaxation;
  GNU's cross-module IFUNC address inequality in non-PIE AArch64/ARM/RISC-V/
  LoongArch executables; GNU ARM copy-relocating a protected object; GNU
  LoongArch wrapping `pcalau12i` to an absolute symbol in non-PIE output
  (bald refuses "out of range"); GNU/LLD crashes (s390x PIE/static-PIE local
  IFUNC, LLD s390x static PIE, GNU assertion failures on LoongArch PIE and
  AArch64 `-shared -Bsymbolic`).
- ld.lld mode i386/x86-64 `-shared -Bsymbolic` (or protected) IFUNC called
  only through its own `.iplt` gets `R_*_NONE` instead of `R_*_IRELATIVE`
  and segfaults: same root cause as A34-LOADERSEM-01 (no `JUMP_SLOT` in the
  output), not refiled.
- `--defsym alias=ifunc`: GNU ld 2.44 itself gives the alias a different
  address from the IFUNC in non-PIE/static executables and LLD 23 crashes,
  so bald's ld.lld-mode inequality is not filed.
- `--defsym rel=g_data+8` is absolute in GNU ld (and bald's GNU mode) and
  section-relative in LLD (and bald's ld.lld mode); ARM GNU's data word
  happens to be relocated only because GNU ARM relocates every absolute.
