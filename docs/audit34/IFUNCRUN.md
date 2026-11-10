# Audit 34 — systematic IFUNC run-time matrix (IFUNCRUN)

Round 13 strict criteria (Round 10 rules): only run-time divergences (A),
linker crashes (B), output a real consumer rejects or misreads (C) and
refused valid links (D) are filed.

Method: one generated program per configuration — an executable (two
objects), `libA.so` and `libB.so` (`libB` needs `libA`; the executable links
`-lB -lA`) — observing every IFUNC kind: static, global, hidden, protected
and weak IFUNCs in the executable and in `libA`, an IFUNC exported from
`libB`, executable IFUNCs referenced from the libraries, an
`__attribute__((alias))` alias, a `--defsym` alias and a script alias
(`a_ds = a_g;`), an IFUNC that `libB` interposes with a plain function and
one a version script makes local. For each symbol and module the program
prints the implementation reached by a direct/PLT call, the addresses taken
in code (PC/TOC-relative or GOT), in `.data` and in `.data.rel.ro`, their
equality across all three modules, the result of calling each pointer, and
calls through pointers stored by another module, plus alias/target address
equality per module. Variants: resolvers that read relocated data or call
another IFUNC, `-r` links of each module first. Options: none,
`-Bsymbolic`, `-Bsymbolic-functions`, `--dynamic-list`,
`--dynamic-list-data`, version-script `local:`, `-z now`,
`-z pack-relative-relocs`, `--gc-sections` (with `-ffunction-sections`),
`--export-dynamic`, `--icf=all`; `-fno-plt` code; output non-PIE, PIE,
static, static PIE (where the sysroot has `rcrt1.o`) and shared. Compiled by
clang 18 (`-fsemantic-interposition` for the libraries) against glibc 2.39
cross sysroots, linked by GNU ld 2.44 (Ubuntu cross builds), LLD 23.1.1
and both bald personalities, and run under qemu-user (x86-64 natively).
bald's GNU mode is compared with GNU ld 2.44, its ld.lld mode with LLD 23
(GNU ld 2.44 where LLD lacks the target).

Tests: `crates/bald/tests/audit34_ifuncrun.rs`.

| ID | Title | Category | Severity | Offender | Test | Status |
|---|---|---|---|---|---|---|
| A34-IFUNCRUN-01 | Both modes, ppc64 ELFv1 (PIE, non-PIE, static, `-shared` with hidden/protected IFUNC): once `&f` of an IFUNC is taken TOC-relatively (`addis/addi f@toc`, clang's code for a module-local function's address), `bl f` branches to the canonical `.iplt` descriptor (data) instead of its `.text.iplt` stub: SIGSEGV at the first call. GNU ld 2.44 links the PIE/`-shared` forms and the call runs (it refuses the static/non-PIE form) | A | wrong-output (run time: crash) | crates/bald-ppc64-calls/src/lib.rs `Calls::plan` / `local_branch` (`address_stub` recognizes a canonical IFUNC only on ELFv2) | `a34_ifuncrun_01_ppc64_elfv1_call_of_address_taken_ifunc_enters_its_stub` | fixed (`3c817515d0`) |
| A34-IFUNCRUN-02 | ld.lld mode, i386 `-shared` with `-Bsymbolic` or `--dynamic-list`: a `--defsym ds=g` (or script) alias of IFUNC `g` named by a data word makes `g` canonical, so `g` is exported as `FUNC` at its PIC `.iplt` entry; a non-PIE executable calling `g` enters it with its own `%ebx` and segfaults. LLD 23 (and GNU ld 2.44, bald's GNU mode) keep `g` `IFUNC` and the program exits 42 | A | wrong-output (run time: crash) | crates/bald-layout-ifunc-aliases/src/lib.rs `canonicalize` (alias canonicalization spread to the target) | `a34_ifuncrun_02_i386_lld_shared_defsym_alias_keeps_exported_ifunc_callable` | fixed (`3c817515d0`) |
| A34-IFUNCRUN-03 | ld.lld mode, s390x and LoongArch64 static PIE (and static): a lone `--defsym ds=g_ifunc` alias of an IFUNC made canonical by absolute words gets its own `.iplt` entry, so `&ds != &g_ifunc` through the GOT and data words (exit 1); LLD 23 gives both names one entry (exit 0), as bald does on x86-64, AArch64, RISC-V and ppc64le and in GNU mode | A | wrong-output (run time: two addresses for one function) | ld.lld-mode canonical IFUNC alias unification (crates/bald-layout-ifunc-aliases/src/lib.rs `canonicalize`, fed by crates/bald-layout-dyn-inputs/src/inputs.rs) | `a34_ifuncrun_03_s390x_lld_static_pie_defsym_alias_shares_the_canonical_ifunc_address` | fixed (`3c817515d0`) |

Verification: all three tests fail on `2d77bf9e4f`/`554590da65` main
(`/home/user/bald`'s `cargo test -p bald --test audit34_ifuncrun`) for the
stated reason, and their controls pass: -01's program without the `&f`
reference exits 42 in both modes; -02's library without `-Bsymbolic` /
`--dynamic-list` exits 42; -03's GNU-mode link exits 0. Not repaired: each
needs a whole-linker rebuild to verify. -01's likely repair is to let
`address_stub` recognize ELFv1 `.iplt` descriptor slots (offset a multiple
of 24 below `count * 24` from `igot`) so the call takes the stub at the same
index.

Coverage (each cell compared GNU ld 2.44 ↔ bald GNU mode and LLD 23 ↔ bald
ld.lld mode): x86-64, i386, AArch64, RISC-V 64 — 4 output kinds × {plain,
`-fno-plt`} × {base, executable IFUNCs used by libraries, resolver chains,
script alias} × 11 option sets (≈950 configurations), plus `-r` and
resolver-reads-relocated-data variants; ARM/Thumb, ppc64le, s390x,
LoongArch64, sparc64, ppc32 and ppc64 ELFv1 with 7 option sets × {base,
executable IFUNCs used by libraries, `-r`} (≈600 configurations).
Targeted extras: IFUNCs as `.init_array`/`.preinit_array` entries, `--wrap`
of an IFUNC, `-z ifunc-noplt`, `--icf=all|safe` folding resolvers and
look-alike functions, ppc64le GNU-style inline-PLT (`PLTSEQ`/`PLTCALL`)
calls of executable, library, hidden and protected IFUNCs (PIE, non-PIE,
static, `-Bsymbolic`, `-z now`), `dlsym` of every exported IFUNC compared
with each module's address.

## Seen, not counted

- Known and not refiled: sparc64/LoongArch protected IFUNC GOT slots
  (A34-DYNRUNARCH-04: libraries' `&a_p` crash), LoongArch/ppc64
  `-Bsymbolic-functions` IFUNC binding (A34-DYNRUNARCH-01..03), GNU-mode
  `--defsym` alias with other assignments (A34-SYMRUN2-01), and in ld.lld
  mode a script alias (`a_ds = a_g;`) or `--defsym` alias beside another
  assignment of an IFUNC getting its own address (`&a_ds != &a_g` with
  `-Bsymbolic`, static and static PIE on every target): the alias is not
  recorded in ld.lld mode (`script_symbols_observed`, the A34-SYMRUN2-03
  root), so `canonicalize` cannot chase it.
- IFUNC resolvers that call another IFUNC: the result depends on the order
  of `IRELATIVE` records (bald's ld.lld mode uses a different `.iplt` slot
  of three equal-resolver aliases than LLD; static and `-Bsymbolic` programs
  crash or pick the other implementation; GNU ld 2.44 itself asserts in
  ld.so). glibc and GCC do not support resolvers that depend on other
  IFUNC relocations, so this is not filed. Resolvers that only read
  `RELATIVE`-relocated data behave identically everywhere.
- ld.lld mode on ppc64 ELFv1 (LLD 23 refuses ELFv1): `__attribute__((alias))`
  and `--defsym` aliases of an IFUNC differ from the target in static
  executables (LLD's own one-entry-per-symbol rule; no reference).
- Reference defects where bald gives the C-correct result: GNU ld 2.44
  `dlsym` of a non-PIE executable's IFUNC differing from `&f` (RISC-V,
  AArch64 `-fno-plt`), alias inequality in static AArch64/s390x/RISC-V
  executables, GNU ppc64le/ppc64 code addresses of hidden/protected/local
  IFUNCs that call the resolver, GNU ARM SIGILL, s390x SIGSEGV and
  LoongArch assertion failures, GNU ppc32 "unsupported bss-plt -fPIC
  ifunc", glibc's fatal "IFUNC symbol referenced in a library is defined
  in the executable" for GNU-style PIEs (bald's GNU mode matches GNU);
  LLD 23 ppc64le/i386 PIE segfaults, `--dynamic-list` giving a
  `--defsym` IFUNC alias garbage, `-Bsymbolic` alias inequality.
- Compiler/assembler artefacts identical under every linker: clang 18
  emits `static` IFUNCs as `STB_GLOBAL`; LLVM MC folds ARM `adr`-style
  PC-relative addresses of a hidden/protected IFUNC to the resolver without
  a relocation (every linker's `&a_h` then calls the resolver).
- ld.lld mode refuses `--dynamic-list-data` (LLD 23 has no such option).

All 3 counted findings above were fixed in `3c817515d04c3bc3cbe6ef58d5ae9d281d1daada`. The [remaining Round13 report](remaining13-2026-11-10/README.md) records failing baseline reproduction, passing debug and optimized regressions, compatibility boundaries, and all 43 strict performance controls.
