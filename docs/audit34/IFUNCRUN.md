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
| A34-IFUNCRUN-01 | Both modes, ppc64 ELFv1 (PIE, non-PIE, static, `-shared` with hidden/protected IFUNC): once `&f` of an IFUNC is taken TOC-relatively (`addis/addi f@toc`, clang's code for a module-local function's address), `bl f` branches to the canonical `.iplt` descriptor (data) instead of its `.text.iplt` stub: SIGSEGV at the first call. GNU ld 2.44 links the PIE/`-shared` forms and the call runs (it refuses the static/non-PIE form) | A | wrong-output (run time: crash) | crates/bald-ppc64-calls/src/lib.rs `Calls::plan` / `local_branch` (`address_stub` recognizes a canonical IFUNC only on ELFv2) | `a34_ifuncrun_01_ppc64_elfv1_call_of_address_taken_ifunc_enters_its_stub` | failing |
| A34-IFUNCRUN-02 | ld.lld mode, i386 `-shared` with `-Bsymbolic` or `--dynamic-list`: a `--defsym ds=g` (or script) alias of IFUNC `g` named by a data word makes `g` canonical, so `g` is exported as `FUNC` at its PIC `.iplt` entry; a non-PIE executable calling `g` enters it with its own `%ebx` and segfaults. LLD 23 (and GNU ld 2.44, bald's GNU mode) keep `g` `IFUNC` and the program exits 42 | A | wrong-output (run time: crash) | crates/bald-layout-ifunc-aliases/src/lib.rs `canonicalize` (alias canonicalization spread to the target) | `a34_ifuncrun_02_i386_lld_shared_defsym_alias_keeps_exported_ifunc_callable` | failing |
| A34-IFUNCRUN-03 | ld.lld mode, s390x and LoongArch64 static PIE (and static): a lone `--defsym ds=g_ifunc` alias of an IFUNC made canonical by absolute words gets its own `.iplt` entry, so `&ds != &g_ifunc` through the GOT and data words (exit 1); LLD 23 gives both names one entry (exit 0), as bald does on x86-64, AArch64, RISC-V and ppc64le and in GNU mode | A | wrong-output (run time: two addresses for one function) | ld.lld-mode canonical IFUNC alias unification (crates/bald-layout-ifunc-aliases/src/lib.rs `canonicalize`, fed by crates/bald-layout-dyn-inputs/src/inputs.rs) | `a34_ifuncrun_03_s390x_lld_static_pie_defsym_alias_shares_the_canonical_ifunc_address` | failing |
