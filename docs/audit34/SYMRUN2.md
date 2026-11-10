# Audit 34 — SYMRUN2: the SYMRUN matrix on the remaining targets, plus new dimensions

Round 12 strict criteria: only run-time divergences (A), linker crashes
(B), output a real consumer rejects or misreads (C) and refused valid links
(D) are filed.

Method: the round-10 SYMRUN program (`refs.c` in several code models,
`defs.c`, a library, a dlopened library; see `SYMRUN.md`) run on the targets
SYMRUN skipped, and a second program for the new dimensions.

- glibc 2.39 cross sysroots (Ubuntu `libc6-dev-*-cross`), libgcc from
  `libgcc-13-dev-*-cross`, qemu-user: ppc64 big-endian ELFv1 (clang),
  ppc32 secure-PLT (clang and gcc 13 `-msecure-plt`, also `-fpic`), sparc64
  (clang), m68k (gcc 13), sh4 (gcc 13). Output kinds non-PIE, PIE, static,
  shared library linked by a PIE, dlopened library (no static PIE: these
  sysroots ship no `rcrt1.o`).
- No glibc for ppc64 ELFv2 big-endian, riscv32, aarch64_be, armeb BE8 and
  sh4eb (and sh4 little-endian as a control): a freestanding runtime
  (`_start`, raw syscalls, a small `printf`, TLS set-up for variant I with
  `__tls_get_addr`, and a start-up that applies `RELATIVE`/`IRELATIVE`/
  symbolic/TLS dynamic records) for static and static-PIE output.
- New dimensions (glibc targets: x86-64, AArch64, ARM, RISC-V 64, ppc64le,
  s390x, LoongArch64, ppc64, ppc32, sparc64, m68k, sh4; non-PIE and PIE):
  COMMON symbols in the executable over a library definition, of differing
  sizes, through `-r` and `-r -d` and `-d`; `.symver` default (`foo@@V2`)
  and non-default (`foo@V1`) functions and data referenced from the
  executable and from a second library; a copy-relocated array referenced
  with addends (`&arr[3]`, `arr - 1`, `arr + 8`) from code and from data
  words in three modules, and written by the executable then read by the
  library; protected and hidden function pointers compared across the
  executable and two libraries (also through a `-fPIC` object in a non-PIE
  executable); `--defsym ds_def=def_fn --defsym ds_arr=arr` naming library
  symbols; `-z now`, `-z nocopyreloc`, `-z noextern-protected-data` (also on
  the SYMRUN matrix).

References: GNU ld 2.44 (Ubuntu cross builds) for every target; LLD 23.1.1
where it supports the target (not ppc64 ELFv1, sparc64, m68k, sh4/sh4eb, so
those compare GNU only). Where the references disagree, or crash, the ABI
decided.

Tests: `crates/bald/tests/audit34_symrun2.rs`.

| ID | Title | Category | Offender | Test | Status |
|---|---|---|---|---|---|
| A34-SYMRUN2-01 | GNU mode: `--defsym ds=g_ifunc` gives the alias a second address (its own `.iplt` stub) as soon as any other numeric `--defsym` or script assignment is present, while `g_ifunc`'s GOT slot holds the resolver's result: `&ds != &g_ifunc` on s390x, sparc64, ppc32 and LoongArch64 PIEs and ppc64 ELFv1 static executables (GNU ld 2.44: equal) | A (wrong run-time value) | `crates/bald-layout-dyn-inputs/src/inputs.rs` (GNU IPLT slot sharing keys only `Definition::Section` globals) + `crates/bald-layout-assign-values/src/lib.rs` (script symbol with an IPLT slot takes the stub address); trigger in `crates/bald-script-symbol-types/src/lib.rs` `script_symbols_observed` | `a34_symrun2_01_s390x_gnu_pie_defsym_alias_of_an_ifunc_keeps_its_address` (runs under qemu-s390x) | fixed (baseline failed; candidate 82588e4b4231 regression passes) |
| A34-SYMRUN2-02 | Both modes, RV32 PIE / static PIE / `-shared`: a pointer word (`R_RISCV_32`) naming a linker-defined symbol (script or `--defsym` alias, `__start_`/`__stop_` bounds) is refused ("cannot be used in a position-independent output"); GNU ld 2.44 and LLD 23 emit `R_RISCV_RELATIVE` and the program runs | D (valid link refused) | `crates/bald-layout-assign-relocs/src/script_fields.rs` `validate` (`R_RISCV_32` treated as a narrow field on RV32 too; one-line fix: only when `arch.word_size() == 8`) | `a34_symrun2_02_riscv32_pic_word_naming_a_linker_defined_symbol_links_and_runs` (runs under qemu-riscv32) | fixed (baseline failed; candidate 82588e4b4231 regression passes) |
| A34-SYMRUN2-03 | ld.lld mode, ppc64 ELFv1: `bl alias` to a script alias of a function (`alias = target;`, or `--defsym alias=target` beside any other script assignment) branches to the `.opd` descriptor instead of the code: SIGSEGV (every ld.lld-mode program of the ppc64 glibc matrix crashes at its first call of `ds_g_func`). GNU ld 2.44 and bald's GNU mode enter the code; LLD 23 refuses all ELFv1 input, so the ABI decides | A (run-time crash) | `crates/bald-script-symbol-types/src/lib.rs` `script_symbols_observed` (`ScriptSymbol::alias` recorded only in GNU mode) feeding `crates/bald-ppc64-calls/src/lib.rs` `Calls::descriptor_address` | `a34_symrun2_03_ppc64_elfv1_lld_call_through_a_script_alias_enters_the_code` (runs under qemu-ppc64) | fixed (baseline failed; candidate 82588e4b4231 regression passes) |
| A34-SYMRUN2-04 | GNU mode: `INHIBIT_COMMON_ALLOCATION` in a script given as an input file is refused ("requires -shared") for executables and `-r`; GNU ld 2.44 accepts it (documented for non-relocatable output: the executable's common then binds to a library's definition, exit 0 vs 7 without it) | D (valid link refused) | `crates/bald-args-implicit-directives/src/lib.rs` `apply` | `a34_symrun2_04_gnu_inhibit_common_allocation_input_script_links_an_executable_and_r` (runs natively) | fixed (baseline failed; candidate 82588e4b4231 regression passes) |

Verification: all four tests fail on `11d4417d4f` main (`/home/user/bald`'s
`cargo test -p bald --test audit34_symrun2`) for the stated reason: -01 exits
1 (the two addresses differ) with the extra `--defsym abs=0x5678` and 0
without it; -02 is refused by `ld` and `ld.lld`; -03's ld.lld-mode program
dies of SIGSEGV while the GNU-mode one exits 0. GNU ld 2.44 and LLD 23 link
-02's input and the program exits 0 under qemu-riscv32; GNU ld 2.44 gives
-01's alias the IFUNC's own value (exit 0), and links -04's `-r` and PIE
(the PIE exits 0). GNU ld 2.44 itself refuses `INHIBIT_COMMON_ALLOCATION`
in a `-T` script outside `-shared`, as bald does; only the input-file
script form is filed.

Clean under strict criteria (bald matched its personality's reference, or
the ABI where the reference was wrong):

- ppc64 ELFv1 (glibc): every cell of non-PIE, PIE, static, shared and
  dlopen matched GNU ld 2.44 except A34-SYMRUN2-01 (static); ld.lld mode,
  with the `--defsym` function aliases removed (A34-SYMRUN2-03), differs
  only in the documented `rel_ds = g_data + 8` personality rule.
- ppc32 secure PLT (clang and gcc): matched GNU apart from
  A34-SYMRUN2-01 and the already-filed A34-SYMRUN-01 (`-fpic` small-model
  GOT slots of `--defsym` absolutes relocated in a PIE).
- sparc64, m68k, sh4 (glibc): matched GNU in every cell that GNU links.
- Freestanding static and static PIE on ppc64 ELFv2 BE, aarch64_be, armeb
  BE8, sh4eb and riscv32 static: identical output to GNU ld 2.44 and (where
  supported) LLD 23; riscv32 static PIE is blocked by A34-SYMRUN2-02.
- New dimensions: COMMON (`-fcommon` in two objects of different sizes over
  a library definition; `-r`, `-r -d`, `-d`), `.symver` default and
  non-default functions and data, copy-relocated arrays with addends from
  code and from data in three modules (and the write-then-read check),
  protected/hidden function pointers across three modules, `--defsym` to
  library symbols, `-z now`, `-z nocopyreloc`, `-z noextern-protected-data`, `FORCE_COMMON_ALLOCATION`
  in a `-r` script:
  no bald divergence on any of the twelve glibc targets apart from
  A34-SYMRUN2-04.

Not counted:
- Reference bugs where bald is right: GNU ld 2.44 copy-relocates a
  library's protected data on ARM, m68k and sh4 (the library then reads its
  own stale copy: `&pdata[2]` differs across modules), applies the load base
  to `SHN_ABS` object symbols' GOT slots on sparc64, sh4, m68k, AArch64 and
  ARM, gives `--defsym ds_h_data=h_data` a wrong data word in sparc64 and
  sh4 shared libraries, gives a common over a library definition two
  addresses in ppc64/ppc64le PIEs, links ARM `-z nocopyreloc` into a program
  that reads `0` for a library's versioned data (bald and LLD refuse), and
  refuses or crashes on several cells (ppc32 "bss-plt forced" with clang
  objects, sparc64 `R_SPARC_H44` against IFUNCs, sh4 static PIE, LoongArch
  PIE assertion); LLD 23 segfaults every ppc32 program, reads `bar@V1`'s
  value for the default `bar@@V2` after a copy relocation on ppc32, gives
  `--defsym alias=ifunc` the IRELATIVE of an unrelated function on
  aarch64_be, and relocates absolute GOT slots on ppc64 ELFv2.
- AArch64 non-PIE refusing a data word naming a library's protected function
  is A34-SYMRUN-02, not refiled.
- armeb BE32 output (no `--be8`) is refused by design (docs/compatibility.md).
