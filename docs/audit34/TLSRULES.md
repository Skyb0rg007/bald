# Audit 34 — GNU ld per-back-end thread-local rules (TLSRULES)

Round 14 strict criteria (Round 10 rules: only run-time divergences (A),
linker crashes (B), output a real consumer rejects (C) and refused valid
links (D) are filed).

Method: GNU ld 2.44's back-end TLS rules were read from the binutils-2_44
sources (`elf64-x86-64.c`/`elf32-i386.c` `*_tls_transition`,
`elfnn-aarch64.c` `aarch64_can_relax_tls`, `elf32-arm.c` TLS GOT records,
`elfnn-riscv.c`, `elf64-ppc.c` `ppc64_elf_tls_optimize`, `elf32-ppc.c`,
`elf64-s390.c`, `elfxx-sparc.c`, `elfnn-loongarch.c`
`loongarch_can_trans_tls`/`loongarch_tls_transition`, `elf32-m68k.c`,
`elf32-sh.c`) and checked with a run-time matrix: an executable and a
shared library whose thread-locals — exported, exported and also defined
by the executable (interposition), hidden, protected, static (LD),
`.tbss`, an array element, one the executable defines and the library
uses — are reached from units compiled GD (with and without visibility
in the declarations, so LD and GD meet on one symbol), IE and TLS
descriptors (x86-64/i386 gcc `-mtls-dialect=gnu2`, AArch64 gcc default,
LoongArch `la.tls.desc`/`la.tls.ie` with `R_LARCH_RELAX` via GNU as 2.44),
alone and in combinations for the same symbol (GD, IE, desc, GD+IE,
desc+IE, GD+desc, LD+GD, all), with executable units LE/IE/GD/desc;
library options default, `-Bsymbolic`, `-Bsymbolic-functions`,
`--dynamic-list`, a `local: *` version script, `-z now`, `--no-relax`;
PIE and non-PIE. Four threads read every variable through every unit,
check `&var` identity across units and modules, per-thread distinctness,
the initial value seen through each access (which tells which
definition), then write a distinct value through each access and read
every access back (each value printed individually, no hash). Plus
undefined weak thread-locals through each model in executables (PIE,
non-PIE, static) and libraries. Targets: x86-64 (native), i386 (native,
Ubuntu libc6-dev-i386), AArch64, ARM hard-float, RISC-V 64, ppc64le,
ppc64 ELFv1, ppc32, s390x, sparc64, LoongArch64, m68k under qemu-user with
Ubuntu glibc 2.39 sysroots; gcc 13 (x86-64, i386, AArch64, RISC-V) and
clang 18. References: GNU ld 2.44 (Ubuntu cross builds; x86-64 through
the i686 build's `elf_x86_64` emulation) for bald as `ld`, LLD 23.1.1 for
bald as `ld.lld`. About 5,000 linked-and-run program pairs. Also a
structural survey of `-Bsymbolic`, `-Bsymbolic-functions`,
`--dynamic-list`, `--dynamic-list-data` TLS records on all 12 targets.

Tests: `crates/bald/tests/audit34_tlsrules.rs`.

| ID | Title | Category | Offender | Test | Status |
|---|---|---|---|---|---|
| A34-TLSRULES-01 | GNU mode ARM `-shared --dynamic-list` (TLS not listed) / `--dynamic-list-data` / `-Bsymbolic-functions`: the library's own exported thread-local stays symbolic (`R_ARM_TLS_DTPMOD32 I` + `DTPOFF32 I`, `TPOFF32 I`); GNU ld 2.44 binds it locally (`SYMBOL_REFERENCES_LOCAL` in `elf32-arm.c`), so with an executable defining the same name the GNU library reads its own `I` (6) and the bald library the executable's (100) | A (wrong thread-local bound) | `crates/bald-layout-dyn-common/src/binding.rs` `preemptible_export_general` (`local_tls` lacks `EM_ARM`) | `a34_tlsrules_01_arm_gnu_dynamic_list_binds_unlisted_tls_locally` | fixed ([verification](round14-2026-11-10/README.md)) |
| A34-TLSRULES-02 | LoongArch executable (both modes): a relaxable TLS-descriptor access to an undefined weak thread-local in a dynamic link is planned as local-exec by the relaxer (deletes `pcalau12i`+`addi.d`) but written as the IE GOT load: `ld.d $a0, $a0, lo12(slot)` with no `pcalau12i`. Run against a library that defines `U = 42`, the LLD 23 program prints `U=42`, the bald programs (`ld.lld` and `ld`) SIGSEGV | A (crash) | `crates/bald-layout-relax-loongarch64/src/lib.rs` `Section::interposable` vs the scan/writer's `tls_loader_bound` | `a34_tlsrules_02_loongarch_desc_to_undefined_weak_keeps_its_got_page_address` | fixed ([verification](round14-2026-11-10/README.md)) |

Notes on -01: the matrix shows the divergence for every GD, IE and mixed
library configuration under `--dynamic-list` and `-Bsymbolic-functions`
on armhf (PIE and non-PIE executables), nowhere else. A34-TLSRUN noted the
`-Bsymbolic-functions` form and did not file it (option documented as
functions-only); the `--dynamic-list`/`--dynamic-list-data` forms are the
same GNU back-end rule, and bald's own docs/compatibility.md ("Dynamic
lists") says unlisted thread-locals are bound directly. Suggested repair:
add `EM_ARM` to the `local_tls` back-end list (the GNU branch then binds
unlisted / non-data thread-locals locally, as for PPC and m68k).

Notes on -02: other ways to make the symbol loader-bound hit the same
mismatch: in ld.lld mode `-z dynamic-undefined-weak`, and
`--unresolved-symbols=ignore-all` with a non-weak undefined thread-local
in a link with a shared library. The same link without any shared library (the undefined
weak resolves to 0 at link time) relaxes consistently to local-exec in
both relaxer and writer. A non-weak imported thread-local is fine. glibc
2.39's LoongArch loader also crashes on `R_LARCH_TLS_TPREL64` against an
undefined weak that stays unresolved at run time (LLD 23's program as well
as bald's), so the demonstration resolves `U` at run time.

## Seen, not counted

- Known, not refiled: A34-PREEMPTRUN-01 (LoongArch shared desc + IE kept
  as a descriptor). In this matrix every LoongArch library with a
  descriptor unit also has descriptor-only accesses (a static
  thread-local), which GNU ld 2.44 keeps as descriptors too, so both
  linkers' libraries are refused by glibc 2.39.
- Documented: LoongArch GNU mode `--dynamic-list` that omits a
  thread-local binds it locally (GNU ld 2.44 keeps it symbolic);
  docs/compatibility.md "Dynamic lists".
- Reference failures where bald runs: GNU ld 2.44 i386 lazy TLS
  descriptors segfault (48 configurations, as A34-TLSRUN noted); LLD 23
  refuses AArch64 trad GD/LD (known); GNU ld 2.44 keeps LoongArch
  descriptors for undefined weak thread-locals in executables (glibc 2.39
  refuses them; bald relaxes, apart from -02); GNU ld 2.44 RISC-V keeps
  every TLS descriptor dynamic, executables included (glibc 2.39 refuses
  them), so RISC-V descriptors were not compared.
- `-Bsymbolic` on i386, AArch64, RISC-V, s390x, sparc64, LoongArch: GNU
  ld 2.44 leaves some TLS records symbolic where bald writes them
  locally; with DT_SYMBOLIC the loader binds them to the library's own
  definition, and every such configuration ran identically.
- Undefined weak thread-locals: `&U` null/non-null agrees with the
  reference for every model and output on x86-64, i386, AArch64, ARM,
  RISC-V (x86-64/AArch64/RISC-V static too).

- ppc32: clang 18's PIC/PIE initial-exec code clobbers LR (`bl .+8` with
  no save), so ppc32 ran GD/LD libraries with non-PIE IE/LE executables
  only (84 pairs; GNU-mode equal, LLD 23's programs segfault). m68k: clang
  18 `-O0` programs of this size misbehave whatever the linker (vararg
  and return-value mismatches), so m68k was compared structurally only
  (the binding survey). SH-4 (no compiler here) and RISC-V 32 (no
  sysroot) were not run.

## Areas checked and clean

Every configuration of the matrix above on x86-64 (616 pairs), AArch64
(616), RISC-V 64 (392), ppc64le (392), ppc64 ELFv1 (196), s390x (392),
sparc64 (196), i386 apart from the GNU reference crashes, ARM apart from
-01, LoongArch64 apart from the items above, in both personalities where
the reference links: GD→IE/LE and desc→IE/LE relaxation values, LD with
GD on one symbol, desc with IE, hidden/protected/static thread-locals,
executable-defined thread-locals used by the library, interposition by
the executable under default, `-Bsymbolic`, version scripts, `-z now`,
`--no-relax`.
