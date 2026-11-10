# Audit 34 — run-time symbol preemption and interposition (PREEMPTRUN)

Round 13 strict criteria (Round 10 rules: only run-time divergences (A),
linker crashes (B), output a real consumer rejects (C) and refused valid
links (D) are filed).

Method: one generated program per configuration: an executable and two
shared libraries that each define `f` (function), `g` (weak function), `h`,
`d` (initialised data), `a` (array), `w` (weak data), `c` (COMMON), `t`/`ta`
(thread-locals), `wa`/`da` (weak aliases of `f`/`d`) and `k`/`kd`
(`--defsym` aliases), plus a fallback library linked last and an
`LD_PRELOAD`ed library defining everything. Every module reports, for every
symbol, which module's definition it reached through a call, a `-fno-plt`
call, a GOT/PC-relative load, a data word, a same-translation-unit
reference, TLS GD and TLS IE, and the address-equality classes of all of
them. Libraries are linked with each of: default, `-Bsymbolic`,
`-Bsymbolic-functions`, `-Bsymbolic -Bsymbolic-functions`,
`-Bsymbolic-non-weak(-functions)` (LLD), `--dynamic-list`,
`--dynamic-list-data` (and combined with `-Bsymbolic-functions` or a list),
`-Bsymbolic`/`-Bsymbolic-functions` + `--dynamic-list`,
`--export-dynamic-symbol` alone and with `-Bsymbolic*`,
`--export-dynamic-symbol-list`, three version scripts (`local: *` with
global lists, `global: *`) alone and with `-Bsymbolic*`, `-z interpose`,
`--exclude-libs` (`ALL` and by name, with `-Bsymbolic-functions`).
Compile variants: default visibility, all-protected, `-fvisibility=hidden`
with default/protected attributes, protected and hidden *references* (merged
visibility), `-fno-semantic-interposition`. Executables PIE and non-PIE, each
run with and without `LD_PRELOAD`. Targets: x86-64, i386, AArch64, ARM
(armhf), RISC-V 64, ppc64le, ppc64 ELFv1, ppc32, s390x, LoongArch64,
sparc64, m68k, SH-4 under qemu-user with glibc 2.39 cross sysroots; clang 18
for all but SH-4 (GCC 13), and repeated with GCC 13 for x86-64 (also
`-mtls-dialect=gnu2`), AArch64, RISC-V 64, ppc64le, s390x and GCC 14 for
LoongArch64 (trad and `-mtls-dialect=desc`). References: GNU ld 2.44 (Ubuntu
cross builds) for bald's GNU mode, LLD 23.1.1 for its ld.lld mode (where LLD
supports the target). About 10,000 configurations, each linked by 2–4
linkers and run twice.

Tests: `crates/bald/tests/audit34_preemptrun.rs`.

| ID | Title | Category | Offender | Test | Status |
|---|---|---|---|---|---|
| A34-PREEMPTRUN-01 | GNU mode LoongArch64 `-shared`: a relaxable TLS-descriptor sequence (`la.tls.desc`, GCC 14 `-mtls-dialect=desc`) for a thread-local that also has an initial-exec reference keeps its `R_LARCH_TLS_DESC64`; GNU ld 2.44 rewrites it to the IE GOT load (only `R_LARCH_TLS_TPREL64`, also with `--no-relax`). glibc 2.39's loader rejects the bald library (`unexpected reloc type 0x0e`), the GNU-linked program runs | C (loader refuses the output) | `crates/bald-reloc-scan-loongarch64/src/lib.rs` `tlsdesc_form` (shared output always `Descriptor`), used by `bald-layout-relax-loongarch64` and `bald-output-apply-loongarch64` | `a34_preemptrun_01_loongarch_shared_desc_with_ie_reference_becomes_ie` | fixed (`3c817515d0`) |

Notes on -01: LLD 23 keeps the descriptor too (the ld.lld mode matches it),
and RISC-V GNU ld 2.44 keeps it, so this is the LoongArch GNU backend rule.
The descriptor record is ABI-valid; the failure needs a loader without
LoongArch TLS descriptors (glibc < 2.40), which is what the target's
current Ubuntu LTS sysroot ships. Not repaired: the decision needs a
per-symbol "has an IE reference" fact in scan, relax and apply.

## Seen, not counted

- Known, not refiled: A34-TLSRUN-01 (GNU-mode LoongArch binds exported
  thread-locals locally). The matrix shows the same `local_tls` line also
  decides `--dynamic-list` (unlisted TLS), `-Bsymbolic --dynamic-list`,
  `-Bsymbolic --export-dynamic-symbol(-list)`, `-Bsymbolic-functions` with
  `--dynamic-list-data`/version scripts/`--exclude-libs`, and
  `-Bsymbolic -Bsymbolic-functions`: GNU ld 2.44 keeps every exported
  LoongArch thread-local symbolic; bald binds them locally. One root cause.
- GNU ld 2.44 SH-4 defect: under `-Bsymbolic-functions`, `--dynamic-list`,
  `--dynamic-list-data`, `--export-dynamic-symbol` with `-Bsymbolic*`,
  data words (`R_SH_DIR32`) naming the library's own functions or unlisted
  data stay symbolic (`elf32-sh.c` tests `info->symbolic`, not
  `SYMBOLIC_BIND`), so a word holding `&f` or `&a` reaches the executable's
  definition while the same library's code (`&f`, `a[2]` through the GOT)
  reaches its own — the GNU program sees two different `f`/`a`. bald binds
  the words like the code (C-consistent).
- GNU ld 2.44 non-PIE pointer inequality with `-Bsymbolic*`/protected
  functions on LoongArch, m68k crashes (SIGSEGV in GNU and bald alike for
  protected functions in non-PIE executables), SH-4/m68k/ppc32 non-PIE
  executables over protected data: GNU makes copy relocations (SH-4: two
  copies; m68k: crash), bald refuses the copy (`copy relocation against
  non-copyable protected symbol`, as GNU x86 and LLD do) or, on ppc32,
  writes a dynamic relocation where GNU fails (`R_PPC_ADDR16_LO with
  unexpected instruction`). No correct reference program to match.
- LLD 23 defects where bald's ld.lld mode runs: ppc32 programs segfault,
  LoongArch protected + version script programs segfault, s390x non-PIE
  `&h` inequality (known), LLD's refusal of GCC ppc64le `-fno-plt`
  (known), `--dynamic-list-data` unknown to LLD (both refuse).
- RISC-V and LoongArch TLS descriptors in shared libraries: glibc 2.39 has
  no loader support; GNU ld 2.44, LLD 23 and bald all emit them (except
  -01's IE merge).

## Areas checked and clean

Everything in the matrix above on x86-64, i386, AArch64, ARM, RISC-V 64,
ppc64le, ppc64 ELFv1, s390x, sparc64 (both personalities where LLD runs),
and ppc32, m68k, SH-4 and LoongArch64 apart from the items listed: weak
definitions and weak aliases in executables and libraries,
`--defsym` aliases under every `-Bsymbolic*` mode, COMMON identity,
protected/hidden reference visibility merging, `-fno-semantic-interposition`
references, GD/IE thread-locals and x86-64 gnu2 descriptors, `LD_PRELOAD`
interposition, `-z interpose`, `--exclude-libs`, version scripts and
dynamic lists with and without `-Bsymbolic*`, LLD's
`-Bsymbolic-non-weak(-functions)` with `--export-dynamic-symbol`.

All 1 counted findings above were fixed in `3c817515d04c3bc3cbe6ef58d5ae9d281d1daada`. The [remaining Round13 report](remaining13-2026-11-10/README.md) records failing baseline reproduction, passing debug and optimized regressions, compatibility boundaries, and all 43 strict performance controls.
