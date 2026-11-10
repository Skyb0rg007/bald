# Audit 34 (round 16) — ld.lld-mode `INSERT` / `OVERWRITE_SECTIONS` reflow, run (LLDINSERT)

Repair update (2026-11-10): the filed round-16 findings below are addressed;
see [repair details and rebuilt validation](round16-repairs.md). Discovery
statuses and older coverage notes describe their original baselines.

Round 16 strict criteria: only run-time divergences (A), linker crashes
(B), output a real consumer rejects or misreads (C) and refused valid links
(D) are filed.

Method: a generator of glibc C programs and `INSERT` fragments aimed at the
ld.lld-mode reflow: one to three fragments (one `-T` each or one file, in
shuffled orders) of one to three output sections each — code called
directly and through pointers, read-only and writable tables walked between
script symbols, NOBITS buffers checked for zero and written, TLS data and
TLS NOBITS fragments at `.tdata`/`.tbss` with over-aligned variables, data
commands storing constants, `SIZEOF`, `ADDR` and symbol differences
(including linker-defined `_end`, `_etext`, `_edata`, `__bss_start`,
`__ehdr_start`, `__init_array_*`) compared with the values code reads —
with header `ALIGN(n)` address expressions, `: ALIGN(n)`, `SUBALIGN`,
absolute addresses, `AT()`, inner `. = ALIGN(n)` / `ALIGN(CONSTANT(MAXPAGESIZE))`
/ `. += N`, top-level `. = ALIGN(CONSTANT(MAXPAGESIZE))` / `. += N` and
symbol assignments, several fragments on the same or adjacent anchors (the
anchors are LLD 23's own output sections for the target and output kind);
`OVERWRITE_SECTIONS` replacing `.text`, `.rodata`, `.data`, `.bss`,
`.data.rel.ro`, `.init_array`/`.fini_array` (constructor/destructor order
checked), `.tdata`, `.tbss` and new descriptions; options `-z separate-code`
/ `noseparate-code` / `separate-loadable-segments`, `--no-rosegment`,
`--image-base`, `-Ttext`/`-Tdata`/`--section-start`, `-z max-page-size=16K/64K`,
`-z now`, `-z norelro`; output kinds `-static`, `-static -pie`, `-pie`,
`-no-pie` and a `dlopen`ed `-shared` library. Every program reads
`__ehdr_start` (ELF magic, `AT_PHDR`/`AT_PHNUM` agreement) and prints every
value it observes, one per line, compared with the value the C semantics
require; a case counts only when LLD 23.1.1
(`target/reference-lld/*/ld.lld`, `--version` "LLD 23.1.1") printed every
required value and bald as `ld.lld` did not (or refused the link). Targets:
x86-64 (native), AArch64, RISC-V 64, ARM (armhf), ppc64le, s390x,
LoongArch 64, i386 (qemu-user, Ubuntu glibc 2.39 cross sysroots, GCC 13
cross libgcc). A second oracle compared the relations of `_etext`,
`_edata`, `_end`, `__bss_start` to each inserted section's bounds between
LLD and bald.

Tests: `crates/bald/tests/audit34_lldinsert.rs` (all run the program).

| ID | Title | Category | Offender | Test | Status |
|---|---|---|---|---|---|
| A34-LLDINSERT-01 | ld.lld mode `INSERT`: `etext`/`_etext` is the end of the first run of code sections, not LLD's end of the last read-only PT_LOAD, and a data command reads another value for it: `SECTIONS { .dc : { dcw = .; QUAD(etext) } .ins : { *(.ins) } } INSERT AFTER .data;` makes `ins_fn < etext` false and `QUAD(etext) != etext` (static exits 0, LLD 23 exits 3; glibc C programs on x86-64, AArch64, RISC-V report inserted code above `etext`) | A (wrong value) | `crates/bald-layout-assign-symbols/src/prep.rs` `exec_end`; `crates/bald-layout-script-bounds/src/lib.rs` `Bound::ExecEnd` | `a34_lldinsert_01_etext_ends_last_readonly_load_after_insert` | failing |
| A34-LLDINSERT-02 | ld.lld mode `OVERWRITE_SECTIONS` (no `ALIGN`) with `-z noseparate-code`, `-static-pie`: PT_TLS starts at `.tdata`'s own 32-byte alignment below its `p_align` 0x40 (`OVERWRITE_SECTIONS { .init_array : { ... } }`, also `.data`, `.fini_array`, `.data.rel.ro`), static glibc's TLS block and bald's TP offsets disagree and the program segfaults (x86-64; i386 and RISC-V 64 `-static`); LLD 23 aligns PT_TLS and prints `5 6 3`. The A34-SCRIPTRUN-02 symptom in a layout its repair does not cover (scriptless and `INSERT` layouts with `-z noseparate-code` are aligned) | A (crash) | ld.lld-mode `OVERWRITE_SECTIONS` layout (`crates/bald-layout-script-orphans/src/overwrite.rs` and the address assignment after it) | `a34_lldinsert_02_lld_overwrite_sections_noseparate_code_aligns_pt_tls` | failing |
| A34-LLDINSERT-03 | ld.lld mode refuses `INSERT` fragments that name each other's sections ("cyclic INSERT section anchors"): `SECTIONS { .data : { *(.data) } } INSERT BEFORE .bss; SECTIONS { .bss : { *(.bss) } } INSERT AFTER .data;`, `.a AFTER .data` + `.data AFTER .a`, `.tdata BEFORE .tbss` + `.tbss BEFORE .tdata`; LLD 23 applies the commands in script order, links, and the program exits 42 (`-static`, `-pie`, shared; x86-64, RISC-V, i386, s390x) | D (valid link refused) | `crates/bald-layout-insert-contract/src/lib.rs` `group_order` (cycle check also in the ld.lld personality, whose order is document order) | `a34_lldinsert_03_lld_insert_fragments_naming_each_other_link` | failing |
| A34-LLDINSERT-04 | ld.lld mode RISC-V `INSERT`: script expressions read `__bss_start` as the start of `.bss`, while the symbol (as in LLD) is the start of `.sbss`: `SECTIONS { .dc : { dcw = .; QUAD(__bss_start) } } INSERT AFTER .data;` plus `--defsym=bs=__bss_start` give `dcw[0]` and `bs` 4 bytes past `__bss_start` (static exits 0 under qemu, LLD 23 exits 3; glibc programs comparing `QUAD(__bss_start - S)` with the run-time difference, static and PIE); scriptless `--defsym` is right | A (wrong value) | `crates/bald-layout-script-bounds/src/lib.rs` `Bound::BssStart` in the `INSERT` replay | `a34_lldinsert_04_riscv_insert_expression_reads_bss_start_as_symbol` | failing |

Counted: 4 distinct strict-criteria bugs, 3 A (A34-LLDINSERT-01, -02, -04)
and 1 D (A34-LLDINSERT-03).

Volume: about 4,900 generated configurations (≈2,300 `INSERT` programs on
x86-64/AArch64/RISC-V, ≈920 on ARM/ppc64le/s390x/LoongArch/i386, ≈760
`OVERWRITE_SECTIONS` programs without `ALIGN`, ≈960 programs whose
fragments move built-in sections to other anchors, ≈480 symbol-relation
programs on seven targets), plus hand matrices: RISC-V/LoongArch call
relaxation and ARM/ppc64le range-extension thunks across reflowed 1 MiB /
32 MiB gaps, RISC-V `__global_pointer$` with `.sdata` moved, i386/ARM/s390x
`.got`/`.got.plt`/`.dynamic`/`.data` moved by `INSERT` and
`OVERWRITE_SECTIONS` of linker-made sections, `--defsym` aliases and data
commands of 16 linker-defined names on three targets, top-level assignments
in fragments (evaluated after the layout, as in LLD). Apart from the rows
above and the known rows below, bald printed every value its reference did.

Not counted (still failing, filed earlier):
- A34-INSERTRUN3-04 (reflow drops the headers from every PT_LOAD): every
  `-Ttext`/`-Tdata`/`--section-start` case with an inner `ALIGN`, an address
  expression or a data command's `. = ALIGN(8)` (static, PIE, non-PIE, all
  eight targets; static glibc "Cannot allocate TLS block" on AArch64), and a
  `dlopen`ed shared library with an absolutely addressed inserted section
  (`.sdcmd2 0x10200000 :`), whose `__ehdr_start` read faults; the
  minimized A34-INSERTRUN3-04 repros still crash.
- A34-INSERTRUN2-01 (header `ALIGN(n)` address below input alignment):
  TLS sections `.td1 ALIGN(16) : { . += 8; KEEP(*(.td1)) }` holding a
  128-aligned variable get alignment 16, PT_TLS is too small and RISC-V
  static programs crash.
- A34-INSERTRUN2-02 (`OVERWRITE_SECTIONS` with `ALIGN`): refusals ("LMA
  overlaps"), wrong `.tdata` values (`.init_array ALIGN(4096)`, PIE and
  shared), crashes, for header `ALIGN`, `: ALIGN`, leading or trailing
  `. = ALIGN`; size changes by `. += N` alone run.
- A34-INSERTRUN2-03 was not re-probed (combinations excluded).
- A34-INSERTRUN-02/-04, A34-SCRIPTRUN-06, A34-SCRIPTRUN2-01 (TLS NOBITS,
  NOBITS-only LOAD file pages, `SUBALIGN`): no failure attributable to them
  in these runs.

Not counted (other):
- bald puts a static non-PIE `.got` that needs no run-time relocation in
  the first read-only segment (flags `A`; x86-64, i386, s390x, RISC-V; with
  or without a script) where LLD keeps it in RELRO; no program observed a
  difference.
- s390x: a data-only section's start symbol referenced by `larl` is odd in
  bald's layout and the link is refused (`R_390_PC32DBL` misaligned); LLD's
  address is even by layout luck (the section has alignment 1 in both).
- Relations of `_edata`/`_end` to inserted sections differ only where
  orphan sections (`.tm_clone_table`, `.sdata`) are placed differently.
- LLD 23's own failures (bald right): crashes with TLS NOBITS inserted after
  `.tbss` (garbage zero-initialised values), `.init_array`/`.fini_array`
  padding, many moved built-in sections, R_X86_64_32S refusals against
  `OVERWRITE_SECTIONS` symbols in non-PIE links.
