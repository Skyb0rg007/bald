# Audit 34 (round 11) — linker scripts the program reads at run time (SCRIPTRUN)

Round 11 strict criteria: only run-time divergences (A), linker crashes
(B), output a real consumer rejects or misreads (C) and refused valid links
(D) are filed.

Method: a generator writes random-but-valid linker scripts and a C (and
optionally C++) program that reads what the script defines: tables between
`start_x = .`/`end_x = .` symbols (plain, `PROVIDE`, `HIDDEN`,
`PROVIDE_HIDDEN`) filled from `KEEP`/`SORT_*` patterns across translation
units, `ADDR`/`SIZEOF`/`ALIGNOF`/`LOADADDR` values, data commands
(`BYTE`..`QUAD`/`SQUAD` of symbol expressions), `FILL`/`=fill` patterns
in alignment gaps, `. = . + N` gaps, `ALIGN`/`SUBALIGN`, `ONLY_IF_RO/RW`
pairs, `NOLOAD` sections the program zeroes, `/DISCARD/`, `.tdata`/`.tbss`
placement with over-aligned TLS, `.init_array`/`.fini_array` with
priorities, C++ exceptions with `.eh_frame`/`.gcc_except_table` moved, and
"firmware" `MEMORY` images (`> RAM AT> ROM`) whose program compares `.data`
with the bytes at `LOADADDR(.data)` read through the program headers.
Shapes: full `-T` scripts (static, non-PIE, PIE), `INSERT` fragments
against the built-in script (PIE, non-PIE, static, static-PIE), firmware
static images; with and without `--gc-sections`, `-z separate-code`,
`-z norelro`, `-z lazy`; x86-64 (native), AArch64 and RISC-V 64
(qemu-user, Ubuntu glibc 2.39 cross sysroots). Each case was linked by
GNU ld 2.44 (Ubuntu cross builds), LLD 23.1.1 and bald as `ld` and
`ld.lld`, run, and its printed observations compared per personality
(scripts both references refuse, or programs that fail under the
reference, were skipped). Every bald-only divergence was minimized.

Tests: `crates/bald/tests/audit34_scriptrun.rs` (all run the program).

| ID | Title | Category | Offender | Test | Status |
|---|---|---|---|---|---|
| A34-SCRIPTRUN-01 | GNU mode static executable: `.rela.dyn : { PROVIDE_HIDDEN(__rela_iplt_start = .); *(.rela.iplt) PROVIDE_HIDDEN(__rela_iplt_end = .); *(.rela.*) }` (or `*(.rela.iplt) *(.rela.*)`) is refused ("the linker's own .rela.dyn contents must come first in it") although the linker-made `.rela.dyn` part is empty; GNU ld 2.44 links and the program runs | D (valid link refused) | `crates/bald-layout-script-state/src/lib.rs` `Replayed::collect` (fires at a non-zero offset even for size 0) | `a34_scriptrun_01_static_rela_dyn_holding_rela_iplt_before_other_relocations_links` | failing |
| A34-SCRIPTRUN-02 | ld.lld mode `-static`/`-static-pie` with `-z separate-code`: PT_TLS starts only 8-aligned (`.tdata`'s own alignment) while `p_align` is 0x40, so static glibc's TLS block and bald's TP offsets disagree: the program segfaults or prints nothing; LLD 23 starts PT_TLS aligned and prints `5 3` | A (crash / wrong output) | ld.lld-mode `-z separate-code` placement of the first TLS section (`crates/bald-layout-assign-sections/src/lib.rs` `order_sections`, after the A34-TLSLAYOUT-03 repair) | `a34_scriptrun_02_lld_static_separate_code_aligns_pt_tls` | failing |
| A34-SCRIPTRUN-03 | ld.lld mode: `.oif : ONLY_IF_RO { oif_ro = .; ... } .oif : ONLY_IF_RW { oif_rw = .; ... }` with writable inputs and a weak reference to `oif_ro` is refused ("undefined or cyclic linker alias `oif_ro`"); LLD 23 drops the RO body, `oif_ro` stays 0, prints `ro=0 rw=1` (incomplete A34-SCRIPTLAYOUT-09 repair: symbol assignments of dropped bodies) | D (valid link refused) | `crates/bald-layout-script-walk/src/walker.rs` `handle_command` / script-alias resolution | `a34_scriptrun_03_lld_dropped_only_if_ro_symbol_stays_weak_undefined` | failing |
| A34-SCRIPTRUN-04 | GNU mode RISC-V PIE: two `INSERT` fragments (a `SUBALIGN(64)` table after `.tbss`; a section with an inner `. = ALIGN(64)` plus a `PROVIDE` and a top-level assignment reading the table start, after `.rodata`) fail "INSERT addresses and program headers do not settle"; links with `--no-relax`; GNU ld 2.44 links and the program runs under qemu | D (valid link refused) | `crates/bald-layout-assign-addresses/src/insert.rs` 16-round settle loop vs RISC-V relaxation | `a34_scriptrun_04_riscv_gnu_insert_script_with_relaxation_settles` | failing |

Not counted:
- GNU ld 2.44 with an `INSERT AFTER .tbss` description that collects
  `.init_array` and `PROVIDE_HIDDEN`s `__init_array_start/end` in a static
  link runs no constructors (the built-in script's later, emptied
  `.init_array` statement redefines both bounds to its own address); bald's
  program runs them. A GNU quirk where bald gives the working program.
- GNU ld 2.44 crashes (SIGSEGV) on `ONLY_IF_RO`/`ONLY_IF_RW` pairs inside
  `INSERT` fragments; LLD 23 crashes static programs whose `-T` script
  `PROVIDE`s `__rela_iplt_start/end` (LLD defines them itself).
- Layout-only differences that only showed up because a test program
  iterated alignment padding (`ALIGN(n)` addresses, inner `. = ALIGN(n)`
  in sections aligned below n): both personalities follow their reference
  rule.
