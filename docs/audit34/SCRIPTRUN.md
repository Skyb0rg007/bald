# Audit 34 (round 11) — linker scripts the program reads at run time (SCRIPTRUN)

Current repair status (2026-11-10): SCRIPTRUN-05 is verified fixed in `cbddef8161ed09687366cd9481ec0475ad531bf4`; see the [repair and verification report](open18-2026-11-10/README.md). Its original lazy-binding case already passes with the installed libc, so that case is retained alongside an explicit `-z now` reproducer of the reported settling defect. Original finding-time observations below remain historical.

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

About 1,400 random cases were run. Tests: `crates/bald/tests/audit34_scriptrun.rs` (all run the program).

| ID | Title | Category | Offender | Test | Status |
|---|---|---|---|---|---|
| A34-SCRIPTRUN-01 | GNU mode static executable: `.rela.dyn : { PROVIDE_HIDDEN(__rela_iplt_start = .); *(.rela.iplt) PROVIDE_HIDDEN(__rela_iplt_end = .); *(.rela.*) }` (or `*(.rela.iplt) *(.rela.*)`) is refused ("the linker's own .rela.dyn contents must come first in it") although the linker-made `.rela.dyn` part is empty; GNU ld 2.44 links and the program runs | D (valid link refused) | `crates/bald-layout-script-state/src/lib.rs` `Replayed::collect` (fires at a non-zero offset even for size 0) | `a34_scriptrun_01_static_rela_dyn_holding_rela_iplt_before_other_relocations_links` | fixed (baseline failed; candidate 82588e4b4231 regression passes) |
| A34-SCRIPTRUN-02 | ld.lld mode `-static`/`-static-pie` with `-z separate-code`: PT_TLS starts only 8-aligned (`.tdata`'s own alignment) while `p_align` is 0x40, so static glibc's TLS block and bald's TP offsets disagree: the program segfaults or prints nothing; LLD 23 starts PT_TLS aligned and prints `5 3` | A (crash / wrong output) | ld.lld-mode `-z separate-code` placement of the first TLS section (`crates/bald-layout-assign-sections/src/lib.rs` `order_sections`, after the A34-TLSLAYOUT-03 repair) | `a34_scriptrun_02_lld_static_separate_code_aligns_pt_tls` | fixed (baseline failed; candidate 82588e4b4231 regression passes) |
| A34-SCRIPTRUN-03 | ld.lld mode: `.oif : ONLY_IF_RO { oif_ro = .; ... } .oif : ONLY_IF_RW { oif_rw = .; ... }` with writable inputs and a weak reference to `oif_ro` is refused ("undefined or cyclic linker alias `oif_ro`"); LLD 23 drops the RO body, `oif_ro` stays 0, prints `ro=0 rw=1` (incomplete A34-SCRIPTLAYOUT-09 repair: symbol assignments of dropped bodies) | D (valid link refused) | `crates/bald-layout-script-walk/src/walker.rs` `handle_command` / script-alias resolution | `a34_scriptrun_03_lld_dropped_only_if_ro_symbol_stays_weak_undefined` | fixed (baseline failed; candidate 82588e4b4231 regression passes) |
| A34-SCRIPTRUN-04 | GNU mode RISC-V PIE: two `INSERT` fragments (a `SUBALIGN(64)` table after `.tbss`; a section with an inner `. = ALIGN(64)` plus a `PROVIDE` and a top-level assignment reading the table start, after `.rodata`) fail "INSERT addresses and program headers do not settle"; links with `--no-relax`; GNU ld 2.44 links and the program runs under qemu | D (valid link refused) | `crates/bald-layout-assign-addresses/src/insert.rs` 16-round settle loop vs RISC-V relaxation | `a34_scriptrun_04_riscv_gnu_insert_script_with_relaxation_settles` | fixed (baseline failed; candidate 82588e4b4231 regression passes) |
| A34-SCRIPTRUN-05 | GNU mode x86-64 PIE: the one fragment `SECTIONS { .alsec : { . = ALIGN(64); al_sym = .; LONG(0) } } INSERT BEFORE .data;` fails "INSERT addresses and program headers do not settle" (links with `-z norelro`, `-no-pie`, `-static-pie`); GNU ld 2.44/2.42 link and the program runs | D (valid link refused) | `crates/bald-layout-assign-addresses/src/insert.rs` settle loop (RELRO end vs address-dependent `ALIGN`) | `a34_scriptrun_05_gnu_pie_insert_before_data_with_inner_align_settles` | fixed ([verification](open18-2026-11-10/README.md)) |
| A34-SCRIPTRUN-06 | ld.lld mode `-static-pie`/`-static` with `INSERT AFTER .eh_frame` of `reg40 ALIGN(256) : { LONG(1) }`: when `reg40` lands on a page boundary `.tdata` moves a page on (0xaf008) but `.tbss` keeps its stale address (0xae020, below `.tdata`), so TLS is broken and the program segfaults; LLD 23 runs it | A (crash) | ld.lld-mode INSERT placement of `.tbss` (`crates/bald-layout-assign-addresses/src/insert.rs`) | `a34_scriptrun_06_lld_insert_keeps_tbss_after_tdata` | fixed (baseline failed; candidate 82588e4b4231 regression passes) |
| A34-SCRIPTRUN-07 | GNU mode: in `INSERT` fragments, a data command `QUAD(ADDR(.reg) - start_rs0)` placed before an output section `.reg` that ends up empty (removed) reads `ADDR(.reg)` as 0: the program reads -4202752 where GNU ld 2.44/2.42 store 0 (top-level assignments, backward references and the same layout as a full `-T` script are right) | A (wrong run-time value) | GNU-mode INSERT data-command evaluation (`crates/bald-layout-assign-addresses/src/insert.rs` `data_writes` inputs) | `a34_scriptrun_07_gnu_insert_data_command_reads_forward_addr_of_removed_section` | fixed (baseline failed; candidate 82588e4b4231 regression passes) |

Not counted:
- GNU ld 2.44 with an `INSERT AFTER .tbss` description that collects
  `.init_array` and `PROVIDE_HIDDEN`s `__init_array_start/end` in a static
  link runs no constructors (the built-in script's later, emptied
  `.init_array` statement redefines both bounds to its own address); bald's
  program runs them. A GNU quirk where bald gives the working program.
- GNU ld 2.44 crashes (SIGSEGV) on `ONLY_IF_RO`/`ONLY_IF_RW` pairs inside
  `INSERT` fragments; LLD 23 crashes static programs whose `-T` script
  `PROVIDE`s `__rela_iplt_start/end` (LLD defines them itself).
- LLD 23 itself gives a wrong value for a top-level `ex_plus = start_rs0 + 8`
  in some RISC-V PIE `INSERT` links (minus the load base); bald is right.
- Repeats of filed root causes: SCRIPTRUN-03 with the opposite
  constraint (`oif_rw` dropped because the inputs are read-only),
  seen on x86-64, AArch64 and RISC-V; further `do not settle` cases.
- GNU mode, not minimized (unresolved, not filed): in a few large static
  `-T` scripts GNU ld 2.44 gives the symbol assigned inside a *dropped*
  `ONLY_IF_RO` description the value of `.` at that point (here equal to
  the kept `ONLY_IF_RW` twin's address) while bald leaves the weak
  reference 0; small scripts of the same shape agree with GNU (seeds 374,
  451, 542).
- Programs whose script puts an executable and a read-only segment on the
  same page without alignment crash or not depending on which code lands
  in the shared page (both LLD and bald layouts are affected; seed 1249).
- Firmware scripts where a section lacks `> region` give LMA-overlap
  errors in GNU ld and bald alike (different sections, layout-dependent).
- Layout-only differences that only showed up because a test program
  iterated alignment padding (`ALIGN(n)` addresses, inner `. = ALIGN(n)`
  in sections aligned below n): both personalities follow their reference
  rule.
