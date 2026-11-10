# Audit 34 (round 12) — DEFSCRIPTT: GNU ld's own default scripts fed back with `-T`

Round 12 strict criteria (as rounds 10/11): only (A) run-time divergences,
(B) linker crashes, (C) output a real consumer misreads, and (D) valid
links refused are counted.

Method. For x86-64, i386, AArch64, ARM (hard-float), RISC-V 64,
ppc64le, ppc64 (ELFv1), s390x, LoongArch64 and SPARC64, and for each of
`exe`, `-pie`, `-shared`, `-static`, `-static-pie` (where glibc ships
`rcrt1.o`), `-z separate-code`/`noseparate-code` (PIE and non-PIE),
`-z norelro` (PIE and non-PIE) and `-z now` (PIE and non-PIE): the GNU ld
2.44 cross linker's script for exactly that command line was extracted
with `--verbose`, and a C program (constructor priorities 101/200/300 and
default, `.preinit_array`, `.init_array`/`.fini_array` entries, TLS data
and BSS, a TLS variable of a shared library, an IFUNC through a direct
call and a data pointer, `__start_`/`__stop_` of a retained section, a
walk over every byte of `[__bss_start, _end)`, a copy-relocated library
variable) plus a C++ program (exceptions thrown across a shared library,
`init_priority`, `thread_local std::string`) were linked by bald (GNU
mode) and GNU ld 2.44 (and GNU ld 2.42 natively on x86-64): (1) no `-T`,
(2) `-T` the extracted script, (3) tweaks: an extra `KEEP` output
section before `.data1`, `.rodata` moved after `.gcc_except_table`, an
`INSERT AFTER .data` fragment, a page-aligned custom section with
top-level symbols, a different text base, a `NOLOAD` heap after `.bss`,
two `INSERT` fragments (`BEFORE .bss`, `AFTER .rodata`). Every program
was run (natively, or under qemu-user with the Ubuntu glibc 2.39 cross
sysroots and libgcc/libstdc++ 13 cross packages): about 2,700 link
configurations (a C and, where the output is dynamic, a C++ program, each
with its shared library), every one run. All produced GNU ld's output, except the cases below, which were
found by comparing every script-defined symbol (`etext`, `_edata`,
`__bss_start`, `_end`, array bounds, `__exidx_*`, `__global_pointer$`,
`.TOC.`, `_GLOBAL_OFFSET_TABLE_`, ...) relative to the sections that
hold or bound it, then reduced to freestanding programs whose exit status
shows the effect.

Tests: `crates/bald/tests/audit34_defscriptt.rs` (e2e; native x86-64 and
qemu-loongarch64/qemu-ppc, `llvm-mc` only, no sysroot).

| ID | Title | Cat | Severity | Offending code | Test | Status |
|---|---|---|---|---|---|---|
| A34-DEFSCRIPTT-01 | GNU mode, no `-T`, LoongArch/ppc32 (SH-4 by code reading, not run): `__bss_start` is `.bss`'s start, after `.sbss`; GNU ld 2.44's scripts put `__bss_start` before `.sbss` (as on RISC-V), so `.sbss` objects lie outside `[__bss_start, _end)` (the freestanding program exits 1, GNU's 0; GNU's own `ld --verbose` script given with `-T` makes bald agree) | A | wrong-output (run time) | `crates/bald-layout-assign-symbols/src/prep.rs` `bss_start` (`.sbss` minimum only `if arch.is_riscv()`) | `audit34_defscriptt.rs::a34_defscriptt_01_builtin_bss_start_precedes_sbss_on_loongarch_and_ppc32` | fixed (baseline failed; candidate 82588e4b4231 regression passes) |
| A34-DEFSCRIPTT-02 | GNU mode with any `INSERT` fragment (even one naming only `.rodata`): `_edata` lands before `.sdata` and, on x86-64, `__bss_start` after `.sbss` (x86-64 exit 3, LoongArch exit 1; GNU ld 2.42/2.44 and bald without `-T`: 0); on LoongArch `INSERT BEFORE .bss` also puts `__bss_start` after the inserted section | A | wrong-output (run time) | `crates/bald-layout-insert-contract/src/bounds.rs` `evaluate` / `replay_assignments` (`file_rank`/`bss_rank` use `.sdata`/`.sbss` only on RISC-V; on x86-64 the INSERT ordering also puts the `.sbss` orphan ahead of `.bss`) | `audit34_defscriptt.rs::a34_defscriptt_02_insert_moves_edata_before_sdata_and_bss_start_after_sbss` | fixed (baseline failed; candidate 82588e4b4231 regression passes) |

Both tests fail on `11d4417d4f` for the stated reason (run through
`/home/user/bald`). Neither was fixed: the obvious one-line changes
(extend the RISC-V condition to LoongArch/ppc32/SH-4 in `prep.rs`; use the
small-data cut-offs in `bounds.rs` on those targets) could not be checked
end to end without building the binary in the worktree, and on x86-64 the
`.sbss` half needs the INSERT ordering to follow GNU's orphan placement
(after `.bss`), not only a different cut-off, because GNU x86-64 puts an
`INSERT BEFORE .bss` section ahead of `__bss_start`.

## Seen, not counted

- A34-FIXREGRESS8-01 (already filed, still failing): on x86-64 every
  `-T` of GNU's script (and every tweak of it) gives `_end` = end of
  `.bss` + 0x1000. In this matrix none of the programs faulted (the page
  after `.bss` was mapped by the heap); the symbol comparison flags it on
  all 13 x86-64 output kinds.
- `INSERT BEFORE .bss` on x86-64 with a PROGBITS section: GNU ld 2.42
  puts it after `_edata` and before `__bss_start`, bald likewise.
- RISC-V/LoongArch `-z now`: `_GLOBAL_OFFSET_TABLE_` sits at a different
  offset in `.got`, but points at the word holding `_DYNAMIC` in both
  (layout only). `_PROCEDURE_LINKAGE_TABLE_` missing on RISC-V/LoongArch,
  `_TLS_MODULE_BASE_` missing on AArch64 (`.symtab` metadata, unused).
- Copy-relocation space (`.dynbss`) as its own output section after
  `.bss` with INSERT (`_end` still covers it); `.rel[a].iplt` and
  `__rel[a]_iplt_*` naming in static links; `__stack_chk_guard` offset —
  layout only.
- ppc64 `.TOC.` relative to `.bss` differs with layout; relative to
  `.got` it is the same.

## Clean

With GNU's own script, a tweaked copy, or an `INSERT` fragment, every
program on all ten targets ran exactly as GNU ld 2.44's (and 2.42's on
x86-64): constructor order, TLS (exe and library), IFUNC, section
start/stop symbols, C++ exceptions across a shared library, `thread_local`
destruction, `.fini_array`, static and static-PIE start-up.
