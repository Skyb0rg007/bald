# Audit 34 (round 12) — linker scripts the program reads at run time, second pass (SCRIPTRUN2)

Round 12 strict criteria: only run-time divergences (A), linker crashes
(B), output a real consumer rejects or misreads (C) and refused valid links
(D) are filed.

Method: extends SCRIPTRUN. A generator builds programs whose features live
in a shared library (loaded through `DT_NEEDED` or `dlopen`) or in the
executable: tables between script symbols (plain / `PROVIDE` / `HIDDEN` /
`PROVIDE_HIDDEN`) holding function pointers that need dynamic relocations,
data commands with `ADDR`/`SIZEOF` checked against the load base, symbols
assigned between output sections, forward `ASSERT`s,
`. = ALIGN(CONSTANT(MAXPAGESIZE))` before sections, over-aligned TLS,
IFUNCs whose implementations a script moves, and `.ctors`/`.init_array`
priority mixes whose run order the program records. Scripts are either the
GNU ld 2.44 built-in script for the mode with statements spliced in (full
`-T`), or `INSERT` fragments; with and without `--gc-sections`,
`-z separate-code`, `-z norelro`, `-z now`. Targets: x86-64 (native), i386,
ARM, Thumb, ppc64le, s390x, LoongArch 64 (qemu-user, Ubuntu glibc 2.39 cross
sysroots and GCC 13 cross libgcc). Each case is linked by GNU ld 2.44, LLD
23.1.1 and bald as `ld` and `ld.lld`, run, and each bald personality is
compared with its own reference; bald-only divergences were minimized.

Tests: `crates/bald/tests/audit34_scriptrun2.rs` (all run the program).

| ID | Title | Category | Offender | Test | Status |
|---|---|---|---|---|---|
| A34-SCRIPTRUN2-01 | ld.lld mode: an `INSERT`ed output section with `SUBALIGN` (`SECTIONS { .tb : SUBALIGN(64) { S_start = .; KEEP(*(.tb.*)) } } INSERT AFTER .text;`, also before `.rodata` / `.init_array`, after `.bss`, `SUBALIGN(8)`) gets a PT_LOAD at 0x2000 but section address 0x2180: script symbols point past the loaded bytes, the program reads 0 (or faults); LLD 23 prints 22 | A (wrong value / crash) | `crates/bald-layout-assign-addresses/src/insert.rs` `assign` (SUBALIGN reflow) | `a34_scriptrun2_01_lld_insert_subalign_section_matches_its_load_segment` | fixed (baseline failed; candidate 82588e4b4231 regression passes) |
| A34-SCRIPTRUN2-02 | ld.lld mode `-z separate-code` with a full script placing a read-only section between `.text` and `.fini`: the R E / R / R E PT_LOADs share virtual page 0x1000 but the last two get file offsets a page on, so the loader maps file page 0x2000 over the code: SIGSEGV (executables and `dlopen`ed libraries); LLD 23 keeps offsets equal to addresses and runs | A (crash) | ld.lld-mode separate-code file-offset padding for script segments (`crates/bald-layout-script-segments`) | `a34_scriptrun2_02_lld_separate_code_segments_sharing_a_page_share_its_file_page` | fixed (baseline failed; candidate 82588e4b4231 regression passes) |
| A34-SCRIPTRUN2-03 | ld.lld mode: `.ctors` input sections a script collects into `.init_array` are word-reversed as GNU ld does; LLD 23 copies them unchanged, so constructors run in the opposite order (`abc` vs LLD's `cba`; executables and scripted libraries, x86-64/i386/LoongArch) | A (misordered initialization) | `crates/bald-layout-placement/src/legacy.rs` `Array::for_section` | `a34_scriptrun2_03_lld_ctors_in_init_array_keep_their_order` | fixed (baseline failed; candidate 82588e4b4231 regression passes) |
| A34-SCRIPTRUN2-04 | GNU mode ppc64le `-z now`: `SECTIONS { .tb : { KEEP(*(.tb.*)) } } INSERT BEFORE .data;` puts `.toc`, `.plt` and the writable `.tb` inside PT_GNU_RELRO (GNU ends RELRO after `.got`, which holds `.toc`); glibc PIE / non-PIE / static programs storing into the table segfault under qemu where GNU ld 2.44's print 122 (test checks the loader-visible RELRO range on an assembler-only program) | A (crash) | GNU-mode ppc64 `-z now` INSERT RELRO end (`crates/bald-layout-assign-addresses/src/insert.rs` / `crates/bald-layout-builtin-segments`) | `a34_scriptrun2_04_gnu_ppc64le_now_insert_before_data_stays_writable` | fixed (baseline failed; candidate 82588e4b4231 regression passes) |

Further repros of the filed root causes: SCRIPTRUN2-03 also reverses
`.dtors` contributions folded into `.fini_array` (destructors run `Dp Dq`
where LLD 23 runs `Dq Dp`); SCRIPTRUN2-04 also on ppc64 big-endian
(ELFv1) and with several fragments inserted before `.data`.

About 2,900 random cases were run (x86-64, i386, ARM, Thumb, ppc64le, ppc64
ELFv1 (GNU only: LLD 23 does not link ELFv1), s390x, LoongArch), plus a
freestanding "firmware" set on all of them: `MEMORY` with `REGION_ALIAS`,
`AT>` load images checked against the file through the program headers,
`OVERLAY` sections copied from their load address at run time, exact-fit
regions (`LONG` fill, `ALIGN`, `. = ORIGIN + LENGTH`) and one-byte
overflows (refused by all four). These agreed throughout.

Not counted:
- ld.lld-mode `INSERT` (static, static-PIE, PIE): PT_GNU_RELRO sometimes
  stops before `.data.rel.ro`/`.got` when a script section is inserted
  ahead of them, leaving them writable where LLD 23 protects them
  (hardening only; the programs behave the same).
- LLD 23 emits two PT_GNU_RELRO headers for some full scripts that move
  `.got` after `.got.plt`; glibc honours only the last, so LLD's table is
  writable where bald's single RELRO protects it.
- Layout-only differences: the address of an `INSERT`ed section relative to
  an inner `. = ALIGN(16)` (`ADDR(.x) - start`), the value of `.` after an
  inserted section in ld.lld mode, and whether
  `. = ALIGN(CONSTANT(MAXPAGESIZE))` in an `INSERT` fragment page-aligns
  the section (LLD 23 itself does not, in some layouts).
- Untyped script symbols defined outside sections in a DSO
  (`alias = func;`): GNU ld makes them `SHN_ABS`, programs using them crash
  under GNU ld and bald alike; non-PIC executable references to untyped
  library symbols are refused by bald by design (GNU copies 0 bytes).
- TLS sections split by `INSERT BEFORE .tdata` (`.mytdata`/`.mytbss` land
  before `DATA_SEGMENT_ALIGN`): GNU ld 2.44 makes one RWX PT_LOAD and a
  120 KiB TLS image and the program runs; bald's PT_TLS spans an unmapped
  gap on Variant-I targets (ARM, ppc64, LoongArch) and the program faults;
  LLD 23's output fails glibc's TLS assertion. A degenerate script all
  three handle badly; not filed.
- GNU ld 2.44 quirks where bald's program works: ARM shared libraries linked
  with `-T` scripts lacking `.ARM.exidx` leave `__exidx_end` undefined
  (`dlopen` fails); a LoongArch static `--gc-sections` program prints
  garbage from destructors; an ARM static program fails to unwind.
- Scripts that put R, R E and R segments on one page without
  `-z separate-code` crash with every linker that links them (LLD 23 also
  refuses ppc64le with "TOC16_DS out of range").
