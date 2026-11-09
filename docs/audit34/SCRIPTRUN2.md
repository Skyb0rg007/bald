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
| A34-SCRIPTRUN2-01 | ld.lld mode: an `INSERT`ed output section with `SUBALIGN` (`SECTIONS { .tb : SUBALIGN(64) { S_start = .; KEEP(*(.tb.*)) } } INSERT AFTER .text;`, also before `.rodata` / `.init_array`, after `.bss`, `SUBALIGN(8)`) gets a PT_LOAD at 0x2000 but section address 0x2180: script symbols point past the loaded bytes, the program reads 0 (or faults); LLD 23 prints 22 | A (wrong value / crash) | `crates/bald-layout-assign-addresses/src/insert.rs` `assign` (SUBALIGN reflow) | `a34_scriptrun2_01_lld_insert_subalign_section_matches_its_load_segment` | failing |
| A34-SCRIPTRUN2-02 | ld.lld mode `-z separate-code` with a full script placing a read-only section between `.text` and `.fini`: the R E / R / R E PT_LOADs share virtual page 0x1000 but the last two get file offsets a page on, so the loader maps file page 0x2000 over the code: SIGSEGV (executables and `dlopen`ed libraries); LLD 23 keeps offsets equal to addresses and runs | A (crash) | ld.lld-mode separate-code file-offset padding for script segments (`crates/bald-layout-script-segments`) | `a34_scriptrun2_02_lld_separate_code_segments_sharing_a_page_share_its_file_page` | failing |
| A34-SCRIPTRUN2-03 | ld.lld mode: `.ctors` input sections a script collects into `.init_array` are word-reversed as GNU ld does; LLD 23 copies them unchanged, so constructors run in the opposite order (`abc` vs LLD's `cba`; executables and scripted libraries, x86-64/i386/LoongArch) | A (misordered initialization) | `crates/bald-layout-placement/src/legacy.rs` `Array::for_section` | `a34_scriptrun2_03_lld_ctors_in_init_array_keep_their_order` | failing |
| A34-SCRIPTRUN2-04 | GNU mode ppc64le `-z now`: `SECTIONS { .tb : { KEEP(*(.tb.*)) } } INSERT BEFORE .data;` puts `.toc`, `.plt` and the writable `.tb` inside PT_GNU_RELRO (GNU ends RELRO after `.got`, which holds `.toc`); glibc PIE / non-PIE / static programs storing into the table segfault under qemu where GNU ld 2.44's print 122 (test checks the loader-visible RELRO range on an assembler-only program) | A (crash) | GNU-mode ppc64 `-z now` INSERT RELRO end (`crates/bald-layout-assign-addresses/src/insert.rs` / `crates/bald-layout-builtin-segments`) | `a34_scriptrun2_04_gnu_ppc64le_now_insert_before_data_stays_writable` | failing |
