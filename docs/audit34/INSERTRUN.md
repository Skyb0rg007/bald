# Audit 34 (round 13) — `INSERT` fragments against the built-in layout, run (INSERTRUN)

Round 13 strict criteria: only run-time divergences (A), linker crashes
(B), output a real consumer rejects or misreads (C) and refused valid links
(D) are filed.

Method: a generator writes one to three `INSERT` fragments of one to four
output sections each and a C program that uses every section: functions
in an inserted code section called directly and through pointers;
read-only tables and writable tables of function pointers walked between
`start = .`/`end = .` script symbols (plain, `PROVIDE`, `HIDDEN`,
`PROVIDE_HIDDEN`); init-array-like pointer tables sorted by
`SORT_BY_INIT_PRIORITY`/`SORT_BY_NAME` and called in order; NOBITS
buffers checked for zero and written; TLS data and TLS NOBITS in their own
fragments next to `.tdata`/`.tbss`; data commands storing `SIZEOF` and
symbol differences; `ALIGN(n)` on the section, inner `. = ALIGN(n)`,
`. += n`, `BYTE` before an alignment; top-level assignments in or before a
fragment. The anchors are every output statement of GNU ld 2.44's
built-in script for the target and mode (`.interp` ... `.bss`, `.toc`,
`.opd`, `.sdata`, `.ARM.exidx`, `.iplt`, ...), BEFORE or AFTER; modes
PIE, non-PIE, static, static-PIE and a `dlopen`ed shared library, with
random `--gc-sections`, `-z separate-code`/`noseparate-code`,
`-z relro`/`norelro`, `-z now`. Targets: x86-64 (native), AArch64,
RISC-V 64, ARM, ppc64le, LoongArch 64 (qemu-user, Ubuntu glibc 2.39 cross
sysroots, GCC 13 cross libgcc). Every case was linked by GNU ld 2.44,
LLD 23.1.1 and bald as `ld` and `ld.lld` and run; the program's output
was compared with the output the C semantics require, and a bald
personality was flagged only when its own reference printed that output
and bald did not (or bald refused a link its reference accepted).

Tests: `crates/bald/tests/audit34_insertrun.rs` (all run the program).

| ID | Title | Category | Offender | Test | Status |
|---|---|---|---|---|---|
| A34-INSERTRUN-01 | GNU and ld.lld mode: a section `INSERT`ed BEFORE the first built-in statement after a symbol assignment (`SECTIONS { tab_start = .; .tab : { ... } } INSERT BEFORE .hash;`, or with any `ALIGN` in another inserted body, or a top-level assignment after the last fragment) is placed at address 0 over the headers: in a shared library `tab_start` is 0 and `dlopen` fails "undefined symbol"; `-static-pie` (`INSERT BEFORE .interp`) is refused ("hidden symbol `__ehdr_start` isn't defined"), `-pie` with crt files only "PHDR segment not covered"; GNU ld 2.44 places it after the headers and the programs print 42. Through the reflow alone (`SECTIONS { .a : { LONG(1) } } INSERT BEFORE .interp; SECTIONS { .b : { . = ALIGN(16); LONG(2) } } INSERT AFTER .text;`) GNU-mode `-static-pie` is refused and ld.lld-mode `-no-pie`/`-pie` programs crash (`.a` at the image base, headers unmapped, no PT_PHDR); LLD 23 runs them | A + D | `crates/bald-script-inserts/src/lib.rs` `dot_owns_address` (any assignment counts) and the INSERT reflow in `crates/bald-layout-assign-addresses/src/insert.rs` | `a34_insertrun_01_insert_before_first_builtin_section_stays_past_headers` | fixed (`3c817515d0`) |
| A34-INSERTRUN-02 | ld.lld mode `-static`/`-static-pie`: `SECTIONS { .wb : { KEEP(*(.wbuf)) } .mytls : { . = ALIGN(16); KEEP(*(.mytd)) } } INSERT BEFORE .tdata;` puts the writable NOBITS `.wb` on the page where PT_GNU_RELRO starts; glibc's RELRO `mprotect` (start rounded down) makes its tail read-only and filling it segfaults; LLD 23 gives `.wb` its own page and prints `1 7 3` (x86-64, AArch64, ARM, LoongArch) | A (crash) | ld.lld-mode INSERT reflow via `has_body_alignment` (`crates/bald-layout-assign-addresses/src/insert.rs` `reflow_needed`/`assign`) | `a34_insertrun_02_lld_static_insert_before_tdata_keeps_writable_section_off_relro_page` | fixed (`3c817515d0`) |
| A34-INSERTRUN-03 | GNU mode: `INSERT AFTER .rela.dyn` / `.rela.plt` on ARM and `INSERT BEFORE .iplt` on LoongArch are refused ("cannot INSERT: section ... not found"); GNU ld 2.44's built-in scripts have those statements (every output kind) and link; the freestanding programs exit 7 under qemu. All other statements of the 2.44 scripts of nine targets are accepted | D (valid link refused) | `crates/bald-layout-insert-contract/src/lib.rs` `default_anchor` | `a34_insertrun_03_gnu_insert_accepts_arm_rela_and_loongarch_iplt_statements` | fixed (`3c817515d0`) |
| A34-INSERTRUN-04 | ld.lld mode `-no-pie`/`-pie`: `SECTIONS { .a : { . = ALIGN(16); } } INSERT BEFORE .eh_frame_hdr; SECTIONS { .nb : { KEEP(*(.mynb)) } .ro : { ... } } INSERT AFTER .tbss;` gives the NOBITS-only PT_LOAD of `.nb` file offset 0x4 at 0x203004, sharing page 0x203000 with the `.tdata` PT_LOAD (file offset 0x3000): the loader maps file page 0 over the TLS initialization image and an initialized `__thread` reads 0; LLD 23 gives `.nb` its own page and prints `41 0 1`. Also `.ins0 : { . = ALIGN(64); KEEP(*(nobits)) } .ins2 : { code }` `INSERT AFTER .init_array` (PIE `-z separate-code`; static-PIE `-z now`; non-PIE `-z now` segfaults) | A (wrong value) | ld.lld-mode INSERT reflow (`crates/bald-layout-assign-addresses/src/insert.rs`), file offset of a NOBITS-only segment | `a34_insertrun_04_lld_insert_nobits_segment_after_tbss_keeps_tls_image_page` | fixed (`3c817515d0`) |
| A34-INSERTRUN-05 | GNU mode AArch64 / RISC-V / LoongArch `-z norelro -z now`: `INSERT BEFORE .got.plt` refused (".got.plt not found for insert"); GNU ld 2.44 picks its `.got.plt`-less `-z now` scripts on these targets only together with RELRO, links, and the program exits 7 (x86-64, i386, s390x refuse in GNU too) | D (valid link refused) | `crates/bald-layout-script-order/src/lib.rs` (`.got.plt` INSERT check uses `sc.z.now` alone) | `a34_insertrun_05_gnu_norelro_now_keeps_got_plt_insert_anchor` | fixed (`3c817515d0`) |
| A34-INSERTRUN-06 | ld.lld mode `--eh-frame-hdr`: when `.eh_frame` holds no FDE (only crtend's terminator, as in ARM C programs unwinding through `.ARM.exidx`) bald writes no `.eh_frame_hdr`, so `INSERT AFTER/BEFORE .eh_frame_hdr` is refused ("not found"); LLD 23 always emits the 12-byte header, links, and the program exits 7 (GNU omits it too; GNU mode is right) | D (valid link refused) | ld.lld-mode `.eh_frame_hdr` creation; `crates/bald-layout-insert-contract/src/lib.rs` `lld_synthetic` | `a34_insertrun_06_lld_insert_after_eh_frame_hdr_without_fdes_links` | fixed (`3c817515d0`) |
| A34-INSERTRUN-07 | GNU mode ARM `-static` (lazy script): `SECTIONS { .w : { KEEP(*(.wtab)) } } INSERT AFTER .got;` ends up inside PT_GNU_RELRO (bald's static ARM RELRO covers `.got` and what follows it), so storing into `.w` segfaults; GNU ld 2.44's ARM script ends RELRO before `.got`, the glibc program prints `13` under qemu-arm (dynamic links and `-z now` agree with GNU). The test checks the RELRO page range on an assembler-only program | A (crash) | GNU-mode ARM static RELRO end (`crates/bald-layout-builtin-segments`, INSERT RELRO end in `crates/bald-layout-assign-addresses/src/insert.rs`) | `a34_insertrun_07_gnu_arm_static_insert_after_got_stays_writable` | fixed (`3c817515d0`) |

About 3,000 random cases (six targets, both personalities) were run, plus
a C++ matrix on x86-64 (exceptions thrown and caught in an `INSERT`ed code
section placed at 15 anchors, with `.gcc_except_table` moved by a second
fragment, PIE/non-PIE/static/static-PIE): bald matched both references
there except for A34-INSERTRUN-01's `INSERT BEFORE .interp`.

Not counted:
- GNU-mode "INSERT addresses and program headers do not settle" for TLS
  fragments with data commands and inner `ALIGN` (`INSERT BEFORE .tbss` /
  `AFTER .tdata`, PIE and non-PIE, `-z now`, `-z separate-code`, all six
  targets): further cases of the A34-SCRIPTRUN-04/-05 settle loop.
- ld.lld-mode `-static` crashes with an explicit `-z separate-code` or
  `-z noseparate-code` and over-aligned TLS sections: A34-SCRIPTRUN-02.
- GNU ld 2.44's own output crashes when C++ code is `INSERT`ed AFTER
  `.init_array` or BEFORE `.data` (bald's and LLD's run).
- Probable repro of A34-SCRIPTRUN-06 (ld.lld-mode static INSERT reflow
  leaves TLS NOBITS addresses stale): `SECTIONS { .i3 : { . += 16;
  KEEP(*(.tb3)) } .i4 : { . = ALIGN(64); KEEP(*(.tb4)) } } INSERT AFTER
  .tbss;` in `-static`/`-static-pie` puts `.i3` at 0x2a5020, inside
  `.tbss` (0x2a5030..), and a TLS NOBITS variable shares `t_bss`'s offset
  (x86-64, LoongArch; LLD 23 is right). Same personality, output kinds and
  section kind as -06; not filed separately.
- `INSERT BEFORE .tdata` of TLS sections: GNU ld 2.44 inserts them before
  `DATA_SEGMENT_ALIGN`, i.e. in the text segment, with a PT_TLS spanning
  into the data segment; already listed as not counted in SCRIPTRUN2.
- Repros of A34-SCRIPTRUN-02 (ld.lld mode `-static`/`-static-pie`, PT_TLS
  starts at `.tdata`'s own alignment below `p_align`; still failing): an
  `INSERT`ed TLS output section with `ALIGN(16)`..`ALIGN(256)` before
  `.tbss` or after `.tdata`, and, without any script, an explicit
  `-z noseparate-code` (SCRIPTRUN-02's own program then crashes as with
  `-z separate-code`; only the default spelling is aligned).
- Further repros of A34-SCRIPTRUN2-01 (`SUBALIGN` in an `INSERT`ed
  section: section address and PT_LOAD disagree): also in **GNU mode**
  (`.ins0 : SUBALIGN(16) { ... } INSERT BEFORE .interp`, x86-64 PIE,
  program reads an empty table), and with `SUBALIGN` on inserted TLS
  sections (AArch64 PIE: PT_TLS spans a 0x1f000 gap, TLS values wrong).
  Same code path (`reflow_needed`'s SUBALIGN arm, mode-independent); the
  generator dropped `SUBALIGN` after this.
- `-z now`/`relro` programs whose script places a writable section in the
  text segment (`INSERT AFTER .gnu.hash` / `AFTER .rodata`) and writes into
  sections inserted before `.init_array`/`.dynamic`: GNU ld 2.44 then makes
  one RWX PT_LOAD and emits no PT_GNU_RELRO, so its program runs, while
  bald keeps a RELRO segment over those sections and the program faults.
  Without the text-segment writable section GNU's RELRO covers them too
  and GNU's program faults the same way (AArch64, RISC-V, ppc64le; GNU's
  RELRO loss is incidental).
- TLS data inserted after `.tbss`, or non-TLS sections between TLS
  sections (GNU refuses "TLS sections are not adjacent"): LLD 23 and bald
  each give wrong TLS values on some targets but not others (LLD's x86-64
  output reads `.data` bytes as TLS NOBITS; bald's ARM PT_TLS file size
  covers the non-TLS section); GNU ld 2.44 is right for one inner
  `. = ALIGN(64)` layout only by padding luck. Degenerate scripts; the
  generator keeps TLS in its own fragments after this.
- Reference outputs that fail on their own: GNU ld 2.44 x86-64 shared
  libraries with a writable section inserted before `.hash` crash at
  `dlopen`; LLD 23 `-static` programs with a writable PROGBITS section
  inserted before `.tdata` crash.

All 7 counted findings above were fixed in `3c817515d04c3bc3cbe6ef58d5ae9d281d1daada`. The [remaining Round13 report](remaining13-2026-11-10/README.md) records failing baseline reproduction, passing debug and optimized regressions, compatibility boundaries, and all 43 strict performance controls.
