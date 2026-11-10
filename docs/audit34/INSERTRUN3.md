# Audit 34 (round 15) — `INSERT` fragments, third pass (INSERTRUN3)

Repair status (2026-11-10): the round-15 findings below are repaired; see
[repair details and validation](round15-repairs.md). Table statuses describe
the discovery baseline. Earlier-round findings remain separately tracked.

Round 15 strict criteria: only run-time divergences (A), linker crashes
(B), output a real consumer rejects or misreads (C) and refused valid links
(D) are filed.

Method:

1. Re-run of A34-INSERTRUN-01..07 and A34-INSERTRUN2-01..04 on the shared
   debug build of current main (bee2597e37): INSERTRUN-01..07 pass (none
   skipped: every tool they need is present), INSERTRUN2-01..04 still fail.
2. RELRO-end matrix. For every GNU ld 2.44 back end with a Linux emulation
   (Ubuntu `binutils-*-linux-gnu` 2.44-3ubuntu1.3: x86-64, i386, AArch64
   and aarch64_be, RISC-V 64 and 32, s390x, ARM and armeb (`--be8`),
   LoongArch 64, ppc64le, ppc64 ELFv1 and big-endian ELFv2, ppc32 with
   secure-PLT objects, sparc64, m68k, SuperH) the default script's data
   segment statements were read from `ld --verbose` (lazy and `-z now`,
   static, non-PIE, PIE, shared), and `SECTIONS { .w : { KEEP(*(.wtab)) } }
   INSERT BEFORE|AFTER <statement>;` was linked by GNU ld 2.44 and bald as
   `ld` into an assembler program with GOT references and (dynamic kinds) a
   PLT call. Flagged: bald puts `.w` inside the pages glibc's RELRO
   `mprotect` covers while GNU's `.w` stays writable, or bald refuses the
   link. The same matrix in ld.lld mode against LLD 23.1.1 (anchors: the
   output sections of LLD's own link) on x86-64, i386, AArch64, RISC-V 64,
   s390x, ARM, LoongArch, ppc64le and ppc32 found nothing.
3. Acceptance of every statement (all output sections of the 2.44 scripts,
   static and shared) as an `INSERT` anchor on the same targets.
4. A generator (extending INSERTRUN2's harness) of glibc C programs with
   one to three fragments: `(NOLOAD)` NOBITS buffers checked for zero and
   written; `(READONLY)` and `(TYPE = SHT_PROGBITS|SHT_NOTE|SHT_INIT_ARRAY|
   SHT_FINI_ARRAY)` tables walked between script symbols; C-identifier
   sections whose `__start_`/`__stop_` the fragment redefines (plain,
   `PROVIDE`, offset, around data commands, or left implicit);
   `ONLY_IF_RO`/`ONLY_IF_RW` descriptions that match or not (with a second
   description catching the inputs); `:phdr`, `>region` and `AT()` without
   `PHDRS`/`MEMORY`; combined with `--section-start` of an inserted section,
   `-Ttext`/`-Tdata`/`-Tbss`, `--image-base`, `-z max-page-size=65536`,
   `-z common-page-size`, `--gc-sections`, `-z now`. x86-64 (native),
   AArch64 and RISC-V 64 (qemu, Ubuntu cross glibc), PIE, non-PIE, static,
   static-PIE; every value printed and compared one by one with the value
   the C semantics require (~1,200 programs). Each bald personality vs its
   own reference.
5. A second structural matrix (both personalities, ~4,500 links on up to 13
   targets): objects with `.tdata`/`.tbss` and a NOBITS input, inserted
   writable PROGBITS and NOBITS sections with and without inner/header
   `ALIGN`, a second fragment forcing the reflow, random `-T*`,
   `--section-start`, `--image-base` and `-z max-page-size` options; checks:
   inserted section inside the RELRO pages, a PT_LOAD whose file mapping
   lands on another segment's page with a different file offset, inserted
   sections or program headers in no PT_LOAD, and refusals.

Tests: `crates/bald/tests/audit34_insertrun3.rs`.

| ID | Title | Category | Offender | Test | Status |
|---|---|---|---|---|---|
| A34-INSERTRUN3-01 | GNU mode SuperH (`shlelf_linux`, every output kind, lazy and `-z now`): `INSERT AFTER .got` / `BEFORE .got` puts `.w` before `.data`, inside PT_GNU_RELRO (static: `.w` 0x41fff0, RELRO 0x41ffec..0x420000), so a store into it faults; GNU ld 2.44's SH script places `.got` after `.data`/`.data1`, past a RELRO end right after `.dynamic`, and its `.w` (0x420004) stays writable | A (crash) | `crates/bald-layout-builtin-segments/src/lib.rs` `insert_relro` (`.got` ranked before `.data` for every target) | `a34_insertrun3_01_gnu_sh4_insert_at_got_stays_writable` | failing |
| A34-INSERTRUN3-02 | GNU mode ppc64 (ELFv2 LE/BE, ELFv1): `INSERT BEFORE .plt` (lazy; PIE, non-PIE, shared) and `INSERT BEFORE/AFTER .tocbss` (every kind, lazy and `-z now`) put `.w` inside PT_GNU_RELRO (between `.got` and `.plt` with RELRO ending after it; or at the data-segment start on RELRO's first page), so a store faults; GNU ld 2.44's ppc64 scripts end RELRO after `.got`, before `.toc`, `.sdata`, `.tocbss`, `.sbss`, `.plt`, and its `.w` stays writable | A (crash) | `insert_relro` (`crates/bald-layout-builtin-segments/src/lib.rs`) with `crates/bald-gnu-default-order/src/lib.rs` `default_order` (writable `.plt` ranked as `.got.plt`; `.tocbss` not a statement) | `a34_insertrun3_02_gnu_ppc64_insert_after_relro_end_stays_writable` | failing |
| A34-INSERTRUN3-03 | GNU mode ppc32: `INSERT AFTER .branch_lt` / `BEFORE .branch_lt` refused ("cannot INSERT: section .branch_lt not found"); GNU ld 2.44's `elf32ppclinux` scripts have that statement (every output kind), link, and the freestanding program exits 7 under qemu-ppc. Every other statement of the 2.44 scripts of 14 targets is accepted; a case A34-INSERTRUN-03's repair did not list | D (valid link refused) | `crates/bald-layout-insert-contract/src/lib.rs` `default_anchor` (`.branch_lt` only for 64-bit PowerPC) | `a34_insertrun3_03_gnu_ppc32_insert_at_branch_lt_links` | failing |
| A34-INSERTRUN3-04 | ld.lld mode: the INSERT reflow drops the ELF/program headers from every PT_LOAD (no PT_PHDR), so `__ehdr_start`/`AT_PHDR` point to unmapped memory and the program segfaults: (1) `-static` with an inner `. = ALIGN(16)` or an address expression on an inserted description (`SECTIONS { .pl : { . = ALIGN(16); *(.pl) } } INSERT AFTER .data;`, `.pl ALIGN(64) :`, `.pl . :`, `.pl 0x5000000 :`, `INSERT BEFORE .bss`; with or without `-Ttext`/`-Tdata`/`-Tbss`/`-z max-page-size=0x10000`; x86-64, AArch64, ARM, LoongArch, RISC-V) when the first section is code (the headers' own read-only LOAD disappears; musl-style static programs, `__ehdr_start` users); (2) the same with `-pie` plus `-Tdata`/`-Ttext`/`--section-start`, and an addressed section whose address `--section-start` overrides (`.ro1 0x7000000 :` + `--section-start=.ro1=0x7000000`; `-static`, `-pie`, non-PIE), where the image starts at that address without headers and glibc programs crash in `_dl_aux_init` or ld.so. LLD 23 keeps the headers mapped and the programs exit 0 / print every value; a header `.pl : ALIGN(64)` (no reflow) and GNU mode are right. The output kinds A34-INSERTRUN-01's ld.lld-mode case (`-no-pie`/`-pie`, `INSERT BEFORE .interp`) did not list | A (crash) | ld.lld-mode INSERT reflow header placement (`crates/bald-layout-assign-addresses/src/insert.rs` `assign`/`split_addresses`, `crates/bald-layout-builtin-segments/src/lib.rs` `layout_reusing`) | `a34_insertrun3_04_lld_addressed_insert_section_keeps_headers_mapped` | failing |
| A34-INSERTRUN3-06 | ld.lld mode `--eh-frame-hdr` with no `.eh_frame` input at all (assembler programs): `INSERT AFTER/BEFORE .eh_frame_hdr` refused ("cannot INSERT: section .eh_frame_hdr not found"); LLD 23 creates its `.eh_frame_hdr` synthetic before processing `INSERT` regardless of `.eh_frame` inputs, links, and the program exits 7 (x86-64, i386, AArch64, RISC-V 64/32, s390x, ARM, LoongArch, ppc64le, ppc32; every output kind). A34-INSERTRUN-06's repair covers only an `.eh_frame` without FDEs, its listed case | D (valid link refused) | ld.lld-mode `.eh_frame_hdr` creation; `crates/bald-layout-insert-contract/src/lib.rs` `lld_synthetic` | `a34_insertrun3_06_lld_insert_at_eh_frame_hdr_without_eh_frame_links` | failing |
| A34-INSERTRUN3-07 | GNU mode, a `.tbss` present (every static glibc program): `SECTIONS { .w : { . = ALIGN(16); KEEP(*(.wtab)) } } INSERT BEFORE .data;` (also a header `ALIGN(16)`, NOBITS, A34-SCRIPTRUN-05's `.alsec` fragment; on ppc64 also `INSERT AFTER .toc`) extends PT_GNU_RELRO over `.w` (to the next page), so a store into it segfaults: `-static` (lazy) on RISC-V, s390x, LoongArch (s390x: `.w` 0x1002028, RELRO 0x1001ff8..0x1003000; the glibc RISC-V program crashes under qemu), and every output kind on ppc64 (ppc64le PIE: `.w` 0x200e8, RELRO 0x1fff8..0x30000). GNU ld 2.44 ends RELRO before `.got.plt` (ppc64: after `.got`), its `.w` stays writable and the RISC-V program prints `1 13`. x86-64/AArch64 are right. Same function as A34-SCRIPTRUN-05's settle loop (which refuses an x86-64 PIE with that `.alsec` fragment), but a different trigger (TLS NOBITS) and outcome, so counted separately | A (crash) | GNU-mode INSERT reflow RELRO end (`crates/bald-layout-assign-addresses/src/insert.rs` `assign`, `bald_layout_script_output::pass::insert_relro_region`) | `a34_insertrun3_07_gnu_insert_before_data_with_align_and_tbss_stays_writable` | failing |
| A34-INSERTRUN3-08 | GNU mode, `-Tbss=ADDR` below the image base with an INSERT reflow (`SECTIONS { .w : { . = ALIGN(16); KEEP(*(.wtab)) } } INSERT AFTER .data;`, or `.w ALIGN(16) :`, `INSERT BEFORE .bss`): a dynamic non-PIE is refused ("PHDR segment not covered by LOAD segment"; x86-64, i386, AArch64, RISC-V, s390x, ppc64le, ARM) and a `-static` program using `__ehdr_start` is refused ("hidden symbol `__ehdr_start` isn't defined"); GNU ld 2.44 puts the moved `.bss` and the headers in one PT_LOAD, links both, and the programs exit 7. Without the `ALIGN`, with `-Tdata`/`--section-start`, or `-Tbss` above the image bald links them | D (valid link refused) | GNU-mode INSERT reflow header placement for a below-base LOAD (`crates/bald-layout-assign-addresses/src/insert.rs` `assign`) | `a34_insertrun3_08_gnu_insert_reflow_with_tbss_below_base_links` | failing |
| (A34-INSERTRUN2-04, m68k) | GNU mode m68k lazy: `INSERT AFTER .got` inside PT_GNU_RELRO (GNU's m68k script ends RELRO before `.got`, as ARM's and sparc64's); same offender as A34-INSERTRUN2-04 (`insert_relro` excepts only ARM), not counted separately; test added so the repair covers m68k | A (crash) | `insert_relro` | `a34_insertrun3_05_gnu_m68k_insert_after_got_stays_writable` | failing (extends A34-INSERTRUN2-04) |

Counted: 7 distinct strict-criteria bugs, 4 A (A34-INSERTRUN3-01, -02,
-04, -07) and 3 D (A34-INSERTRUN3-03, -06, -08). The m68k
row extends the still-failing A34-INSERTRUN2-04 and is not counted.

Neighbours of the round-13 repairs (3c817515d0), each re-probed on other
targets, output kinds and the other personality:
- A34-INSERTRUN-01 (INSERT before the first statement, headers): GNU mode
  clean on all 14 targets and four output kinds (five fragment shapes:
  leading assignment, `ALIGN` elsewhere, trailing assignment, top-level
  `. = ALIGN(64)`, header `ALIGN(32)`); ld.lld mode clean except the static
  reflow form, filed as A34-INSERTRUN3-04 (x86-64, AArch64, ARM, LoongArch).
- A34-INSERTRUN-02 / -04 (ld.lld NOBITS on a RELRO page, NOBITS-only LOAD
  mapping file page 0 over its neighbour): a generic page-overlap check
  over 2,500 ld.lld-mode links on ten targets found nothing.
- A34-INSERTRUN-03 (anchors refused): every statement of the 2.44 scripts
  of 14 targets accepted except ppc32 `.branch_lt` (A34-INSERTRUN3-03).
- A34-INSERTRUN-05 (`.got.plt` anchor with `-z norelro -z now`): GNU refuses
  `.got.plt` with `-z norelro` on s390x, ARM, ppc*, sparc64, m68k, SuperH
  where bald accepts (accepts-invalid, not counted); no refusal of a valid
  link.
- A34-INSERTRUN-06 (`.eh_frame_hdr` anchor): the no-`.eh_frame` form is
  A34-INSERTRUN3-06; nothing else (`.got`, `.got.plt`, `.plt`,
  `.relro_padding`, `.dynamic`, `.interp`, `.rela.dyn`, `.dynsym`,
  `.gnu.hash`, `.hash`) differs.
- A34-INSERTRUN-07 / A34-INSERTRUN2-04 (RELRO end): every back end's default
  script checked; SuperH (-01), ppc64 (-02) and m68k (row above) differ;
  x86-64, i386, AArch64 (LE/BE), RISC-V 64/32, s390x, ARM/armeb, LoongArch,
  ppc32 agree for every data-segment statement, lazy and `-z now`.

Not counted:
- GNU mode "INSERT addresses and program headers do not settle" for an
  inner `. = ALIGN(16)` in a writable section inserted into the RELRO
  region (`AFTER .got`, `BEFORE .dynamic`, `AFTER .data.rel.ro`, ...; every
  target and output kind): the A34-SCRIPTRUN-05 settle loop.
- GNU mode accepts `INSERT BEFORE/AFTER .got.plt` with `-z norelro` where GNU
  ld 2.44's scripts have no such statement (accepts-invalid; the programs
  are right); ld.lld mode likewise on ppc64le.
- `--section-start` of a section named by the `INSERT` script: GNU ld 2.44
  restarts the rest of the layout at that address and drops PT_GNU_RELRO,
  bald moves only that section; a NOBITS section inserted into the RELRO
  region then stays read-only in bald only (the incidental GNU RELRO loss
  INSERTRUN/INSERTRUN2 left uncounted).
- sparc64 GNU programs that keep RELRO-region sections writable only because
  GNU ld 2.44 made a single RWX PT_LOAD and no PT_GNU_RELRO.
- `(READONLY)` is not LLD syntax: LLD 23 parses it as an address expression
  and fails ("symbol not found: READONLY") unless `--section-start` overrides
  the address; bald's ld.lld mode refuses it too.
- `:phdr` without `PHDRS` (GNU: "section assigned to non-existent phdr", LLD
  ignores it), `>region` without `MEMORY`, `AT()`, `(NOLOAD)`, `(TYPE =
  ...)` (type mismatches refused by both), `ONLY_IF_RO`/`ONLY_IF_RW`
  matching or not, and `__start_`/`__stop_` redefinitions (plain,
  `PROVIDE`, offset, around data commands, `--gc-sections` and
  `-z start-stop-gc` retention): bald matched each reference on every value
  in ~1,200 generated programs (x86-64, AArch64, RISC-V 64). Programs whose
  table bounds point into `--gc-sections`-discarded input read garbage
  under every linker.
