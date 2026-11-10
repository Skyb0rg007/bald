# Audit 34 (round 15) — `INSERT` fragments, third pass (INSERTRUN3)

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
   `-Ttext`/`-Tdata`/`-Tbss`, `--image-base` (ld.lld), `-z max-page-size=
   65536`, `-z common-page-size`, `--gc-sections`, `-z now`. x86-64 (native)
   and AArch64 (qemu, Ubuntu cross glibc), PIE, non-PIE, static,
   static-PIE; every value printed and compared one by one with the value
   the C semantics require. Each bald personality vs its own reference.

Tests: `crates/bald/tests/audit34_insertrun3.rs`.

| ID | Title | Category | Offender | Test | Status |
|---|---|---|---|---|---|
| A34-INSERTRUN3-01 | GNU mode SuperH (`shlelf_linux`, every output kind, lazy and `-z now`): `INSERT AFTER .got` / `BEFORE .got` puts `.w` before `.data`, inside PT_GNU_RELRO (static: `.w` 0x41fff0, RELRO 0x41ffec..0x420000), so a store into it faults; GNU ld 2.44's SH script places `.got` after `.data`/`.data1`, past a RELRO end right after `.dynamic`, and its `.w` (0x420004) stays writable | A (crash) | `crates/bald-layout-builtin-segments/src/lib.rs` `insert_relro` (`.got` ranked before `.data` for every target) | `a34_insertrun3_01_gnu_sh4_insert_at_got_stays_writable` | failing |
| A34-INSERTRUN3-02 | GNU mode ppc64 (ELFv2 LE/BE, ELFv1): `INSERT BEFORE .plt` (lazy; PIE, non-PIE, shared) and `INSERT BEFORE/AFTER .tocbss` (every kind, lazy and `-z now`) put `.w` inside PT_GNU_RELRO (between `.got` and `.plt` with RELRO ending after it; or at the data-segment start on RELRO's first page), so a store faults; GNU ld 2.44's ppc64 scripts end RELRO after `.got`, before `.toc`, `.sdata`, `.tocbss`, `.sbss`, `.plt`, and its `.w` stays writable | A (crash) | `insert_relro` (`crates/bald-layout-builtin-segments/src/lib.rs`) with `crates/bald-gnu-default-order/src/lib.rs` `default_order` (writable `.plt` ranked as `.got.plt`; `.tocbss` not a statement) | `a34_insertrun3_02_gnu_ppc64_insert_after_relro_end_stays_writable` | failing |
| A34-INSERTRUN3-03 | GNU mode ppc32: `INSERT AFTER .branch_lt` / `BEFORE .branch_lt` refused ("cannot INSERT: section .branch_lt not found"); GNU ld 2.44's `elf32ppclinux` scripts have that statement (every output kind), link, and the freestanding program exits 7 under qemu-ppc. Every other statement of the 2.44 scripts of 14 targets is accepted; a case A34-INSERTRUN-03's repair did not list | D (valid link refused) | `crates/bald-layout-insert-contract/src/lib.rs` `default_anchor` (`.branch_lt` only for 64-bit PowerPC) | `a34_insertrun3_03_gnu_ppc32_insert_at_branch_lt_links` | failing |
| A34-INSERTRUN3-04 | ld.lld mode: an `INSERT`ed description with an address expression drops the ELF/program headers from every PT_LOAD (no PT_PHDR), so `__ehdr_start` is unmapped and the program segfaults: (1) `-static`, `SECTIONS { .pl ALIGN(64) : { *(.pl) } } INSERT AFTER .data;` (also `ALIGN(8)`, `.pl . :`, `.pl 0x5000000 :`, `INSERT BEFORE .bss`; x86-64, AArch64) loses the headers' own read-only LOAD when the first section is code; (2) with `--section-start` overriding the addressed section (`.ro1 0x7000000 :` / `ALIGN(16)` + `--section-start=.ro1=0x7000000`; `-static`, `-pie`, non-PIE; also `.pl0 ALIGN(64)` fragments with `-Tdata=0x2000000`) the image starts at that address without headers and glibc programs crash in `_dl_aux_init` or ld.so. LLD 23 keeps the headers mapped and the programs exit 0 / print every value; `.pl : ALIGN(64)` (no address) and GNU mode are right. Neighbour of A34-INSERTRUN-01 (headers unmapped through the ld.lld reflow), whose listed cases were `INSERT BEFORE` the first statement | A (crash) | ld.lld-mode INSERT address replay of addressed descriptions (`crates/bald-layout-assign-addresses/src/insert.rs` `assign`/`split_addresses`, `crates/bald-layout-builtin-segments/src/lib.rs` `layout_reusing` header placement) | `a34_insertrun3_04_lld_addressed_insert_section_keeps_headers_mapped` | failing |
| A34-INSERTRUN3-06 | ld.lld mode `--eh-frame-hdr` with no `.eh_frame` input at all (assembler programs): `INSERT AFTER/BEFORE .eh_frame_hdr` refused ("cannot INSERT: section .eh_frame_hdr not found"); LLD 23 creates its `.eh_frame_hdr` synthetic before processing `INSERT` regardless of `.eh_frame` inputs, links, and the program exits 7 (x86-64, i386, AArch64, RISC-V 64/32, s390x, ARM, LoongArch, ppc64le, ppc32; every output kind). A34-INSERTRUN-06's repair covers only an `.eh_frame` without FDEs, its listed case | D (valid link refused) | ld.lld-mode `.eh_frame_hdr` creation; `crates/bald-layout-insert-contract/src/lib.rs` `lld_synthetic` | `a34_insertrun3_06_lld_insert_at_eh_frame_hdr_without_eh_frame_links` | failing |
| (A34-INSERTRUN2-04, m68k) | GNU mode m68k lazy: `INSERT AFTER .got` inside PT_GNU_RELRO (GNU's m68k script ends RELRO before `.got`, as ARM's and sparc64's); same offender as A34-INSERTRUN2-04 (`insert_relro` excepts only ARM), not counted separately; test added so the repair covers m68k | A (crash) | `insert_relro` | `a34_insertrun3_05_gnu_m68k_insert_after_got_stays_writable` | failing (extends A34-INSERTRUN2-04) |
