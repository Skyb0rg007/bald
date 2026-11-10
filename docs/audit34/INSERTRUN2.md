# Audit 34 (round 14) — `INSERT` fragments and `OVERWRITE_SECTIONS`, run, second pass (INSERTRUN2)

Round 14 strict criteria: only run-time divergences (A), linker crashes
(B), output a real consumer rejects or misreads (C) and refused valid links
(D) are filed.

Method: a generator (extending INSERTRUN's) writes one to three `INSERT`
fragments of one to three output sections each and a C program that prints
every value it reads, one per line, each compared with the value the C
semantics require (not a checksum): functions in inserted code sections
called directly and through pointers; read-only tables and writable tables
of function pointers walked between script symbols (plain, `PROVIDE`,
`HIDDEN`, `PROVIDE_HIDDEN`) and written; NOBITS buffers checked for zero,
sized and written; TLS data in its own fragments next to `.tdata`/`.tbss`;
data commands storing `SIZEOF` and symbol differences; header `ALIGN(n)`
and inner `. = ALIGN(n)`, assignments between sections. Anchors are the
statements of GNU ld 2.44's built-in script for the target and output kind
that exist in the output; fragments are given in one file or one `-T` each,
in shuffled orders, often several on the same anchor. Families:

1. Targets i386, s390x, ppc64 big-endian ELFv1 (GNU only), ppc32
   (secure-PLT objects), sparc64 (GNU only), x86-64, plus a freestanding
   riscv32 set (no sysroot; GNU 2.44 `-m elf32lriscv`, LLD 23); PIE,
   non-PIE, static, static-PIE (x86-64, i386, s390x); random
   `--gc-sections`, `-z now`, `-z separate-code`/`noseparate-code`,
   `-z norelro`.
2. ld.lld mode `OVERWRITE_SECTIONS { ... }` replacing `.text`, `.rodata`,
   `.data`, `.data.rel.ro`, `.bss`, `.init_array` (both priority orders,
   constructor run order checked), `.fini_array`, `.tdata`, `.tbss` and
   adding new descriptions (orphan placement), with `KEEP`, `SORT*`, symbol
   assignments, `ALIGN`, data commands; executables of every kind and
   `dlopen`ed libraries on x86-64, i386, AArch64, RISC-V 64, s390x, ppc32.
3. Fragments in shared libraries (loaded by `DT_NEEDED` or
   `dlopen`/`dlclose`) with version scripts, IFUNCs whose implementation an
   inserted section holds, TLS (GD, IE, TLSDESC on AArch64), C++ exceptions
   thrown from an inserted section (x86-64, i386), constructors/destructors
   with priorities (one in an inserted section), `--gc-sections`, `-z now`.
4. Several fragments on overlapping anchors in different command-line
   orders (all families).
5. `INSERT` in a `-r` link followed by a plain final link, and a plain `-r`
   link followed by an `INSERT` final link; `--emit-relocs` (plus a
   `readelf -r` check) and `-z pack-relative-relocs`.

Each case is linked by GNU ld 2.44, LLD 23.1.1 and bald as `ld` and
`ld.lld`, run (qemu-user with Ubuntu glibc 2.39 cross sysroots and GCC 13
cross libgcc), and a bald personality is flagged only when its own
reference printed the required values and bald did not (or bald refused a
link its reference accepted). bald was the shared debug build of
02a73ac90b.

Tests: `crates/bald/tests/audit34_insertrun2.rs` (all run the program).

| ID | Title | Category | Offender | Test | Status |
|---|---|---|---|---|---|
| A34-INSERTRUN2-01 | ld.lld mode: an `INSERT`ed section whose header `ALIGN(n)` is below its inputs' alignment (`.snb ALIGN(8) : { nb_s = .; KEEP(*(.nb0)) nb_e = .; } INSERT AFTER .data;`, `.nb0` aligned to 16) is placed at 8 mod 16 (bald warns the address is not a multiple of 16), so `nb_s` precedes the input's padding: `nb_e - nb_s` is 40, not 32 (static, PIE, non-PIE, shared libraries, x86-64); LLD 23 aligns the section to 16 and exits 32; the same layout as a full `-T` script is right | A (wrong value) | ld.lld-mode INSERT reflow (`crates/bald-layout-assign-addresses/src/insert.rs` `assign`) | `a34_insertrun2_01_lld_insert_header_align_below_input_alignment_keeps_symbols_on_input` | failing |
| A34-INSERTRUN2-02 | ld.lld mode `OVERWRITE_SECTIONS` without `SECTIONS`: a description with a header `ALIGN(n)` (or a leading `. = ALIGN(n)`) is moved without moving what follows: `-static` `.rodata ALIGN(64)` is refused ("section .text LMA ... overlaps section .rodata"), static-PIE reads 0 from `.rodata` (exits 12, LLD 23 exits 42); with glibc, `.init_array ALIGN(16)` PIE / shared libraries are refused (overlap with `.dynamic`), static `.data ALIGN(64)` lands in PT_GNU_RELRO and stores fault, new descriptions `.myro : { . = ALIGN(32); ... }` overlap `.rodata` / `.eh_frame_hdr` (x86-64, i386, AArch64, RISC-V 64, s390x, ppc32); descriptions without `ALIGN` all run | A + D | ld.lld-mode `OVERWRITE_SECTIONS` placement (`crates/bald-layout-script-orphans/src/overwrite.rs` and the address assignment after it) | `a34_insertrun2_02_lld_overwrite_sections_header_align_moves_following_sections` | failing |
| A34-INSERTRUN2-03 | ld.lld mode refuses `OVERWRITE_SECTIONS` together with `INSERT` fragments ("OVERWRITE_SECTIONS cannot be combined with INSERT"; one script or separate `-T`s, either order); LLD 23 links `OVERWRITE_SECTIONS { .data : { ds_ = .; *(.data) de_ = .; } }` + `SECTIONS { .ins : { ... } } INSERT AFTER .text;` and the program exits 46 (assembler, static and static-PIE; glibc PIE/static on x86-64, AArch64, i386). An explicit check with a unit test, not listed in `docs/compatibility.md` | D (valid link refused) | `crates/bald-script-parse-state/src/lib.rs` `Acc::apply_overwrite` | `a34_insertrun2_03_lld_overwrite_sections_with_insert_fragment_links` | failing |
| A34-INSERTRUN2-04 | GNU mode sparc64: `SECTIONS { .w : { KEEP(*(.wtab)) } } INSERT AFTER .got;` (lazy binding) or `INSERT BEFORE .data;` (`-z now`) ends up inside PT_GNU_RELRO (bald's RELRO covers `.got` and what follows it), so storing into `.w` segfaults (glibc static, PIE and non-PIE under qemu-sparc64); GNU ld 2.44's sparc64 scripts end RELRO before `.got` (lazy) or after `.got` but before `.plt`/`.iplt`/`.data` (`-z now`) and its programs print `5 13`. A matrix of `INSERT BEFORE/AFTER` every data-segment statement on i386, s390x, ppc64, ppc32, x86-64 and sparc64 found no other such case. The sparc64 case of A34-INSERTRUN-07, whose repair excepts only ARM. The test checks the RELRO page range on an assembler-only program | A (crash) | GNU-mode INSERT RELRO end (`crates/bald-layout-builtin-segments/src/lib.rs` `insert_relro`) | `a34_insertrun2_04_gnu_sparc64_insert_after_got_stays_writable` | failing |
