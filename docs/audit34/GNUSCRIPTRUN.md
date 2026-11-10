# Audit 34 (round 15) — full GNU-mode linker scripts, run (GNUSCRIPTRUN)

Round 15 strict criteria: a bug is filed only if it is a run-time divergence (A),
a linker crash (B), output that a real consumer rejects or misreads (C), or a
refused valid link (D). Every value the programs observe is printed and compared
one by one with the same program linked by GNU ld 2.44 (Ubuntu 2.44-3ubuntu1.3
cross binutils, every target). GNU ld 2.42 was used as a second reference where
it is native (x86-64, AArch64, RISC-V). bald runs as `ld`. No LLD comparison
went into any conclusion here.

**Result: no strict-criteria bug found.** About 8,000 comparisons, listed below.
The only divergences were GNU 2.44 bugs (bald's program is the correct one),
both linkers producing the same broken output, or layout-only differences.

## Method

Freestanding C programs (clang) run as static Linux executables, natively on
x86-64 and under qemu-user elsewhere. The startup code loads every PT_LOAD at
`p_paddr`. In firmware mode it then fills every RAM segment with 0xa5, as RAM
holds garbage at power-on. So only what the script's LMA symbols copy survives.
After that it copies the data, zeroes `.bss`, sets up TLS from PT_TLS and walks
the tables.

- **Firmware style (newlib, STM32Cube, Zephyr):** x86-64, AArch64, ARMv7 (ARM
  and Thumb), Cortex-M3 (`thumbv7m`, soft TP), Cortex-M0 (`thumbv6m`), RISC-V 64,
  ppc64le, s390x and LoongArch64. ≈3,900 programs.
  - Memory and LMA placement: `MEMORY` with attribute variants (`rx`, `rx!w`,
    `rw!x`, `xrw`, reversed region order); sections with no region (default
    region chosen by attributes); `>RAM AT>FLASH`, `AT(__etext)`, `AT(_sidata)`,
    `ALIGN_WITH_INPUT`; `.data2 >RAM` with no AT (keeps the previous LMA offset);
    `. = . + N` and `ALIGN` gaps between sections.
  - Init and fini arrays: `.preinit_array`/`.init_array`/`.fini_array` with
    `PROVIDE_HIDDEN`, `SORT`/`SORT_BY_INIT_PRIORITY`, `.ctors`/`.ctors.N`/
    `.dtors`/`.dtors.N` with `EXCLUDE_FILE(*crtend.o)`.
  - ARM unwind tables: `.ARM.extab`, and `.ARM`/`.ARM.exidx` with
    `__exidx_start`. The program does an unwinder-style binary search for each
    function's entry.
  - Archives, discards and command files: `libc.a:lib.o` / `*libc.a:*`
    placement into a copied `.ramlib`, with `EXCLUDE_FILE`; `/DISCARD/ { libc.a(*)
    libm.a(*) libgcc.a(*) }`, and `/DISCARD/` first; `OUTPUT_FORMAT`/
    `OUTPUT_ARCH`/`SEARCH_DIR`/`GROUP`/`INPUT(-lc)`/`STARTUP`/`EXTERN`.
  - Other sections: CCMRAM; `.noinit (NOLOAD)` with initialised input;
    `._user_heap_stack`, `.stack (NOLOAD)`; GNU `OVERLAY` with
    `__load_start_*`/`__load_stop_*`; TLS in RAM or in FLASH (Zephyr XIP);
    orphan text/rodata/data/NOBITS; `__start_`/`__stop_` orphans under
    `--gc-sections`; COMMON (`-fcommon`).
  - Far calls and gp: far calls FLASH→RAM and RAM→FLASH through veneers and
    stubs; RISC-V `PROVIDE(__global_pointer$ = . + 0x800)`.
  - Options: `--gc-sections`, `--sort-section=name/alignment`,
    `-z max-page-size`, `--no-relax`.
- **The round-14 firmware generator (LLDSCRIPTRUN `gen.py`) in GNU mode:** PHDRS,
  FILEHDR, PT_TLS, `OVERLAY ... AT()`, `FILL`/`=fill`, data commands,
  `REGION_ALIAS`. ≈900 programs on 6 targets.
- **Kernel, U-Boot and Zephyr style:** 9 targets, ≈1,100 programs.
  - Layout: `LOAD_OFFSET` with `AT(ADDR(x) - LOAD_OFFSET)`; PHDRS with
    text/data/percpu/init/note; `.data..percpu` linked at a low VMA with
    `AT(__per_cpu_load - LOAD_OFFSET)`, or a normal per-cpu section;
    `PAGE_SIZE` symbols.
  - Tables walked at run time: `__ex_table` PC-relative pairs;
    `KEEP(*(SORT(___ksymtab+*)))` with relative name offsets; `__jump_table`;
    initcall levels or `SORT(.initcall*.init)`; U-Boot `SORT(.u_boot_list*)`
    linker lists; PT_NOTE notes.
  - Relocatable links: half the cases first `ld -r -T module.lds` the objects.
    All four pairings ran: GNU `-r` with GNU final link, bald with bald, GNU with
    bald, and bald with GNU.
  - KASLR rebase (x86-64): 300 links with `--emit-relocs`, rebased by 256 MiB by
    a tool modelled on `arch/x86/tools/relocs`, then run.
- **Self-relocating PIE (arm64 vmlinux, U-Boot):** `-pie --no-dynamic-linker` or
  `-shared -Bsymbolic`, with `-z notext`, `-z norelro`,
  `-z pack-relative-relocs`, `--no-apply-dynamic-relocs`. The script brackets
  `.rela.dyn`/`.rel.dyn`/`.relr.dyn` and sometimes discards the dynamic
  sections. The startup applies RELATIVE/RELR itself after the kernel loads the
  image at a random base. 8 targets, ≈560 programs.
- **User space:** C++ (exceptions thrown in and across a library, init_priority,
  `thread_local std::string`, virtual calls, start/stop tables). The script is
  GNU 2.44's own `--verbose` script for the exact command line, then edited:
  fixed text base, an extra sorted section in rodata/relro/data/bss, the RELRO
  structure removed, TLS moved after `.data`, `.got.plt` merged into `.got`,
  arrays moved out of RELRO, a `.bss` alignment, a heap symbol. Kinds were PIE,
  non-PIE, static and static-PIE, plus a scripted shared library. Compilers: g++
  on x86-64/AArch64/RISC-V, clang++ with glibc 2.39 cross sysroots on
  ARMv7/ppc64le/s390x/LoongArch64. ≈470 configurations.
- **Hand probes:** about 40 scripts compared by section VMA/LMA and symbol
  values: path and archive file patterns, `EXCLUDE_FILE` forms, `-Ttext`/
  `-Tdata`/`-T*-segment`/`--section-start` combined with scripts,
  `LD_FEATURE("SANE_EXPR")`, `NEXT`/`LOG2CEIL`/`MAX`/`ALIGNOF`/`ORIGIN`
  arithmetic, and dot assignments inside sections.
- **Performance:** 40,000 input sections against 300 SORT/KEEP output sections.
  bald's time is comparable to GNU's.

## Not filed

- Repeats of A34-LLDSCRIPTRUN-03 (not refiled). On ARM, a `/DISCARD/` placed
  first that names a function's text section (`*(.text.unused_fn)`) is refused
  with "sh_link of section `.ARM.exidx.text.unused_fn` points to discarded
  section". 23 of the first Cortex-M/ARM batch hit this; GNU 2.44 links it.
  The root cause is the one already filed.

- **GNU 2.44 bugs; bald's program is right.**
  - PT_TLS `p_memsz` counts a dot assignment that follows `.tbss` (`. = ALIGN(4)`
    or `. = . + 0x100`). It can also be smaller than `.tbss`'s end. Variant-II
    targets (x86-64, s390x) then read the wrong thread-locals.
  - In a full PIE script, a `__rela_end = .` inside `.rela.dyn` excludes the last
    dynamic relocations, so self-relocating images crash. `__rela_end` defined as
    `ADDR + SIZEOF` works.
  - On ARM, a long-branch stub placed in `.data` (holding `.RamFunc`) drops
    SHF_WRITE from `.data`.
  - On ppc64le, `.branch_lt` stubs are orphans that are never copied, and some
    cause LMA-overlap refusals.
- **Both linkers do the same thing.**
  - An AX RAM section on the same page as `.data`/`.bss` makes a non-writable
    PT_LOAD, so qemu refuses the image.
  - Undefined `.got.plt` inside `DATA_SEGMENT_RELRO_END` is refused by GNU; bald
    accepts it and the edited script then puts lazy `.got.plt` into RELRO. This
    is accepts-invalid.
  - GROUP/INPUT ahead of the objects: GNU refuses, bald links.
- **Deliberate in bald.** An executable's direct (non-PIC) reference to a
  library's NOTYPE script symbol is refused (`bald-layout-dyn-imports`
  documents LLD's rule; GNU copies zero bytes).
- **Layout-only differences.**
  - `SUBALIGN(n)` below an input's alignment: GNU 2.44 sets the output section's
    alignment and `ALIGNOF()` to n. GNU 2.42, and bald since the
    A34-SCRIPTLAYOUT-07 repair (checked against 2.42), keep max(n, natural). The
    two GNU versions disagree; programs behave the same apart from the stored
    `ALIGNOF` value and later addresses. If 2.44 is the target, A34-SCRIPTLAYOUT-07
    should be revisited.
  - RISC-V gp relaxation with a script `PROVIDE(__global_pointer$ = ...)`: bald
    relaxes nothing where GNU relaxes 9 accesses. This is a missed optimisation;
    both programs are correct.
  - `-Tbss` with MEMORY: `.bss` LMA differs (NOBITS, has no effect).
